package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"time"
	"unicode/utf8"
)

// sanitizeMethod is the JSON-RPC method Kong's ai-sanitizer plugin calls on
// its external PII service. The protocol is not in Kong's public docs; it
// follows Kong AI Gateway 2.3.3 and the responses of kong/ai-pii-service.
const sanitizeMethod = "llm.v1.sanitizePrompt"

// JSON-RPC 2.0 error codes.
const (
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
	rpcInternalError  = -32603
	// rpcServerBusy covers overload, timeouts and cancellation: the request
	// was fine and may be retried.
	rpcServerBusy = -32000
)

const (
	// piiCredentials is the ai-pii-service category betterleaks findings
	// belong to.
	piiCredentials = "credentials"
	// credentialEntity is the entity type ai-pii-service reports for
	// credentials.
	credentialEntity = "PASSWORD"
)

var rpcNullID = json.RawMessage("null")

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// sanitizeParams keeps only what is used: custom_patterns and options are
// ignored. Credentials are always masked with the betterleaks rules; anonymize
// selects the personal data to mask when PII detection is enabled, and nil
// means all of it.
type sanitizeParams struct {
	Text      []sanitizeMessage `json:"text"`
	Anonymize *[]string         `json:"anonymize"`
}

type sanitizeMessage struct {
	MsgID json.RawMessage `json:"msg_id"`
	Text  *string         `json:"text"`
}

type sanitizeResult struct {
	Text              []sanitizedMessage `json:"text"`
	IdentifiedPII     []string           `json:"identified_pii"`
	AnonymizedPII     []string           `json:"anonymized_pii"`
	DetectedLanguages []string           `json:"detected_languages"`
	// Duration is in milliseconds.
	Duration int64 `json:"duration"`
}

type sanitizedMessage struct {
	MsgID         json.RawMessage `json:"msg_id"`
	SanitizedText string          `json:"sanitized_text"`
	// DetectedLanguage is always empty: no language detection is done.
	DetectedLanguage string           `json:"detected_language"`
	AnalyzerResults  []analyzerResult `json:"analyzer_results"`
}

// analyzerResult describes one replacement. Start and End are code point
// offsets into the original text, as in ai-pii-service. OriginalText never
// holds the secret: Kong uses it to restore responses and in its logs.
type analyzerResult struct {
	Start            int    `json:"start"`
	End              int    `json:"end"`
	OriginalText     string `json:"original_text"`
	RedactText       string `json:"redact_text"`
	EntityType       string `json:"entity_type"`
	DetectedLanguage string `json:"detected_language"`
}

// jsonrpc serves llm.v1.sanitizePrompt. Every reply is HTTP 200 with errors in
// the JSON-RPC error object, which is what Kong reads.
func (h *handler) jsonrpc(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeRPCError(w, rpcNullID, rpcInvalidRequest, "Content-Type must be application/json")
		return
	}

	var raw json.RawMessage
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, h.maxBodyBytes))
	if err := dec.Decode(&raw); err != nil {
		writeRPCDecodeError(w, err)
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			writeRPCDecodeError(w, err)
			return
		}
		writeRPCError(w, rpcNullID, rpcParseError, "request body must contain a single JSON value")
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		// Batches and non-objects land here. Decoder errors can quote the
		// input, so the message stays generic.
		writeRPCError(w, rpcNullID, rpcInvalidRequest, "request must be a JSON-RPC 2.0 object")
		return
	}
	if !validID(req.ID) {
		writeRPCError(w, rpcNullID, rpcInvalidRequest, "id must be a string or a number")
		return
	}
	id := req.ID
	if req.JSONRPC != "2.0" {
		writeRPCError(w, id, rpcInvalidRequest, `jsonrpc must be "2.0"`)
		return
	}
	if req.Method != sanitizeMethod {
		writeRPCError(w, id, rpcMethodNotFound, "method not found")
		return
	}

	var params sanitizeParams
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Text == nil {
		writeRPCError(w, id, rpcInvalidParams, "params.text must be an array of {msg_id, text}")
		return
	}
	for _, m := range params.Text {
		if isNull(m.MsgID) || m.Text == nil {
			writeRPCError(w, id, rpcInvalidParams, "each params.text entry needs msg_id and text")
			return
		}
	}
	var entities []string
	if h.pii != nil {
		if params.Anonymize == nil {
			entities = slices.Clone(h.piiRPCDefault)
		} else {
			// Lenient: the categories come from Kong's configuration.
			// Those outside Options.PIICategories are dropped.
			entities, _ = entitiesFor(*params.Anonymize, false)
			entities = h.limitPII(entities)
		}
	}

	release, ok := h.admit()
	if !ok {
		writeRPCError(w, id, rpcServerBusy, "too many concurrent scans")
		return
	}
	defer release()

	ctx, cancel := context.WithTimeout(r.Context(), h.scanTimeout)
	defer cancel()

	body, err := h.inSlot(ctx, func() (any, error) {
		texts, err := h.sanitizeAll(ctx, params.Text, entities)
		if err != nil {
			return nil, err
		}
		return rpcResponse{JSONRPC: "2.0", ID: id, Result: sanitizeResultOf(texts, start)}, nil
	})
	if err != nil {
		code, msg := h.scanErrorRPC(r.Context(), err)
		writeRPCError(w, id, code, msg)
		return
	}
	writeJSONBytes(w, http.StatusOK, body)
}

// sanitizeResultOf is the result of a request whose messages are texts.
func sanitizeResultOf(texts []sanitizedMessage, start time.Time) sanitizeResult {
	result := sanitizeResult{
		Text:              texts,
		IdentifiedPII:     []string{},
		AnonymizedPII:     []string{},
		DetectedLanguages: []string{},
	}
	for _, m := range result.Text {
		for _, a := range m.AnalyzerResults {
			category := piiCredentials
			if a.EntityType != credentialEntity {
				category = categoryOf(a.EntityType)
			}
			result.IdentifiedPII = append(result.IdentifiedPII, category)
		}
	}
	slices.Sort(result.IdentifiedPII)
	result.IdentifiedPII = slices.Compact(result.IdentifiedPII)
	result.AnonymizedPII = slices.Clone(result.IdentifiedPII)
	result.Duration = time.Since(start).Milliseconds()
	return result
}

// sanitizeAll masks the messages the same way POST /v1/scan builds
// redacted_content. The caller holds a scan slot. The messages are scanned first, so that
// a secret found in one of them is also masked where it occurs verbatim in the
// others: the library reports a secret only where a rule matched its
// surroundings.
func (h *handler) sanitizeAll(ctx context.Context, msgs []sanitizeMessage, entities []string) ([]sanitizedMessage, error) {
	var err error
	found := make([]scanResult, len(msgs))
	secrets := make(map[string]string)
	for i, m := range msgs {
		if *m.Text == "" {
			continue
		}
		if found[i], err = h.scanBoth(ctx, *m.Text, "", entities); err != nil {
			return nil, err
		}
		for secret, rule := range found[i].secrets {
			if _, ok := secrets[secret]; !ok {
				secrets[secret] = rule
			}
		}
	}
	lit := newLiterals(secrets)
	out := make([]sanitizedMessage, 0, len(msgs))
	for i, m := range msgs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out = append(out, sanitize(m, found[i], lit))
	}
	return out, nil
}

// sanitize masks one message with what its scan found and lit.
func sanitize(m sanitizeMessage, found scanResult, lit *literals) sanitizedMessage {
	out := sanitizedMessage{MsgID: m.MsgID, SanitizedText: *m.Text, AnalyzerResults: []analyzerResult{}}
	if *m.Text == "" {
		return out
	}
	text, reps := redactContentSpans(*m.Text, found, lit)
	out.SanitizedText = text

	// Replacements are ordered, so code points are counted incrementally.
	bytePos, runePos := 0, 0
	toRunes := func(i int) int {
		runePos += utf8.RuneCountInString((*m.Text)[bytePos:i])
		bytePos = i
		return runePos
	}
	for _, rep := range reps {
		entity := credentialEntity
		if rep.pii {
			entity = rep.rule
		}
		out.AnalyzerResults = append(out.AnalyzerResults, analyzerResult{
			Start:        toRunes(rep.start),
			End:          toRunes(rep.end),
			OriginalText: redacted,
			RedactText:   rep.label,
			EntityType:   entity,
		})
	}
	return out
}

// scanErrorRPC maps a scan error to a JSON-RPC error, as scan does for HTTP.
func (h *handler) scanErrorRPC(reqCtx context.Context, err error) (int, string) {
	if reqCtx.Err() != nil {
		return rpcServerBusy, "scan canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return rpcServerBusy, "scan timed out"
	}
	if errors.As(err, new(*piiError)) {
		// Fail closed, like POST /v1/scan; the error is worth retrying.
		h.logger.Error("PII analysis failed", "error", err)
		return rpcServerBusy, "PII analysis failed"
	}
	// Scanners must not put request content in errors; only the message is
	// logged.
	h.logger.Error("scan failed", "error", err)
	return rpcInternalError, "scan failed"
}

// validID reports whether id is a JSON string or number. Null and missing ids
// (notifications) are not accepted: Kong always sends one and matches it.
func validID(id json.RawMessage) bool {
	id = bytes.TrimSpace(id)
	if len(id) == 0 {
		return false
	}
	switch c := id[0]; {
	case c == '"':
		return true
	case c == '-' || (c >= '0' && c <= '9'):
		return true
	}
	return false
}

func isNull(v json.RawMessage) bool {
	v = bytes.TrimSpace(v)
	return len(v) == 0 || bytes.Equal(v, rpcNullID)
}

func writeRPCDecodeError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeRPCError(w, rpcNullID, rpcInvalidRequest, "request body too large")
		return
	}
	writeRPCError(w, rpcNullID, rpcParseError, "invalid JSON request body")
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	writeJSON(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}})
}
