package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/betterleaks/betterleaks/report"

	"betterleaks-server/internal/pii"
	"betterleaks-server/internal/scan"
)

// maxPathBytes limits the path of POST /v1/scan. Every finding echoes it twice
// (file and fingerprint), so the response grows with it times the findings.
const maxPathBytes = 1024

// checkEvery is how many findings are built between checks of the deadline.
const checkEvery = 256

// redactPercent fully masks secrets when redaction is requested.
const redactPercent = 100

const confidenceAttr = "confidence"

// Finding is the public view of a detected secret. It deliberately omits the
// scanned fragment so responses never echo the whole input back.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Description string   `json:"description"`
	StartLine   int      `json:"start_line"`
	EndLine     int      `json:"end_line"`
	StartColumn int      `json:"start_column"`
	EndColumn   int      `json:"end_column"`
	Match       string   `json:"match"`
	Secret      string   `json:"secret"`
	File        string   `json:"file"`
	Entropy     float32  `json:"entropy"`
	Confidence  string   `json:"confidence"`
	Tags        []string `json:"tags"`
	Fingerprint string   `json:"fingerprint"`
}

// PIIFinding is the public view of personal data found by POST /v1/scan. It
// never holds the value. Lines and columns are as in Finding: 1-based, byte
// columns, end inclusive.
type PIIFinding struct {
	EntityType  string  `json:"entity_type"`
	Score       float64 `json:"score"`
	StartLine   int     `json:"start_line"`
	EndLine     int     `json:"end_line"`
	StartColumn int     `json:"start_column"`
	EndColumn   int     `json:"end_column"`
}

type scanRequest struct {
	Content string `json:"content"`
	Path    string `json:"path"`
	// Redact masks secrets in the findings. Nil means true.
	Redact *bool `json:"redact"`
	// PIICategories selects the personal data to mask. Nil means
	// the server's default categories.
	PIICategories *[]string `json:"pii_categories"`
}

type scanResponse struct {
	// Detected reports whether any secret or personal data was found.
	Detected bool `json:"detected"`
	// RedactedContent is the content with every detected secret replaced by
	// a "[REDACTED:<rule id>]" placeholder and all personal data by
	// "[REDACTED:<entity type>]".
	RedactedContent string       `json:"redacted_content"`
	Findings        []Finding    `json:"findings"`
	Count           int          `json:"count"`
	PIIFindings     []PIIFinding `json:"pii_findings"`
	PIICount        int          `json:"pii_count"`
}

type rulesResponse struct {
	Rules []scan.Rule `json:"rules"`
	Count int         `json:"count"`
}

func (h *handler) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *handler) rules(w http.ResponseWriter, _ *http.Request) {
	rules := h.scanner.Rules()
	if rules == nil {
		rules = []scan.Rule{}
	}
	writeJSON(w, http.StatusOK, rulesResponse{Rules: rules, Count: len(rules)})
}

func (h *handler) scan(w http.ResponseWriter, r *http.Request) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	var req scanRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, h.maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeDecodeError(w, err)
		return
	}
	// Reject trailing data after the JSON object.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			writeDecodeError(w, err)
			return
		}
		writeError(w, http.StatusBadRequest, "request body must contain a single JSON object")
		return
	}
	if req.Content == "" {
		writeError(w, http.StatusBadRequest, "content is required")
		return
	}

	// betterleaks skips fragments whose path equals its config path, and the
	// default config has an empty path, which cleans to ".". Such a path would
	// silently disable detection.
	if req.Path != "" && filepath.ToSlash(filepath.Clean(req.Path)) == "." {
		writeError(w, http.StatusBadRequest, "path must name a file")
		return
	}
	if len(req.Path) > maxPathBytes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("path must be at most %d bytes", maxPathBytes))
		return
	}

	var entities []string
	switch {
	case req.PIICategories != nil && h.pii == nil:
		writeError(w, http.StatusBadRequest, "pii_categories requires PII detection, which is not enabled")
		return
	case req.PIICategories != nil:
		if entities, err = h.piiCatalog.EntitiesFor(*req.PIICategories, true); err == nil {
			err = h.piiCatalog.CheckAllowed(h.piiAllowed, *req.PIICategories)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		entities = pii.Limit(h.piiAllowed, entities)
	case h.pii != nil:
		entities = slices.Clone(h.piiScanDefault)
	}

	// Join the queue only once the request is fully read and validated: a
	// client that sends its body slowly must not be able to hold a place.
	release, ok := h.admit()
	if !ok {
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "too many concurrent scans")
		return
	}
	defer release()

	ctx, cancel := context.WithTimeout(r.Context(), h.scanTimeout)
	defer cancel()

	body, err := h.scanAndRespond(ctx, req, entities)
	if err != nil {
		if r.Context().Err() != nil {
			writeError(w, http.StatusServiceUnavailable, "scan canceled")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusServiceUnavailable, "scan timed out")
			return
		}
		if errors.As(err, new(*piiError)) {
			// Fail closed: without PII analysis the content is not masked.
			h.logger.Error("PII analysis failed", "error", err)
			writeError(w, http.StatusServiceUnavailable, "PII analysis failed")
			return
		}
		// The error text is not returned or logged with details beyond its
		// message; scanners must not put request content in errors.
		h.logger.Error("scan failed", "error", err)
		writeError(w, http.StatusInternalServerError, "scan failed")
		return
	}
	writeJSONBytes(w, http.StatusOK, body)
}

// scanAndRespond scans the content of req and encodes the response.
func (h *handler) scanAndRespond(ctx context.Context, req scanRequest, entities []string) ([]byte, error) {
	return h.inSlot(ctx, func() (any, error) {
		found, err := h.scanBoth(ctx, req.Content, req.Path, entities)
		if err != nil {
			return nil, err
		}
		return buildScanResponse(ctx, req, found)
	})
}

// buildScanResponse turns what a scan found into the response. It stops with
// the context's error once the context is done.
func buildScanResponse(ctx context.Context, req scanRequest, found scanned) (scanResponse, error) {
	redact := req.Redact == nil || *req.Redact
	lit := scan.NewLiterals(found.Secrets)
	// Every finding has the same file; mask the secrets in it once.
	files := make(map[string]string)
	findings := make([]Finding, 0, len(found.Detections))
	for i, d := range found.Detections {
		if i%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return scanResponse{}, err
			}
		}
		findings = append(findings, toFinding(d.Finding, redact, lit, files))
	}
	if err := ctx.Err(); err != nil {
		return scanResponse{}, err
	}
	piiFound := piiFindings(req.Content, found.pii)
	// Masking grows with the content; inSlot checks the deadline after it.
	return scanResponse{
		Detected:        len(findings) > 0 || len(piiFound) > 0,
		RedactedContent: redactContent(req.Content, found, lit),
		Findings:        findings,
		Count:           len(findings),
		PIIFindings:     piiFound,
		PIICount:        len(piiFound),
	}, nil
}

// toFinding converts a library finding. files caches the redacted file names.
func toFinding(f report.Finding, redact bool, lit *scan.Literals, files map[string]string) Finding {
	confidence := f.Attributes[confidenceAttr]
	if redact {
		// The caller-supplied path is echoed in file and fingerprint; mask
		// every detected secret there in case the path itself contains one.
		file, ok := files[f.File]
		if !ok {
			file = lit.Redact(f.File)
			files[f.File] = file
		}
		f.File = file
		f.Fingerprint = lit.Redact(f.Fingerprint)
		if f.Secret != "" {
			f.File = strings.ReplaceAll(f.File, f.Secret, scan.Redacted)
			f.Fingerprint = strings.ReplaceAll(f.Fingerprint, f.Secret, scan.Redacted)
		}
		f.Redact(redactPercent)
		// Redact only masks this finding's secret inside the match; the match
		// can span other credentials (e.g. a whole connection URI).
		f.Match = scan.Redacted
	}
	tags := f.Tags
	if tags == nil {
		tags = []string{}
	}
	return Finding{
		RuleID:      f.RuleID,
		Description: f.Description,
		StartLine:   f.StartLine,
		EndLine:     f.EndLine,
		StartColumn: f.StartColumn,
		EndColumn:   f.EndColumn,
		Match:       f.Match,
		Secret:      f.Secret,
		File:        f.File,
		Entropy:     f.Entropy,
		Confidence:  confidence,
		Tags:        tags,
		Fingerprint: f.Fingerprint,
	}
}

// piiFindings converts entities into their public view.
func piiFindings(content string, ents []pii.Entity) []PIIFinding {
	out := make([]PIIFinding, 0, len(ents))
	if len(ents) == 0 {
		return out
	}
	// In text order, whatever order the PII service returned them in.
	ents = slices.Clone(ents)
	slices.SortStableFunc(ents, func(a, b pii.Entity) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	starts := scan.LineStarts(content)
	for _, e := range ents {
		last := e.End - 1
		startLine := sort.SearchInts(starts, e.Start+1) - 1
		endLine := sort.SearchInts(starts, last+1) - 1
		out = append(out, PIIFinding{
			EntityType:  e.Type,
			Score:       e.Score,
			StartLine:   startLine + 1,
			StartColumn: e.Start - starts[startLine] + 1,
			EndLine:     endLine + 1,
			EndColumn:   last - starts[endLine] + 1,
		})
	}
	return out
}
