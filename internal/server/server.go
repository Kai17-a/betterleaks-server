// Package server implements the HTTP API on top of a secret Scanner.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/betterleaks/betterleaks/report"
)

// Default limits for POST /v1/scan.
const (
	DefaultMaxBodyBytes       int64 = 1 << 20
	DefaultMaxConcurrentScans       = 2
	DefaultMaxQueuedScans           = 32
	DefaultScanTimeout              = 30 * time.Second
)

// maxPathBytes limits the path of POST /v1/scan. Every finding echoes it twice
// (file and fingerprint), so the response grows with it times the findings.
const maxPathBytes = 1024

// checkEvery is how many findings are built between checks of the deadline.
const checkEvery = 256

const (
	// redactPercent fully masks secrets when redaction is requested.
	redactPercent = 100
	redacted      = "REDACTED"
)

// Rule is the public view of a detection rule.
type Rule struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
}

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

type scanRequest struct {
	Content string `json:"content"`
	Path    string `json:"path"`
	// Redact masks secrets in the findings. Nil means true.
	Redact *bool `json:"redact"`
	// PIICategories selects the personal data to mask. Nil means
	// defaultScanCategories.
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
	Rules []Rule `json:"rules"`
	Count int    `json:"count"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// Options configures the handler returned by New.
type Options struct {
	// MaxBodyBytes limits the scan request body. Zero or negative means
	// DefaultMaxBodyBytes.
	MaxBodyBytes int64
	// MaxConcurrentScans limits scans running at once; further requests
	// wait. Zero or negative means DefaultMaxConcurrentScans.
	MaxConcurrentScans int
	// MaxQueuedScans limits requests waiting for a scan slot; further
	// requests are rejected with 503. Zero means DefaultMaxQueuedScans and a
	// negative value disables queueing.
	MaxQueuedScans int
	// ScanTimeout bounds a single scan, including the time it waits for a
	// slot. Zero or negative means DefaultScanTimeout.
	ScanTimeout time.Duration
	// AllowedHosts lists host names or IPs accepted in the Host and Origin
	// headers in addition to localhost and loopback IPs.
	AllowedHosts []string
	// Logger receives access logs. Nil means slog.Default().
	Logger *slog.Logger
	// PII, when set, also finds personal data. Its failure fails the scan.
	PII PIIAnalyzer
	// PIICategories, when set, are the only PII categories masked, and the
	// ones masked when a request names none. Nil means every category, with
	// defaultScanCategories as the default of POST /v1/scan. Check it with
	// CheckPIICategories.
	PIICategories []string
}

type handler struct {
	scanner      Scanner
	maxBodyBytes int64
	scanTimeout  time.Duration
	// admitted holds every request that is scanning or waiting to scan;
	// scanSlots holds those actually scanning.
	admitted     chan struct{}
	scanSlots    chan struct{}
	allowedHosts map[string]struct{}
	logger       *slog.Logger
	pii          PIIAnalyzer
	// piiAllowed holds the entity types of Options.PIICategories, nil for
	// all. piiScanDefault and piiRPCDefault are masked when a request names
	// no categories.
	piiAllowed     []string
	piiScanDefault []string
	piiRPCDefault  []string
}

// New returns the API handler.
func New(scanner Scanner, opts Options) http.Handler {
	return newHandler(scanner, opts).routes()
}

func newHandler(scanner Scanner, opts Options) *handler {
	h := &handler{
		scanner:      scanner,
		maxBodyBytes: opts.MaxBodyBytes,
		scanTimeout:  opts.ScanTimeout,
		allowedHosts: make(map[string]struct{}, len(opts.AllowedHosts)),
		logger:       opts.Logger,
		pii:          opts.PII,
	}
	if opts.PIICategories != nil {
		// Checked by CheckPIICategories; an unknown name selects nothing.
		h.piiAllowed, _ = entitiesFor(opts.PIICategories, false)
		h.piiScanDefault = h.piiAllowed
		h.piiRPCDefault = h.piiAllowed
	} else {
		h.piiScanDefault, _ = entitiesFor(defaultScanCategories, true)
		h.piiRPCDefault = allPIIEntities()
	}
	if h.maxBodyBytes <= 0 {
		h.maxBodyBytes = DefaultMaxBodyBytes
	}
	if h.scanTimeout <= 0 {
		h.scanTimeout = DefaultScanTimeout
	}
	slots := opts.MaxConcurrentScans
	if slots <= 0 {
		slots = DefaultMaxConcurrentScans
	}
	queued := opts.MaxQueuedScans
	if queued == 0 {
		queued = DefaultMaxQueuedScans
	}
	h.scanSlots = make(chan struct{}, slots)
	h.admitted = make(chan struct{}, slots+max(queued, 0))
	for _, host := range opts.AllowedHosts {
		if host = normalizeHost(host); host != "" {
			h.allowedHosts[host] = struct{}{}
		}
	}
	if h.logger == nil {
		h.logger = slog.Default()
	}
	return h
}

func (h *handler) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", h.healthz)
	mux.HandleFunc("GET /v1/rules", h.rules)
	mux.HandleFunc("POST /v1/scan", h.scan)
	// Kong's ai-sanitizer always posts to the root path.
	mux.HandleFunc("POST /{$}", h.jsonrpc)
	return h.accessLog(h.guardOrigin(mux))
}

// guardOrigin rejects requests whose Host or Origin is not an expected local
// name. A page on another site that rebinds its DNS name to 127.0.0.1 still
// sends its own name in both headers, so this stops DNS rebinding and other
// browser-driven access. Clients that send no Origin (curl, scripts) pass.
func (h *handler) guardOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.hostAllowed(hostOnly(r.Host)) {
			writeError(w, http.StatusForbidden, "host not allowed")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || !h.hostAllowed(u.Hostname()) {
				writeError(w, http.StatusForbidden, "origin not allowed")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (h *handler) hostAllowed(host string) bool {
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	_, ok := h.allowedHosts[host]
	return ok
}

// hostOnly strips an optional port from a Host header value.
func hostOnly(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return hostport
}

func normalizeHost(host string) string {
	host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func (h *handler) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *handler) rules(w http.ResponseWriter, _ *http.Request) {
	rules := h.scanner.Rules()
	if rules == nil {
		rules = []Rule{}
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
		if entities, err = entitiesFor(*req.PIICategories, true); err == nil {
			err = h.checkPIIAllowed(*req.PIICategories)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		entities = h.limitPII(entities)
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

// inSlot runs build in a scan slot and encodes its result as JSON there too:
// masking, building and encoding the response grow with the content as much
// as the scan does. The deadline of ctx covers all of it; only writing the
// encoded response, which waits on the client, happens after the slot is
// freed.
func (h *handler) inSlot(ctx context.Context, build func() (any, error)) ([]byte, error) {
	release, err := h.acquireSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	v, err := build()
	if err != nil {
		return nil, err
	}
	body, err := encodeJSON(v)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return body, nil
}

// buildScanResponse turns what a scan found into the response. It stops with
// the context's error once the context is done.
func buildScanResponse(ctx context.Context, req scanRequest, found scanResult) (scanResponse, error) {
	redact := req.Redact == nil || *req.Redact
	lit := newLiterals(found.secrets)
	// Every finding has the same file; mask the secrets in it once.
	files := make(map[string]string)
	findings := make([]Finding, 0, len(found.detections))
	for i, d := range found.detections {
		if i%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return scanResponse{}, err
			}
		}
		findings = append(findings, toFinding(d.finding, redact, lit, files))
	}
	if err := ctx.Err(); err != nil {
		return scanResponse{}, err
	}
	pii := piiFindings(req.Content, found.pii)
	// Masking grows with the content; inSlot checks the deadline after it.
	return scanResponse{
		Detected:        len(findings) > 0 || len(pii) > 0,
		RedactedContent: redactContent(req.Content, found, lit),
		Findings:        findings,
		Count:           len(findings),
		PIIFindings:     pii,
		PIICount:        len(pii),
	}, nil
}

// admit takes a place among the requests that are scanning or waiting to
// scan. It fails at once when there is none; call release when done.
func (h *handler) admit() (release func(), ok bool) {
	select {
	case h.admitted <- struct{}{}:
		return func() { <-h.admitted }, true
	default:
		return nil, false
	}
}

// piiError marks a failure of the PII analyzer.
type piiError struct{ err error }

func (e *piiError) Error() string { return "PII analysis: " + e.err.Error() }
func (e *piiError) Unwrap() error { return e.err }

// acquireSlot waits for a scan slot. Call release when done with it.
func (h *handler) acquireSlot(ctx context.Context) (release func(), err error) {
	select {
	case h.scanSlots <- struct{}{}:
		return func() { <-h.scanSlots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// scanBoth scans content for secrets and, when entities is not empty, for
// personal data of those types. The two run side by side. The caller holds a
// scan slot.
func (h *handler) scanBoth(ctx context.Context, content, path string, entities []string) (scanResult, error) {
	if h.pii == nil || len(entities) == 0 {
		return scanContent(ctx, h.scanner, content, path)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type piiResult struct {
		ents []PIIEntity
		err  error
	}
	piiDone := make(chan piiResult, 1)
	go func() {
		ents, err := h.pii.Analyze(ctx, content, entities)
		piiDone <- piiResult{ents, err}
	}()

	res, err := scanContent(ctx, h.scanner, content, path)
	if err != nil {
		cancel()
		<-piiDone
		return scanResult{}, err
	}
	p := <-piiDone
	if p.err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return scanResult{}, ctxErr
		}
		return scanResult{}, &piiError{p.err}
	}
	res.pii = p.ents
	return res, nil
}

// toFinding converts a library finding. files caches the redacted file names.
func toFinding(f report.Finding, redact bool, lit *literals, files map[string]string) Finding {
	confidence := f.Attributes[confidenceAttr]
	if redact {
		// The caller-supplied path is echoed in file and fingerprint; mask
		// every detected secret there in case the path itself contains one.
		file, ok := files[f.File]
		if !ok {
			file = lit.redact(f.File)
			files[f.File] = file
		}
		f.File = file
		f.Fingerprint = lit.redact(f.Fingerprint)
		if f.Secret != "" {
			f.File = strings.ReplaceAll(f.File, f.Secret, redacted)
			f.Fingerprint = strings.ReplaceAll(f.Fingerprint, f.Secret, redacted)
		}
		f.Redact(redactPercent)
		// Redact only masks this finding's secret inside the match; the match
		// can span other credentials (e.g. a whole connection URI).
		f.Match = redacted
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

func writeDecodeError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	// Decoder errors can quote parts of the input, so keep the message generic.
	writeError(w, http.StatusBadRequest, "invalid JSON request body")
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := encodeJSON(v)
	if err != nil {
		// Only the response types of this package are encoded.
		status, body = http.StatusInternalServerError, []byte(`{"error":"encode response"}`+"\n")
	}
	writeJSONBytes(w, status, body)
}

// encodeJSON encodes v as one line of JSON, without HTML escaping.
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeJSONBytes(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// accessLog logs method, path, status and duration. It never logs bodies.
func (h *handler) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		h.logger.Info("request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration", time.Since(start),
		)
	})
}
