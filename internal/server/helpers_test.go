package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/betterleaks/betterleaks/report"

	"betterleaks-server/internal/pii"
	"betterleaks-server/internal/scan"
)

// testSecret is assembled at runtime so no literal token sits in the repo.
var testSecret = "ghp_" + "x9Kd2LmQ7vRt4Yp8" + "Zs1Wn6Bc3Hf5Jg0Aa2Ee"

var (
	realScannerOnce sync.Once
	realScanner     *scan.BetterleaksScanner
	realScannerErr  error
)

func newRealHandler(t *testing.T, opts Options) http.Handler {
	t.Helper()
	realScannerOnce.Do(func() {
		realScanner, realScannerErr = scan.NewBetterleaksScanner(context.Background(), "")
	})
	if realScannerErr != nil {
		t.Fatalf("NewBetterleaksScanner: %v", realScannerErr)
	}
	opts.Logger = discardLogger()
	return New(realScanner, opts)
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type fakeScanner struct {
	findings []report.Finding
	err      error
	// scan, when set, replaces the canned result.
	scan func(ctx context.Context) ([]report.Finding, error)
}

func (f fakeScanner) ScanFragment(ctx context.Context, _, _ string, _ bool) ([]report.Finding, error) {
	if f.scan != nil {
		return f.scan(ctx)
	}
	return f.findings, f.err
}

func (f fakeScanner) Rules() []scan.Rule { return nil }

func ptr[T any](v T) *T { return &v }

func scanBody(t *testing.T, req scanRequest) string {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func do(h http.Handler, method, target, contentType, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Host = "127.0.0.1:8080"
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return v
}

// fakePII reports every occurrence of the values it knows.
type fakePII struct {
	values map[string]string // value -> entity type
	err    error

	mu    sync.Mutex
	calls [][]string // entities of each call
}

func (f *fakePII) Analyze(_ context.Context, text string, entities []string) ([]pii.Entity, error) {
	f.mu.Lock()
	f.calls = append(f.calls, slices.Clone(entities))
	f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	var out []pii.Entity
	for v, typ := range f.values {
		if !slices.Contains(entities, typ) {
			continue
		}
		for i := 0; ; {
			j := strings.Index(text[i:], v)
			if j < 0 {
				break
			}
			out = append(out, pii.Entity{Type: typ, Start: i + j, End: i + j + len(v), Score: 0.85})
			i += j + len(v)
		}
	}
	return out, nil
}

func (f *fakePII) lastCall(t *testing.T) []string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		t.Fatal("PII analyzer was not called")
	}
	return f.calls[len(f.calls)-1]
}

func newPIIHandler(t *testing.T, analyzer pii.Analyzer) http.Handler {
	t.Helper()
	realScannerOnce.Do(func() {
		realScanner, realScannerErr = scan.NewBetterleaksScanner(context.Background(), "")
	})
	if realScannerErr != nil {
		t.Fatal(realScannerErr)
	}
	return New(realScanner, Options{Logger: discardLogger(), PII: analyzer})
}

var testPII = map[string]string{
	"山田太郎":             "PERSON",
	"090-1234-5678":    "PHONE_NUMBER",
	"taro@example.com": "EMAIL_ADDRESS",
	"2026年12月16日":      "DATE_TIME",
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newPIIHandlerWithCategories(t *testing.T, analyzer pii.Analyzer, categories []string) http.Handler {
	t.Helper()
	if err := pii.BuiltinCategories().Check(categories); err != nil {
		t.Fatal(err)
	}
	return newRealHandler(t, Options{PII: analyzer, PIICategories: categories})
}

// postScan posts content to a real handler and returns the decoded response.
func postScan(t *testing.T, req scanRequest) scanResponse {
	t.Helper()
	rec := do(newRealHandler(t, Options{MaxBodyBytes: 8 << 20}), http.MethodPost, "/v1/scan", "application/json", scanBody(t, req))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %.200s", rec.Code, rec.Body.String())
	}
	return decode[scanResponse](t, rec)
}

// at returns the text a finding's position points at.
func at(content string, f Finding) string {
	starts := scan.LineStarts(content)
	return content[starts[f.StartLine-1]+f.StartColumn-1 : starts[f.EndLine-1]+f.EndColumn]
}
