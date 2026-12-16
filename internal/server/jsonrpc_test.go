package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/report"

	"betterleaks-server/internal/scan"
)

// rpcTestResponse mirrors the JSON-RPC response with the id kept raw so tests
// can check that it is echoed byte for byte.
type rpcTestResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  *struct {
		Text []struct {
			MsgID           json.RawMessage `json:"msg_id"`
			SanitizedText   string          `json:"sanitized_text"`
			AnalyzerResults []struct {
				Start        int    `json:"start"`
				End          int    `json:"end"`
				OriginalText string `json:"original_text"`
				RedactText   string `json:"redact_text"`
				EntityType   string `json:"entity_type"`
			} `json:"analyzer_results"`
		} `json:"text"`
		IdentifiedPII []string `json:"identified_pii"`
		AnonymizedPII []string `json:"anonymized_pii"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func sanitizeBody(t *testing.T, id any, texts ...string) string {
	t.Helper()
	msgs := make([]map[string]any, 0, len(texts))
	for i, text := range texts {
		msgs = append(msgs, map[string]any{"msg_id": i + 1, "text": text})
	}
	b, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  sanitizeMethod,
		"params": map[string]any{
			"text":            msgs,
			"anonymize":       []string{"credentials"},
			"custom_patterns": nil,
			"options":         map[string]any{"redact_type": "placeholder"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func rpc(t *testing.T, h http.Handler, body string) rpcTestResponse {
	t.Helper()
	rec := do(h, http.MethodPost, "/", "application/json", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	return decode[rpcTestResponse](t, rec)
}

func TestSanitizePrompt(t *testing.T) {
	h := newRealHandler(t, Options{})
	prose := "デプロイ時はトークン" + testSecret + "を使ってください。"
	rec := do(h, http.MethodPost, "/", "application/json", sanitizeBody(t, 7, prose, "hello"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), testSecret) {
		t.Fatalf("response contains the secret: %s", rec.Body.String())
	}
	resp := decode[rpcTestResponse](t, rec)
	if resp.JSONRPC != "2.0" || string(resp.ID) != "7" || resp.Error != nil || resp.Result == nil {
		t.Fatalf("unexpected envelope: %s", rec.Body.String())
	}
	if len(resp.Result.Text) != 2 {
		t.Fatalf("text has %d entries, want 2", len(resp.Result.Text))
	}

	m := resp.Result.Text[0]
	if string(m.MsgID) != "1" {
		t.Errorf("msg_id = %s, want 1", m.MsgID)
	}
	want := "デプロイ時はトークン[REDACTED:github-pat]を使ってください。"
	if m.SanitizedText != want {
		t.Errorf("sanitized_text = %q, want %q", m.SanitizedText, want)
	}
	if len(m.AnalyzerResults) != 1 {
		t.Fatalf("analyzer_results = %+v, want 1 entry", m.AnalyzerResults)
	}
	a := m.AnalyzerResults[0]
	start := utf8.RuneCountInString("デプロイ時はトークン")
	if a.Start != start || a.End != start+len(testSecret) {
		t.Errorf("start, end = %d, %d, want %d, %d (code points)", a.Start, a.End, start, start+len(testSecret))
	}
	if a.OriginalText != scan.Redacted || a.RedactText != "[REDACTED:github-pat]" || a.EntityType == "" {
		t.Errorf("analyzer result = %+v", a)
	}

	m = resp.Result.Text[1]
	if string(m.MsgID) != "2" || m.SanitizedText != "hello" {
		t.Errorf("second message = %+v", m)
	}
	if !strings.Contains(rec.Body.String(), `"analyzer_results":[]`) {
		t.Errorf("clean message must have analyzer_results [], body = %s", rec.Body.String())
	}
	if strings.Join(resp.Result.IdentifiedPII, ",") != "credentials" || strings.Join(resp.Result.AnonymizedPII, ",") != "credentials" {
		t.Errorf("identified_pii = %v, anonymized_pii = %v", resp.Result.IdentifiedPII, resp.Result.AnonymizedPII)
	}
}

// sanitized_text must be exactly what POST /v1/scan returns as
// redacted_content, including repeated secrets and window boundaries.
func TestSanitizePromptMatchesRedactedContent(t *testing.T) {
	password := "Xk9vQ2mLp7" + "Rt4Zs8"
	across := strings.Repeat("a", scan.WindowBytes-10) + "\ntoken = \"" + testSecret + "\"\n"
	contents := []string{
		testSecret + " and again " + testSecret,
		"postgres://svc_app:" + password + "@db.prod.acme-corp.io:5432/app\nつまり " + password + " が漏れています",
		across,
	}
	h := newRealHandler(t, Options{MaxBodyBytes: 8 << 20})
	resp := rpc(t, h, sanitizeBody(t, 1, contents...))
	if resp.Result == nil {
		t.Fatalf("no result: %+v", resp.Error)
	}
	for i, c := range contents {
		want := postScan(t, scanRequest{Content: c}).RedactedContent
		got := resp.Result.Text[i]
		if got.SanitizedText != want {
			t.Errorf("message %d: sanitized_text =\n%.200q\nwant\n%.200q", i+1, got.SanitizedText, want)
		}
		if strings.Contains(got.SanitizedText, testSecret) || strings.Contains(got.SanitizedText, password) {
			t.Errorf("message %d still contains a secret", i+1)
		}
		// Every placeholder in the text has an analyzer result, and its
		// range covers what was replaced.
		if n := strings.Count(got.SanitizedText, "[REDACTED"); n != len(got.AnalyzerResults) {
			t.Errorf("message %d: %d placeholders, %d analyzer results", i+1, n, len(got.AnalyzerResults))
		}
		runes := []rune(c)
		for _, a := range got.AnalyzerResults {
			if a.Start < 0 || a.End > len(runes) || a.Start >= a.End {
				t.Errorf("message %d: bad range %d..%d", i+1, a.Start, a.End)
			}
		}
	}
}

func TestSanitizePromptNoFindings(t *testing.T) {
	resp := rpc(t, newRealHandler(t, Options{}), sanitizeBody(t, 1, "普通の文章です。", ""))
	if resp.Result == nil {
		t.Fatalf("no result: %+v", resp.Error)
	}
	if len(resp.Result.IdentifiedPII) != 0 || len(resp.Result.AnonymizedPII) != 0 {
		t.Errorf("identified_pii = %v, anonymized_pii = %v, want empty", resp.Result.IdentifiedPII, resp.Result.AnonymizedPII)
	}
	if resp.Result.Text[0].SanitizedText != "普通の文章です。" || resp.Result.Text[1].SanitizedText != "" {
		t.Errorf("text = %+v", resp.Result.Text)
	}
}

func TestSanitizePromptEchoesID(t *testing.T) {
	for _, id := range []any{"req-1", 0, 12345678901} {
		resp := rpc(t, newRealHandler(t, Options{}), sanitizeBody(t, id, "hello"))
		want, _ := json.Marshal(id)
		if string(resp.ID) != string(want) {
			t.Errorf("id = %s, want %s", resp.ID, want)
		}
	}
}

func TestSanitizePromptErrors(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
		code        int
		id          string
	}{
		{"invalid json", "application/json", `{"jsonrpc":`, rpcParseError, "null"},
		{"trailing data", "application/json", sanitizeBody(t, 1, "a") + "{}", rpcParseError, "null"},
		{"batch", "application/json", `[` + sanitizeBody(t, 1, "a") + `]`, rpcInvalidRequest, "null"},
		{"wrong version", "application/json", `{"jsonrpc":"1.0","id":3,"method":"llm.v1.sanitizePrompt","params":{"text":[]}}`, rpcInvalidRequest, "3"},
		{"missing id", "application/json", `{"jsonrpc":"2.0","method":"llm.v1.sanitizePrompt","params":{"text":[]}}`, rpcInvalidRequest, "null"},
		{"object id", "application/json", `{"jsonrpc":"2.0","id":{},"method":"llm.v1.sanitizePrompt","params":{"text":[]}}`, rpcInvalidRequest, "null"},
		{"unknown method", "application/json", `{"jsonrpc":"2.0","id":"x","method":"llm.v1.other","params":{"text":[]}}`, rpcMethodNotFound, `"x"`},
		{"missing params", "application/json", `{"jsonrpc":"2.0","id":4,"method":"llm.v1.sanitizePrompt"}`, rpcInvalidParams, "4"},
		{"text not array", "application/json", `{"jsonrpc":"2.0","id":5,"method":"llm.v1.sanitizePrompt","params":{"text":"hi"}}`, rpcInvalidParams, "5"},
		{"missing msg_id", "application/json", `{"jsonrpc":"2.0","id":6,"method":"llm.v1.sanitizePrompt","params":{"text":[{"text":"hi"}]}}`, rpcInvalidParams, "6"},
		{"wrong content type", "text/plain", sanitizeBody(t, 1, "a"), rpcInvalidRequest, "null"},
		{"too large", "application/json", sanitizeBody(t, 1, strings.Repeat("a", 2048)), rpcInvalidRequest, "null"},
	}
	h := newRealHandler(t, Options{MaxBodyBytes: 1024})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(h, http.MethodPost, "/", tt.contentType, tt.body)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			resp := decode[rpcTestResponse](t, rec)
			if resp.Error == nil || resp.Result != nil {
				t.Fatalf("want an error response, got %s", rec.Body.String())
			}
			if resp.Error.Code != tt.code || resp.Error.Message == "" {
				t.Errorf("error = %+v, want code %d", resp.Error, tt.code)
			}
			if string(resp.ID) != tt.id {
				t.Errorf("id = %s, want %s", resp.ID, tt.id)
			}
		})
	}
}

func TestSanitizePromptScannerError(t *testing.T) {
	h := New(fakeScanner{err: errors.New("boom " + testSecret)}, Options{Logger: discardLogger()})
	rec := do(h, http.MethodPost, "/", "application/json", sanitizeBody(t, 9, "hello"))
	resp := decode[rpcTestResponse](t, rec)
	if rec.Code != http.StatusOK || resp.Error == nil || resp.Error.Code != rpcInternalError || string(resp.ID) != "9" {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), testSecret) {
		t.Fatal("error leaks scanner error text")
	}
}

func TestSanitizePromptBusy(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	sc := fakeScanner{scan: func(ctx context.Context) ([]report.Finding, error) {
		started <- struct{}{}
		<-release
		return nil, nil
	}}
	h := New(sc, Options{Logger: discardLogger(), MaxConcurrentScans: 1, MaxQueuedScans: -1})
	done := make(chan struct{})
	go func() {
		defer close(done)
		do(h, http.MethodPost, "/", "application/json", sanitizeBody(t, 1, "hello"))
	}()
	<-started
	resp := rpc(t, h, sanitizeBody(t, 2, "hello"))
	close(release)
	<-done
	if resp.Error == nil || resp.Error.Code != rpcServerBusy || string(resp.ID) != "2" {
		t.Fatalf("want busy error, got %+v", resp.Error)
	}
}

func TestRootOnlyAcceptsPost(t *testing.T) {
	h := newRealHandler(t, Options{})
	if rec := do(h, http.MethodGet, "/", "", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET / status = %d, want 405", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/other", "application/json", sanitizeBody(t, 1, "a")); rec.Code != http.StatusNotFound {
		t.Errorf("POST /other status = %d, want 404", rec.Code)
	}
}

// A secret found in one message is masked where it occurs verbatim in the
// other messages of the request, as POST /v1/scan does within one content.
func TestSanitizePromptMasksSecretsAcrossMessages(t *testing.T) {
	password := "Xk9vQ2mLp7" + "Rt4Zs8"
	h := newRealHandler(t, Options{})
	resp := rpc(t, h, sanitizeBody(t, 1,
		"postgres://svc_app:"+password+"@db.prod.acme-corp.io:5432/app",
		"the password was "+password,
	))
	if resp.Result == nil {
		t.Fatalf("no result: %+v", resp.Error)
	}
	second := resp.Result.Text[1]
	if want := "the password was [REDACTED:generic-credential-uri]"; second.SanitizedText != want {
		t.Errorf("sanitized_text = %q, want %q", second.SanitizedText, want)
	}
	if len(second.AnalyzerResults) != 1 || second.AnalyzerResults[0].Start != 17 {
		t.Errorf("analyzer_results = %+v", second.AnalyzerResults)
	}
}
