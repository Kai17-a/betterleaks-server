package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"betterleaks-server/internal/pii"
	"betterleaks-server/internal/scan"
)

type piiScanResponse struct {
	Detected        bool         `json:"detected"`
	RedactedContent string       `json:"redacted_content"`
	Findings        []Finding    `json:"findings"`
	Count           int          `json:"count"`
	PIIFindings     []PIIFinding `json:"pii_findings"`
	PIICount        int          `json:"pii_count"`
}

func scanPII(t *testing.T, h http.Handler, body string) piiScanResponse {
	t.Helper()
	rec := do(h, http.MethodPost, "/v1/scan", "application/json", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	return decode[piiScanResponse](t, rec)
}

func TestScanMasksPII(t *testing.T) {
	fake := &fakePII{values: testPII}
	h := newPIIHandler(t, fake)
	content := "担当は山田太郎です。\n電話は090-1234-5678、トークンは" + testSecret + "、日付は2026年12月16日。"
	resp := scanPII(t, h, `{"content":`+string(must(json.Marshal(content)))+`}`)

	want := "担当は[REDACTED:PERSON]です。\n電話は[REDACTED:PHONE_NUMBER]、トークンは[REDACTED:github-pat]、日付は2026年12月16日。"
	if resp.RedactedContent != want {
		t.Errorf("redacted_content =\n%q\nwant\n%q", resp.RedactedContent, want)
	}
	if !resp.Detected || resp.Count != 1 || resp.PIICount != 2 || len(resp.PIIFindings) != 2 {
		t.Fatalf("response = %+v", resp)
	}
	// Dates and URLs are not masked by default.
	if slices.Contains(fake.lastCall(t), "DATE_TIME") || slices.Contains(fake.lastCall(t), "URL") {
		t.Errorf("default entities = %v", fake.lastCall(t))
	}
	p := resp.PIIFindings[1]
	if p.EntityType != "PHONE_NUMBER" || p.StartLine != 2 || p.EndLine != 2 {
		t.Errorf("phone finding = %+v", p)
	}
	line2 := strings.Split(content, "\n")[1]
	if got := line2[p.StartColumn-1 : p.EndColumn]; got != "090-1234-5678" {
		t.Errorf("columns point at %q", got)
	}
	if strings.Contains(string(must(json.Marshal(resp.PIIFindings))), "山田") {
		t.Error("pii_findings must not echo the value")
	}
}

func TestScanPIIOnlyIsDetected(t *testing.T) {
	resp := scanPII(t, newPIIHandler(t, &fakePII{values: testPII}), `{"content":"山田太郎です"}`)
	if !resp.Detected || resp.Count != 0 || resp.PIICount != 1 || resp.RedactedContent != "[REDACTED:PERSON]です" {
		t.Errorf("response = %+v", resp)
	}
}

func TestScanCredentialWinsOverlap(t *testing.T) {
	// The NER model can read a token as a name; the credential label wins.
	fake := &fakePII{values: map[string]string{"は" + testSecret[:10]: "PERSON"}}
	resp := scanPII(t, newPIIHandler(t, fake), `{"content":"トークンは`+testSecret+`です"}`)
	if resp.RedactedContent != "トークン[REDACTED:github-pat]です" {
		t.Errorf("redacted_content = %q", resp.RedactedContent)
	}
}

func TestScanPIICategories(t *testing.T) {
	fake := &fakePII{values: testPII}
	h := newPIIHandler(t, fake)
	resp := scanPII(t, h, `{"content":"山田太郎 taro@example.com 2026年12月16日","pii_categories":["email","date"]}`)
	if resp.RedactedContent != "山田太郎 [REDACTED:EMAIL_ADDRESS] [REDACTED:DATE_TIME]" {
		t.Errorf("redacted_content = %q", resp.RedactedContent)
	}
	if got := fake.lastCall(t); !slices.Equal(got, []string{"DATE_TIME", "EMAIL_ADDRESS"}) {
		t.Errorf("entities = %v", got)
	}

	scanPII(t, h, `{"content":"x","pii_categories":["all"]}`)
	if got := fake.lastCall(t); !slices.Contains(got, "DATE_TIME") || !slices.Contains(got, "URL") || !slices.Contains(got, "PERSON") {
		t.Errorf("all entities = %v", got)
	}

	n := len(fake.calls)
	resp = scanPII(t, h, `{"content":"山田太郎","pii_categories":[]}`)
	if resp.RedactedContent != "山田太郎" || len(fake.calls) != n {
		t.Errorf("empty categories must skip PII analysis: %+v", resp)
	}

	rec := do(h, http.MethodPost, "/v1/scan", "application/json", `{"content":"x","pii_categories":["nope"]}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown category status = %d", rec.Code)
	}
}

func TestScanPIICategoriesWithoutPII(t *testing.T) {
	rec := do(newRealHandler(t, Options{}), http.MethodPost, "/v1/scan", "application/json", `{"content":"x","pii_categories":["email"]}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
	resp := scanPII(t, newRealHandler(t, Options{}), `{"content":"山田太郎"}`)
	if resp.PIIFindings == nil || resp.PIICount != 0 {
		t.Errorf("pii_findings must be [] without PII analysis: %+v", resp)
	}
}

func TestScanPIIErrorFailsClosed(t *testing.T) {
	h := newPIIHandler(t, &fakePII{err: errors.New("boom 山田太郎")})
	rec := do(h, http.MethodPost, "/v1/scan", "application/json", `{"content":"山田太郎です"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "山田") {
		t.Errorf("body leaks content: %s", rec.Body.String())
	}
}

func sanitizeBodyAnonymize(t *testing.T, anonymize any, texts ...string) string {
	t.Helper()
	msgs := make([]map[string]any, 0, len(texts))
	for i, text := range texts {
		msgs = append(msgs, map[string]any{"msg_id": i + 1, "text": text})
	}
	params := map[string]any{"text": msgs}
	if anonymize != nil {
		params["anonymize"] = anonymize
	}
	return string(must(json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": sanitizeMethod, "params": params,
	})))
}

func TestSanitizePromptMasksPII(t *testing.T) {
	fake := &fakePII{values: testPII}
	h := newPIIHandler(t, fake)
	text := "山田太郎です。電話は090-1234-5678、トークンは" + testSecret
	resp := rpc(t, h, sanitizeBodyAnonymize(t, []string{"phone", "credentials"}, text))
	if resp.Result == nil {
		t.Fatalf("error: %+v", resp.Error)
	}
	m := resp.Result.Text[0]
	want := "山田太郎です。電話は[REDACTED:PHONE_NUMBER]、トークンは[REDACTED:github-pat]"
	if m.SanitizedText != want {
		t.Errorf("sanitized_text = %q, want %q", m.SanitizedText, want)
	}
	if got := fake.lastCall(t); !slices.Equal(got, []string{"PHONE_NUMBER"}) {
		t.Errorf("entities = %v", got)
	}
	if len(m.AnalyzerResults) != 2 || m.AnalyzerResults[0].EntityType != "PHONE_NUMBER" || m.AnalyzerResults[1].EntityType != pii.CredentialEntity {
		t.Fatalf("analyzer_results = %+v", m.AnalyzerResults)
	}
	a := m.AnalyzerResults[0]
	if string([]rune(text)[a.Start:a.End]) != "090-1234-5678" || a.OriginalText != scan.Redacted {
		t.Errorf("phone result = %+v", a)
	}
	if !slices.Equal(resp.Result.IdentifiedPII, []string{"credentials", "phone"}) || !slices.Equal(resp.Result.AnonymizedPII, resp.Result.IdentifiedPII) {
		t.Errorf("identified_pii = %v, anonymized_pii = %v", resp.Result.IdentifiedPII, resp.Result.AnonymizedPII)
	}
}

func TestSanitizePromptAnonymizeSelection(t *testing.T) {
	tests := []struct {
		name      string
		anonymize any
		want      []string // entities sent; nil means no call
	}{
		{"credentials only", []string{"credentials"}, nil},
		{"all", []string{"all"}, pii.BuiltinCategories().AllEntities()},
		{"all and credentials", []string{"all_and_credentials"}, pii.BuiltinCategories().AllEntities()},
		{"missing", nil, pii.BuiltinCategories().AllEntities()},
		{"unsupported category", []string{"ssn", "email"}, []string{"EMAIL_ADDRESS"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakePII{values: testPII}
			resp := rpc(t, newPIIHandler(t, fake), sanitizeBodyAnonymize(t, tt.anonymize, "山田太郎です"))
			if resp.Result == nil {
				t.Fatalf("error: %+v", resp.Error)
			}
			if tt.want == nil {
				if len(fake.calls) != 0 {
					t.Errorf("PII analyzer called with %v", fake.calls)
				}
				return
			}
			if got := fake.lastCall(t); !slices.Equal(got, tt.want) {
				t.Errorf("entities = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSanitizePromptBadAnonymize(t *testing.T) {
	resp := rpc(t, newPIIHandler(t, &fakePII{}), sanitizeBodyAnonymize(t, "all", "a"))
	if resp.Error == nil || resp.Error.Code != rpcInvalidParams {
		t.Errorf("error = %+v, want invalid params", resp.Error)
	}
}

func TestSanitizePromptPIIErrorFailsClosed(t *testing.T) {
	h := newPIIHandler(t, &fakePII{err: errors.New("boom 山田太郎")})
	rec := do(h, http.MethodPost, "/", "application/json", sanitizeBodyAnonymize(t, []string{"all"}, "山田太郎です"))
	resp := decode[rpcTestResponse](t, rec)
	if resp.Error == nil || resp.Error.Code != rpcServerBusy || resp.Result != nil {
		t.Fatalf("body = %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "山田") {
		t.Errorf("body leaks content: %s", rec.Body.String())
	}
}

// With the same categories, sanitized_text is still exactly redacted_content.
func TestSanitizePromptMatchesRedactedContentWithPII(t *testing.T) {
	h := newPIIHandler(t, &fakePII{values: testPII})
	content := "山田太郎 taro@example.com " + testSecret + " 2026年12月16日"
	scanned := scanPII(t, h, `{"content":`+string(must(json.Marshal(content)))+`,"pii_categories":["general","email"]}`)
	resp := rpc(t, h, sanitizeBodyAnonymize(t, []string{"general", "email", "credentials"}, content))
	if resp.Result == nil {
		t.Fatalf("error: %+v", resp.Error)
	}
	if got := resp.Result.Text[0].SanitizedText; got != scanned.RedactedContent {
		t.Errorf("sanitized_text = %q, redacted_content = %q", got, scanned.RedactedContent)
	}
}

func TestPIICategoriesOptionIsTheDefault(t *testing.T) {
	fake := &fakePII{values: testPII}
	h := newPIIHandlerWithCategories(t, fake, []string{"email", "phone"})
	want := []string{"EMAIL_ADDRESS", "PHONE_NUMBER"}

	resp := scanPII(t, h, `{"content":"山田太郎 taro@example.com"}`)
	if resp.RedactedContent != "山田太郎 [REDACTED:EMAIL_ADDRESS]" {
		t.Errorf("redacted_content = %q", resp.RedactedContent)
	}
	if got := fake.lastCall(t); !slices.Equal(got, want) {
		t.Errorf("scan entities = %v, want %v", got, want)
	}

	if r := rpc(t, h, sanitizeBodyAnonymize(t, nil, "山田太郎です")); r.Result == nil {
		t.Fatalf("error: %+v", r.Error)
	}
	if got := fake.lastCall(t); !slices.Equal(got, want) {
		t.Errorf("sanitize entities = %v, want %v", got, want)
	}
}

func TestPIICategoriesOptionIsTheLimit(t *testing.T) {
	fake := &fakePII{values: testPII}
	h := newPIIHandlerWithCategories(t, fake, []string{"email", "url"})

	// /v1/scan rejects a category outside the limit instead of silently not
	// masking it.
	rec := do(h, http.MethodPost, "/v1/scan", "application/json", `{"content":"x","pii_categories":["email","phone"]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "phone") {
		t.Errorf("status = %d, body = %s; want 400 naming phone", rec.Code, rec.Body)
	}
	scanPII(t, h, `{"content":"x","pii_categories":["all"]}`)
	if got := fake.lastCall(t); !slices.Equal(got, []string{"EMAIL_ADDRESS", "URL"}) {
		t.Errorf("all: entities = %v", got)
	}
	// domain has the same entity as url.
	scanPII(t, h, `{"content":"x","pii_categories":["domain"]}`)
	if got := fake.lastCall(t); !slices.Equal(got, []string{"URL"}) {
		t.Errorf("domain: entities = %v", got)
	}

	// JSON-RPC takes Kong's categories leniently and keeps those allowed.
	tests := []struct {
		name      string
		anonymize any
		want      []string // nil means no call
	}{
		{"all", []string{"all"}, []string{"EMAIL_ADDRESS", "URL"}},
		{"some allowed", []string{"email", "phone"}, []string{"EMAIL_ADDRESS"}},
		{"none allowed", []string{"phone", "credentials"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakePII{values: testPII}
			h := newPIIHandlerWithCategories(t, fake, []string{"email", "url"})
			resp := rpc(t, h, sanitizeBodyAnonymize(t, tt.anonymize, "山田太郎です"))
			if resp.Result == nil {
				t.Fatalf("error: %+v", resp.Error)
			}
			if tt.want == nil {
				if len(fake.calls) != 0 {
					t.Errorf("PII analyzer called with %v", fake.calls)
				}
				return
			}
			if got := fake.lastCall(t); !slices.Equal(got, tt.want) {
				t.Errorf("entities = %v, want %v", got, tt.want)
			}
		})
	}
}

// slowPII answers just before the deadline with many entities, so that the
// deadline passes while the response is built.
type slowPII struct{ n int }

func (p slowPII) Analyze(ctx context.Context, text string, _ []string) ([]pii.Entity, error) {
	if d, ok := ctx.Deadline(); ok {
		time.Sleep(time.Until(d) - 20*time.Millisecond)
	}
	out := make([]pii.Entity, 0, p.n)
	for i := 0; i < p.n && 2*i < len(text); i++ {
		out = append(out, pii.Entity{Type: "PERSON", Start: 2 * i, End: 2*i + 1, Score: 0.85})
	}
	return out, nil
}

func slowPIIHandler() http.Handler {
	return New(fakeScanner{}, Options{
		Logger:       discardLogger(),
		PII:          slowPII{n: 400_000},
		ScanTimeout:  200 * time.Millisecond,
		MaxBodyBytes: 4 << 20,
	})
}

// The deadline also covers masking and encoding the response.
func TestScanTimeoutWhileMasking(t *testing.T) {
	body := scanBody(t, scanRequest{Content: strings.Repeat("a ", 400_000)})
	rec := do(slowPIIHandler(), http.MethodPost, "/v1/scan", "application/json", body)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if msg := decode[errorResponse](t, rec).Error; msg != "scan timed out" {
		t.Fatalf("error = %q, want scan timed out", msg)
	}
}

func TestSanitizePromptTimeoutWhileMasking(t *testing.T) {
	b, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": sanitizeMethod,
		"params": map[string]any{"text": []map[string]any{{"msg_id": 1, "text": strings.Repeat("a ", 400_000)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := rpc(t, slowPIIHandler(), string(b))
	if resp.Error == nil || resp.Error.Message != "scan timed out" {
		t.Fatalf("error = %+v, want scan timed out", resp.Error)
	}
}
