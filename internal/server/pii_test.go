package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakePII reports every occurrence of the values it knows.
type fakePII struct {
	values map[string]string // value -> entity type
	err    error

	mu    sync.Mutex
	calls [][]string // entities of each call
}

func (f *fakePII) Analyze(_ context.Context, text string, entities []string) ([]PIIEntity, error) {
	f.mu.Lock()
	f.calls = append(f.calls, slices.Clone(entities))
	f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	var out []PIIEntity
	for v, typ := range f.values {
		if !slices.Contains(entities, typ) {
			continue
		}
		for i := 0; ; {
			j := strings.Index(text[i:], v)
			if j < 0 {
				break
			}
			out = append(out, PIIEntity{Type: typ, Start: i + j, End: i + j + len(v), Score: 0.85})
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

func newPIIHandler(t *testing.T, pii PIIAnalyzer) http.Handler {
	t.Helper()
	realScannerOnce.Do(func() {
		realScanner, realScannerErr = NewBetterleaksScanner(context.Background())
	})
	if realScannerErr != nil {
		t.Fatal(realScannerErr)
	}
	return New(realScanner, Options{Logger: discardLogger(), PII: pii})
}

var testPII = map[string]string{
	"山田太郎":             "PERSON",
	"090-1234-5678":    "PHONE_NUMBER",
	"taro@example.com": "EMAIL_ADDRESS",
	"2026年12月16日":      "DATE_TIME",
}

func TestPresidioAnalyzer(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/analyze" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "bad request line", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		// Offsets are code points, as Presidio (Python) counts them.
		_, _ = io.WriteString(w, `[{"entity_type":"PERSON","start":0,"end":4,"score":0.85},
			{"entity_type":"EMAIL_ADDRESS","start":9,"end":25,"score":1}]`)
	}))
	defer srv.Close()

	a, err := NewPresidioAnalyzer(srv.URL+"/", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	text := "山田太郎のメール taro@example.com"
	ents, err := a.Analyze(context.Background(), text, []string{"PERSON", "EMAIL_ADDRESS"})
	if err != nil {
		t.Fatal(err)
	}
	if got["text"] != text || got["language"] != "ja" {
		t.Errorf("request = %v", got)
	}
	if es, _ := got["entities"].([]any); len(es) != 2 {
		t.Errorf("entities = %v", got["entities"])
	}
	if len(ents) != 2 || text[ents[0].Start:ents[0].End] != "山田太郎" || text[ents[1].Start:ents[1].End] != "taro@example.com" {
		t.Fatalf("entities = %+v", ents)
	}
	if ents[0].Type != "PERSON" || ents[1].Score != 1 {
		t.Errorf("entities = %+v", ents)
	}
}

func TestPresidioAnalyzerErrors(t *testing.T) {
	secret := "山田太郎"
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"server error", http.StatusInternalServerError, `{"error":"` + secret + `"}`},
		{"not json", http.StatusOK, `<html>` + secret},
		{"out of range", http.StatusOK, `[{"entity_type":"PERSON","start":0,"end":99,"score":1}]`},
		{"reversed", http.StatusOK, `[{"entity_type":"PERSON","start":3,"end":1,"score":1}]`},
		{"no type", http.StatusOK, `[{"entity_type":"","start":0,"end":1,"score":1}]`},
		// A 200 that is not one JSON array must not read as "nothing found".
		{"null", http.StatusOK, `null`},
		{"empty", http.StatusOK, ``},
		{"object", http.StatusOK, `{}`},
		{"string", http.StatusOK, `"` + secret + `"`},
		{"null entity", http.StatusOK, `[null]`},
		{"trailing data", http.StatusOK, `[] true`},
		{"second array", http.StatusOK, `[][]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer srv.Close()
			a, err := NewPresidioAnalyzer(srv.URL, srv.Client())
			if err != nil {
				t.Fatal(err)
			}
			_, err = a.Analyze(context.Background(), secret+"です", []string{"PERSON"})
			if err == nil {
				t.Fatal("want an error")
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error leaks content: %v", err)
			}
		})
	}
}

func TestPresidioAnalyzerDoesNotFollowRedirects(t *testing.T) {
	var followed bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed = true
		_, _ = io.WriteString(w, "[]")
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/analyze", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	a, err := NewPresidioAnalyzer(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Analyze(context.Background(), "山田太郎", []string{"PERSON"}); err == nil {
		t.Error("want an error for a redirect")
	}
	if followed {
		t.Error("the text was sent to the redirect target")
	}
}

func TestNewPresidioAnalyzerRejectsBadURL(t *testing.T) {
	for _, u := range []string{"", "localhost:3000", "ftp://host", "http://"} {
		if _, err := NewPresidioAnalyzer(u, nil); err == nil {
			t.Errorf("%q: want an error", u)
		}
	}
}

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
	pii := &fakePII{values: testPII}
	h := newPIIHandler(t, pii)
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
	if slices.Contains(pii.lastCall(t), "DATE_TIME") || slices.Contains(pii.lastCall(t), "URL") {
		t.Errorf("default entities = %v", pii.lastCall(t))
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
	pii := &fakePII{values: map[string]string{"は" + testSecret[:10]: "PERSON"}}
	resp := scanPII(t, newPIIHandler(t, pii), `{"content":"トークンは`+testSecret+`です"}`)
	if resp.RedactedContent != "トークン[REDACTED:github-pat]です" {
		t.Errorf("redacted_content = %q", resp.RedactedContent)
	}
}

func TestScanPIICategories(t *testing.T) {
	pii := &fakePII{values: testPII}
	h := newPIIHandler(t, pii)
	resp := scanPII(t, h, `{"content":"山田太郎 taro@example.com 2026年12月16日","pii_categories":["email","date"]}`)
	if resp.RedactedContent != "山田太郎 [REDACTED:EMAIL_ADDRESS] [REDACTED:DATE_TIME]" {
		t.Errorf("redacted_content = %q", resp.RedactedContent)
	}
	if got := pii.lastCall(t); !slices.Equal(got, []string{"DATE_TIME", "EMAIL_ADDRESS"}) {
		t.Errorf("entities = %v", got)
	}

	scanPII(t, h, `{"content":"x","pii_categories":["all"]}`)
	if got := pii.lastCall(t); !slices.Contains(got, "DATE_TIME") || !slices.Contains(got, "URL") || !slices.Contains(got, "PERSON") {
		t.Errorf("all entities = %v", got)
	}

	n := len(pii.calls)
	resp = scanPII(t, h, `{"content":"山田太郎","pii_categories":[]}`)
	if resp.RedactedContent != "山田太郎" || len(pii.calls) != n {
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
	pii := &fakePII{values: testPII}
	h := newPIIHandler(t, pii)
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
	if got := pii.lastCall(t); !slices.Equal(got, []string{"PHONE_NUMBER"}) {
		t.Errorf("entities = %v", got)
	}
	if len(m.AnalyzerResults) != 2 || m.AnalyzerResults[0].EntityType != "PHONE_NUMBER" || m.AnalyzerResults[1].EntityType != credentialEntity {
		t.Fatalf("analyzer_results = %+v", m.AnalyzerResults)
	}
	a := m.AnalyzerResults[0]
	if string([]rune(text)[a.Start:a.End]) != "090-1234-5678" || a.OriginalText != redacted {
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
		{"all", []string{"all"}, allPIIEntities()},
		{"all and credentials", []string{"all_and_credentials"}, allPIIEntities()},
		{"missing", nil, allPIIEntities()},
		{"unsupported category", []string{"ssn", "email"}, []string{"EMAIL_ADDRESS"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pii := &fakePII{values: testPII}
			resp := rpc(t, newPIIHandler(t, pii), sanitizeBodyAnonymize(t, tt.anonymize, "山田太郎です"))
			if resp.Result == nil {
				t.Fatalf("error: %+v", resp.Error)
			}
			if tt.want == nil {
				if len(pii.calls) != 0 {
					t.Errorf("PII analyzer called with %v", pii.calls)
				}
				return
			}
			if got := pii.lastCall(t); !slices.Equal(got, tt.want) {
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

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newPIIHandlerWithCategories(t *testing.T, pii PIIAnalyzer, categories []string) http.Handler {
	t.Helper()
	if err := CheckPIICategories(categories); err != nil {
		t.Fatal(err)
	}
	return newRealHandler(t, Options{PII: pii, PIICategories: categories})
}

func TestCheckPIICategories(t *testing.T) {
	for _, ok := range [][]string{{"email"}, {"general", "phone"}, {"all"}} {
		if err := CheckPIICategories(ok); err != nil {
			t.Errorf("CheckPIICategories(%q) = %v", ok, err)
		}
	}
	for _, bad := range [][]string{{}, {"emial"}, {"email", "credentials"}, {""}, {"all", "typo"}, {"typo", "all"}} {
		if err := CheckPIICategories(bad); err == nil {
			t.Errorf("CheckPIICategories(%q) = nil, want an error", bad)
		}
	}
}

func TestPIICategoriesOptionIsTheDefault(t *testing.T) {
	pii := &fakePII{values: testPII}
	h := newPIIHandlerWithCategories(t, pii, []string{"email", "phone"})
	want := []string{"EMAIL_ADDRESS", "PHONE_NUMBER"}

	resp := scanPII(t, h, `{"content":"山田太郎 taro@example.com"}`)
	if resp.RedactedContent != "山田太郎 [REDACTED:EMAIL_ADDRESS]" {
		t.Errorf("redacted_content = %q", resp.RedactedContent)
	}
	if got := pii.lastCall(t); !slices.Equal(got, want) {
		t.Errorf("scan entities = %v, want %v", got, want)
	}

	if r := rpc(t, h, sanitizeBodyAnonymize(t, nil, "山田太郎です")); r.Result == nil {
		t.Fatalf("error: %+v", r.Error)
	}
	if got := pii.lastCall(t); !slices.Equal(got, want) {
		t.Errorf("sanitize entities = %v, want %v", got, want)
	}
}

func TestPIICategoriesOptionIsTheLimit(t *testing.T) {
	pii := &fakePII{values: testPII}
	h := newPIIHandlerWithCategories(t, pii, []string{"email", "url"})

	// /v1/scan rejects a category outside the limit instead of silently not
	// masking it.
	rec := do(h, http.MethodPost, "/v1/scan", "application/json", `{"content":"x","pii_categories":["email","phone"]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "phone") {
		t.Errorf("status = %d, body = %s; want 400 naming phone", rec.Code, rec.Body)
	}
	scanPII(t, h, `{"content":"x","pii_categories":["all"]}`)
	if got := pii.lastCall(t); !slices.Equal(got, []string{"EMAIL_ADDRESS", "URL"}) {
		t.Errorf("all: entities = %v", got)
	}
	// domain has the same entity as url.
	scanPII(t, h, `{"content":"x","pii_categories":["domain"]}`)
	if got := pii.lastCall(t); !slices.Equal(got, []string{"URL"}) {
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
			pii := &fakePII{values: testPII}
			h := newPIIHandlerWithCategories(t, pii, []string{"email", "url"})
			resp := rpc(t, h, sanitizeBodyAnonymize(t, tt.anonymize, "山田太郎です"))
			if resp.Result == nil {
				t.Fatalf("error: %+v", resp.Error)
			}
			if tt.want == nil {
				if len(pii.calls) != 0 {
					t.Errorf("PII analyzer called with %v", pii.calls)
				}
				return
			}
			if got := pii.lastCall(t); !slices.Equal(got, tt.want) {
				t.Errorf("entities = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestJapanesePublicNumberCategories(t *testing.T) {
	tests := map[string][]string{
		"nationalid":    {"JP_EMPLOYMENT_INSURANCE", "JP_MY_NUMBER", "JP_PENSION_NUMBER", "JP_RESIDENCE_CARD", "JP_RESIDENT_CODE"},
		"driverlicense": {"JP_DRIVER_LICENSE"},
		"passport":      {"JP_PASSPORT"},
		"medical":       {"JP_HEALTH_INSURANCE"},
		"bank":          {"IBAN_CODE", "JP_BANK_ACCOUNT"},
	}
	for category, want := range tests {
		got, err := entitiesFor([]string{category}, true)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("entitiesFor(%q) = %v, %v; want %v", category, got, err, want)
		}
		for _, e := range want {
			if c := categoryOf(e); c != category {
				t.Errorf("categoryOf(%q) = %q, want %q", e, c, category)
			}
		}
		// Public numbers are masked by default.
		if !slices.Contains(defaultScanCategories, category) {
			t.Errorf("%q is not in defaultScanCategories", category)
		}
	}
}

// all does not stop the check of the names after it.
func TestEntitiesForChecksEveryName(t *testing.T) {
	for _, cats := range [][]string{{"all", "typo"}, {"typo", "all"}, {"all_and_credentials", "typo"}} {
		if _, err := entitiesFor(cats, true); err == nil {
			t.Errorf("entitiesFor(%q, strict) = nil error", cats)
		}
	}
	got, err := entitiesFor([]string{"all", "typo"}, false)
	if err != nil || !slices.Equal(got, allPIIEntities()) {
		t.Errorf("entitiesFor(all, typo, lenient) = %v, %v", got, err)
	}
	if got, err := entitiesFor([]string{"email", "all"}, true); err != nil || !slices.Equal(got, allPIIEntities()) {
		t.Errorf("entitiesFor(email, all) = %v, %v", got, err)
	}
}

// slowPII answers just before the deadline with many entities, so that the
// deadline passes while the response is built.
type slowPII struct{ n int }

func (p slowPII) Analyze(ctx context.Context, text string, _ []string) ([]PIIEntity, error) {
	if d, ok := ctx.Deadline(); ok {
		time.Sleep(time.Until(d) - 20*time.Millisecond)
	}
	out := make([]PIIEntity, 0, p.n)
	for i := 0; i < p.n && 2*i < len(text); i++ {
		out = append(out, PIIEntity{Type: "PERSON", Start: 2 * i, End: 2*i + 1, Score: 0.85})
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
