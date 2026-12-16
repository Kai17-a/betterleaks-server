//go:build e2e

// Package e2e sends real HTTP requests to betterleaks-server and the PII
// service running in containers. Start them with e2e/compose.yaml first, or
// run ./e2e/run.sh, which does it all.
package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Base URLs of the servers in e2e/compose.yaml, each overridable.
var (
	serverURL        = env("BETTERLEAKS_E2E_URL", "http://127.0.0.1:18080")
	limitedURL       = env("BETTERLEAKS_E2E_LIMITED_URL", "http://127.0.0.1:18081")
	piiDownURL       = env("BETTERLEAKS_E2E_PII_DOWN_URL", "http://127.0.0.1:18082")
	noPIIURL         = env("BETTERLEAKS_E2E_NO_PII_URL", "http://127.0.0.1:18083")
	client           = &http.Client{Timeout: 60 * time.Second}
	sanitizeMethod   = "llm.v1.sanitizePrompt"
	credentialEntity = "PASSWORD"
)

// A dummy GitHub token, put together at run time so that the source holds no
// token-shaped literal.
var githubToken = "ghp_" + "x9Kd2LmQ7vRt4Yp8" + "Zs1Wn6Bc3Hf5Jg0Aa2Ee"

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func TestMain(m *testing.M) {
	// The containers may still be starting.
	for _, base := range []string{serverURL, limitedURL, piiDownURL, noPIIURL} {
		if err := waitHealthy(base, 60*time.Second); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func waitHealthy(base string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		resp, err := client.Get(base + "/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s is not healthy (start e2e/compose.yaml first): %v", base, err)
		}
		time.Sleep(time.Second)
	}
}

type piiFinding struct {
	EntityType  string  `json:"entity_type"`
	Score       float64 `json:"score"`
	StartLine   int     `json:"start_line"`
	EndLine     int     `json:"end_line"`
	StartColumn int     `json:"start_column"`
	EndColumn   int     `json:"end_column"`
}

type scanResponse struct {
	Detected        bool   `json:"detected"`
	RedactedContent string `json:"redacted_content"`
	Findings        []struct {
		RuleID string `json:"rule_id"`
		Secret string `json:"secret"`
		Match  string `json:"match"`
	} `json:"findings"`
	Count       int          `json:"count"`
	PIIFindings []piiFinding `json:"pii_findings"`
	PIICount    int          `json:"pii_count"`
	Error       string       `json:"error"`
}

func post(t *testing.T, url, contentType string, body []byte) (int, []byte) {
	t.Helper()
	resp, err := client.Post(url, contentType, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// scan posts req to POST /v1/scan and decodes the response.
func scan(t *testing.T, base string, req map[string]any) (int, scanResponse, string) {
	t.Helper()
	status, body := post(t, base+"/v1/scan", "application/json", mustJSON(t, req))
	var resp scanResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("status %d, body %q: %v", status, body, err)
	}
	return status, resp, string(body)
}

func scanOK(t *testing.T, base string, req map[string]any) scanResponse {
	t.Helper()
	status, resp, body := scan(t, base, req)
	if status != http.StatusOK {
		t.Fatalf("status = %d, body = %s", status, body)
	}
	return resp
}

type rpcResponse struct {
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

// sanitize calls llm.v1.sanitizePrompt with one message per text. A nil
// anonymize leaves the parameter out.
func sanitize(t *testing.T, base string, anonymize []string, texts ...string) (rpcResponse, string) {
	t.Helper()
	msgs := make([]map[string]any, 0, len(texts))
	for i, text := range texts {
		msgs = append(msgs, map[string]any{"msg_id": i + 1, "text": text})
	}
	params := map[string]any{"text": msgs}
	if anonymize != nil {
		params["anonymize"] = anonymize
	}
	status, body := post(t, base+"/", "application/json", mustJSON(t, map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": sanitizeMethod, "params": params,
	}))
	if status != http.StatusOK {
		t.Fatalf("status = %d, body = %s", status, body)
	}
	var resp rpcResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("body %q: %v", body, err)
	}
	return resp, string(body)
}

func sanitizeOK(t *testing.T, base string, anonymize []string, texts ...string) rpcResponse {
	t.Helper()
	resp, body := sanitize(t, base, anonymize, texts...)
	if resp.Result == nil {
		t.Fatalf("error response: %s", body)
	}
	return resp
}

func TestHealthzAndRules(t *testing.T) {
	resp, err := client.Get(serverURL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz status = %d", resp.StatusCode)
	}

	resp, err = client.Get(serverURL + "/v1/rules")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rules struct {
		Rules []struct {
			ID string `json:"id"`
		} `json:"rules"`
		Count int `json:"count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rules); err != nil {
		t.Fatal(err)
	}
	if rules.Count == 0 || rules.Count != len(rules.Rules) {
		t.Fatalf("rules: count = %d, len = %d", rules.Count, len(rules.Rules))
	}
	if !slices.ContainsFunc(rules.Rules, func(r struct {
		ID string `json:"id"`
	}) bool {
		return r.ID == "github-pat"
	}) {
		t.Error("github-pat rule missing")
	}
}

func TestScanMasksSecretsAndPersonalData(t *testing.T) {
	content := "担当は山田太郎です。電話は090-1234-5678、メールはtaro@example.com。\n" +
		"住所は東京都千代田区丸の内1-1-1、マイナンバーは123456789018です。\n" +
		"トークンは" + githubToken + "、日付は2026年12月16日。"
	resp := scanOK(t, serverURL, map[string]any{"content": content})

	want := "担当は[REDACTED:PERSON]です。電話は[REDACTED:PHONE_NUMBER]、メールは[REDACTED:EMAIL_ADDRESS]。\n" +
		"住所は[REDACTED:LOCATION]、マイナンバーは[REDACTED:JP_MY_NUMBER]です。\n" +
		"トークンは[REDACTED:github-pat]、日付は2026年12月16日。"
	if resp.RedactedContent != want {
		t.Errorf("redacted_content =\n%s\nwant\n%s", resp.RedactedContent, want)
	}
	if !resp.Detected || resp.Count != 1 || resp.Findings[0].RuleID != "github-pat" {
		t.Errorf("secret findings: detected = %v, count = %d, findings = %+v", resp.Detected, resp.Count, resp.Findings)
	}
	// Secrets are redacted in the findings by default.
	if resp.Findings[0].Secret != "REDACTED" || strings.Contains(resp.Findings[0].Match, githubToken) {
		t.Errorf("finding echoes the secret: %+v", resp.Findings[0])
	}
	var types []string
	for _, f := range resp.PIIFindings {
		types = append(types, f.EntityType)
	}
	wantTypes := []string{"PERSON", "PHONE_NUMBER", "EMAIL_ADDRESS", "LOCATION", "JP_MY_NUMBER"}
	if resp.PIICount != len(wantTypes) || !slices.Equal(types, wantTypes) {
		t.Errorf("pii_findings types = %v, want %v", types, wantTypes)
	}
	// Line and column of the phone number (1-based, byte columns).
	phone := resp.PIIFindings[1]
	line := strings.Split(content, "\n")[0]
	if phone.StartLine != 1 || line[phone.StartColumn-1:phone.EndColumn] != "090-1234-5678" {
		t.Errorf("phone finding = %+v", phone)
	}
}

func TestScanPIICategories(t *testing.T) {
	content := "山田太郎の電話は090-1234-5678、2026年12月16日に連絡。"
	tests := []struct {
		name       string
		categories []string
		want       string
	}{
		{"phone only", []string{"phone"}, "山田太郎の電話は[REDACTED:PHONE_NUMBER]、2026年12月16日に連絡。"},
		{"date", []string{"date"}, "山田太郎の電話は090-1234-5678、[REDACTED:DATE_TIME]に連絡。"},
		{"none", []string{}, content},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := scanOK(t, serverURL, map[string]any{"content": content, "pii_categories": tt.categories})
			if resp.RedactedContent != tt.want {
				t.Errorf("redacted_content = %q, want %q", resp.RedactedContent, tt.want)
			}
		})
	}
}

func TestScanJapanesePublicNumbers(t *testing.T) {
	tests := map[string]string{
		"運転免許証番号は123456789012です":     "JP_DRIVER_LICENSE",
		"パスポート番号はTK1234567です":        "JP_PASSPORT",
		"基礎年金番号は1234-567890です":       "JP_PENSION_NUMBER",
		"在留カード番号はAB12345678CDです":     "JP_RESIDENCE_CARD",
		"住民票コードは12345678901です":       "JP_RESIDENT_CODE",
		"保険者番号は06123456です":           "JP_HEALTH_INSURANCE",
		"口座は普通1234567です":             "JP_BANK_ACCOUNT",
		"雇用保険被保険者番号は1234-567890-1です": "JP_EMPLOYMENT_INSURANCE",
	}
	for content, entity := range tests {
		t.Run(entity, func(t *testing.T) {
			resp := scanOK(t, serverURL, map[string]any{"content": content})
			if !strings.Contains(resp.RedactedContent, "[REDACTED:"+entity+"]") {
				t.Errorf("redacted_content = %q, want %s masked", resp.RedactedContent, entity)
			}
		})
	}
	// Without the word naming the number, it is left alone.
	content := "注文番号123456789012、型番TK1234567、在庫数1234567個"
	if resp := scanOK(t, serverURL, map[string]any{"content": content}); resp.RedactedContent != content {
		t.Errorf("redacted_content = %q, want it unchanged", resp.RedactedContent)
	}
}

func TestScanRedactFalseReturnsSecrets(t *testing.T) {
	resp := scanOK(t, serverURL, map[string]any{"content": "token=" + githubToken, "redact": false})
	if resp.Count != 1 || resp.Findings[0].Secret != githubToken {
		t.Errorf("findings = %+v", resp.Findings)
	}
	if strings.Contains(resp.RedactedContent, githubToken) {
		t.Error("redacted_content holds the secret")
	}
}

func TestScanBadRequests(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
		status      int
	}{
		{"invalid JSON", "application/json", `{"content":`, http.StatusBadRequest},
		{"unknown field", "application/json", `{"content":"x","foo":1}`, http.StatusBadRequest},
		{"empty content", "application/json", `{"content":""}`, http.StatusBadRequest},
		{"unknown PII category", "application/json", `{"content":"x","pii_categories":["emial"]}`, http.StatusBadRequest},
		{"wrong content type", "text/plain", `{"content":"x"}`, http.StatusUnsupportedMediaType},
		{"too large", "application/json", `{"content":"` + strings.Repeat("a", 1<<20) + `"}`, http.StatusRequestEntityTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, body := post(t, serverURL+"/v1/scan", tt.contentType, []byte(tt.body))
			if status != tt.status {
				t.Errorf("status = %d, want %d, body = %s", status, tt.status, body)
			}
			var e struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(body, &e); err != nil || e.Error == "" {
				t.Errorf("body = %s, want an error message", body)
			}
		})
	}
}

func TestHostHeaderIsChecked(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, serverURL+"/v1/scan", strings.NewReader(`{"content":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Host = "evil.example"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
}

func TestSanitizePrompt(t *testing.T) {
	text := "山田太郎です。電話は090-1234-5678、トークンは" + githubToken
	resp := sanitizeOK(t, serverURL, nil, text, "こんにちは")
	if string(resp.ID) != "7" || len(resp.Result.Text) != 2 {
		t.Fatalf("id = %s, messages = %d", resp.ID, len(resp.Result.Text))
	}
	m := resp.Result.Text[0]
	want := "[REDACTED:PERSON]です。電話は[REDACTED:PHONE_NUMBER]、トークンは[REDACTED:github-pat]"
	if m.SanitizedText != want {
		t.Errorf("sanitized_text = %q, want %q", m.SanitizedText, want)
	}
	if resp.Result.Text[1].SanitizedText != "こんにちは" {
		t.Errorf("second message = %q", resp.Result.Text[1].SanitizedText)
	}
	// Offsets count code points of the original text, which is never echoed.
	runes := []rune(text)
	var got []string
	for _, a := range m.AnalyzerResults {
		got = append(got, a.EntityType+":"+string(runes[a.Start:a.End]))
		if a.OriginalText == string(runes[a.Start:a.End]) {
			t.Errorf("original_text echoes the value: %+v", a)
		}
	}
	wantResults := []string{"PERSON:山田太郎", "PHONE_NUMBER:090-1234-5678", credentialEntity + ":" + githubToken}
	if !slices.Equal(got, wantResults) {
		t.Errorf("analyzer_results = %v, want %v", got, wantResults)
	}
	if !slices.Equal(resp.Result.IdentifiedPII, []string{"credentials", "general", "phone"}) {
		t.Errorf("identified_pii = %v", resp.Result.IdentifiedPII)
	}
}

func TestSanitizePromptAnonymize(t *testing.T) {
	text := "山田太郎の電話は090-1234-5678、トークンは" + githubToken
	tests := []struct {
		name      string
		anonymize []string
		want      string
	}{
		{"credentials only", []string{"credentials"}, "山田太郎の電話は090-1234-5678、トークンは[REDACTED:github-pat]"},
		{"phone", []string{"phone"}, "山田太郎の電話は[REDACTED:PHONE_NUMBER]、トークンは[REDACTED:github-pat]"},
		{"unsupported is ignored", []string{"ssn", "general"}, "[REDACTED:PERSON]の電話は090-1234-5678、トークンは[REDACTED:github-pat]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := sanitizeOK(t, serverURL, tt.anonymize, text)
			if got := resp.Result.Text[0].SanitizedText; got != tt.want {
				t.Errorf("sanitized_text = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSanitizePromptErrors(t *testing.T) {
	tests := []struct {
		name string
		body string
		code int
	}{
		{"parse error", `{"jsonrpc":"2.0",`, -32700},
		{"unknown method", `{"jsonrpc":"2.0","id":1,"method":"llm.v1.unknown","params":{}}`, -32601},
		{"missing msg_id", `{"jsonrpc":"2.0","id":1,"method":"llm.v1.sanitizePrompt","params":{"text":[{"text":"x"}]}}`, -32602},
		{"bad anonymize", `{"jsonrpc":"2.0","id":1,"method":"llm.v1.sanitizePrompt","params":{"text":[{"msg_id":1,"text":"x"}],"anonymize":"all"}}`, -32602},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, body := post(t, serverURL+"/", "application/json", []byte(tt.body))
			var resp rpcResponse
			if err := json.Unmarshal(body, &resp); err != nil {
				t.Fatalf("status %d, body %q: %v", status, body, err)
			}
			if status != http.StatusOK || resp.Error == nil || resp.Error.Code != tt.code {
				t.Errorf("status = %d, body = %s, want error %d", status, body, tt.code)
			}
		})
	}
}

// server-limited runs with BETTERLEAKS_SERVER_PII_CATEGORIES=email,phone.
func TestCategoriesLimitedByEnvironment(t *testing.T) {
	content := "山田太郎 taro@example.com 090-1234-5678"
	want := "山田太郎 [REDACTED:EMAIL_ADDRESS] [REDACTED:PHONE_NUMBER]"

	if resp := scanOK(t, limitedURL, map[string]any{"content": content}); resp.RedactedContent != want {
		t.Errorf("default: redacted_content = %q, want %q", resp.RedactedContent, want)
	}
	if resp := scanOK(t, limitedURL, map[string]any{"content": content, "pii_categories": []string{"all"}}); resp.RedactedContent != want {
		t.Errorf("all: redacted_content = %q, want %q", resp.RedactedContent, want)
	}
	status, _, body := scan(t, limitedURL, map[string]any{"content": content, "pii_categories": []string{"general"}})
	if status != http.StatusBadRequest || !strings.Contains(body, "general") {
		t.Errorf("general: status = %d, body = %s; want 400", status, body)
	}

	for _, anonymize := range [][]string{nil, {"all"}, {"general", "email", "phone"}} {
		resp := sanitizeOK(t, limitedURL, anonymize, content)
		if got := resp.Result.Text[0].SanitizedText; got != want {
			t.Errorf("anonymize %v: sanitized_text = %q, want %q", anonymize, got, want)
		}
	}
}

// server-pii-down points at a PII service that does not exist.
func TestFailsClosedWithoutPIIService(t *testing.T) {
	content := "山田太郎の電話は090-1234-5678"
	status, resp, body := scan(t, piiDownURL, map[string]any{"content": content})
	if status != http.StatusServiceUnavailable || resp.Error != "PII analysis failed" {
		t.Errorf("status = %d, body = %s; want 503", status, body)
	}
	if strings.Contains(body, "山田") || strings.Contains(body, "090") {
		t.Errorf("error response echoes the content: %s", body)
	}

	rpc, body := sanitize(t, piiDownURL, nil, content)
	if rpc.Error == nil || rpc.Error.Code != -32000 || rpc.Result != nil {
		t.Errorf("sanitize: %s; want error -32000", body)
	}
	if strings.Contains(body, "山田") {
		t.Errorf("error response echoes the content: %s", body)
	}

	// Requests that need no PII analysis still work.
	if resp := scanOK(t, piiDownURL, map[string]any{"content": "token=" + githubToken, "pii_categories": []string{}}); resp.RedactedContent != "token=[REDACTED:github-pat]" {
		t.Errorf("pii_categories []: redacted_content = %q", resp.RedactedContent)
	}
	if rpc := sanitizeOK(t, piiDownURL, []string{"credentials"}, "token="+githubToken); rpc.Result.Text[0].SanitizedText != "token=[REDACTED:github-pat]" {
		t.Errorf("credentials: sanitized_text = %q", rpc.Result.Text[0].SanitizedText)
	}
}

// server-no-pii runs without -pii-url.
func TestWithoutPIIDetection(t *testing.T) {
	content := "山田太郎のトークンは" + githubToken
	resp := scanOK(t, noPIIURL, map[string]any{"content": content})
	if resp.RedactedContent != "山田太郎のトークンは[REDACTED:github-pat]" || resp.PIIFindings == nil || resp.PIICount != 0 {
		t.Errorf("response = %+v", resp)
	}
	status, _, body := scan(t, noPIIURL, map[string]any{"content": content, "pii_categories": []string{"general"}})
	if status != http.StatusBadRequest {
		t.Errorf("pii_categories: status = %d, body = %s; want 400", status, body)
	}
	rpc := sanitizeOK(t, noPIIURL, nil, content)
	if got := rpc.Result.Text[0].SanitizedText; got != "山田太郎のトークンは[REDACTED:github-pat]" {
		t.Errorf("sanitized_text = %q", got)
	}
}

func TestConcurrentRequests(t *testing.T) {
	const n = 8
	errs := make(chan error, n)
	for i := range n {
		go func() {
			content := fmt.Sprintf("担当は山田太郎、電話は090-1234-%04d", i)
			b, _ := json.Marshal(map[string]any{"content": content})
			resp, err := client.Post(serverURL+"/v1/scan", "application/json", bytes.NewReader(b))
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			var r scanResponse
			if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
				errs <- err
				return
			}
			if resp.StatusCode != http.StatusOK || r.RedactedContent != "担当は[REDACTED:PERSON]、電話は[REDACTED:PHONE_NUMBER]" {
				errs <- fmt.Errorf("request %d: status %d, redacted_content %q", i, resp.StatusCode, r.RedactedContent)
				return
			}
			errs <- nil
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}
