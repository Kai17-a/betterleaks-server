package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"betterleaks-server/internal/pii"
)

// customCatalog adds EMPLOYEE_ID to the custom category, as a custom
// recognizer file of the PII service does.
func customCatalog(t *testing.T) *pii.Categories {
	t.Helper()
	cats, err := pii.BuiltinCategories().WithCustom([]pii.CustomEntity{{Entity: "EMPLOYEE_ID", Category: pii.CustomCategory}})
	if err != nil {
		t.Fatal(err)
	}
	return cats
}

const customText = "社員番号はEMP-123456、メールはtaro@example.com"

func customFake() *fakePII {
	return &fakePII{values: map[string]string{"EMP-123456": "EMPLOYEE_ID", "taro@example.com": "EMAIL_ADDRESS"}}
}

func customHandler(t *testing.T, fake *fakePII, categories []string) http.Handler {
	t.Helper()
	cats := customCatalog(t)
	if categories != nil {
		if err := cats.Check(categories); err != nil {
			t.Fatal(err)
		}
	}
	return newRealHandler(t, Options{PII: fake, PIICategories: categories, PIICatalog: cats})
}

func TestScanCustomPIICategory(t *testing.T) {
	tests := []struct {
		name       string
		categories any // nil leaves pii_categories out
		want       string
	}{
		{"custom and email", []string{"custom", "email"}, "社員番号は[REDACTED:EMPLOYEE_ID]、メールは[REDACTED:EMAIL_ADDRESS]"},
		{"all", []string{"all"}, "社員番号は[REDACTED:EMPLOYEE_ID]、メールは[REDACTED:EMAIL_ADDRESS]"},
		{"email only", []string{"email"}, "社員番号はEMP-123456、メールは[REDACTED:EMAIL_ADDRESS]"},
		// The custom category is not one of the defaults.
		{"default", nil, "社員番号はEMP-123456、メールは[REDACTED:EMAIL_ADDRESS]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := map[string]any{"content": customText}
			if tt.categories != nil {
				req["pii_categories"] = tt.categories
			}
			resp := scanPII(t, customHandler(t, customFake(), nil), string(must(json.Marshal(req))))
			if resp.RedactedContent != tt.want {
				t.Errorf("redacted_content = %q, want %q", resp.RedactedContent, tt.want)
			}
			if strings.Contains(tt.want, "EMPLOYEE_ID") {
				i := slices.IndexFunc(resp.PIIFindings, func(f PIIFinding) bool { return f.EntityType == "EMPLOYEE_ID" })
				if i < 0 || resp.PIIFindings[i].Score == 0 {
					t.Errorf("pii_findings = %+v, want EMPLOYEE_ID with a score", resp.PIIFindings)
				}
			}
		})
	}
}

func TestScanCustomPIICategoryOutsideServerLimit(t *testing.T) {
	h := customHandler(t, customFake(), []string{"email"})
	rec := do(h, http.MethodPost, "/v1/scan", "application/json", `{"content":"x","pii_categories":["custom"]}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
	// all stays within the server's categories.
	resp := scanPII(t, h, string(must(json.Marshal(map[string]any{"content": customText, "pii_categories": []string{"all"}}))))
	if resp.RedactedContent != "社員番号はEMP-123456、メールは[REDACTED:EMAIL_ADDRESS]" {
		t.Errorf("redacted_content = %q", resp.RedactedContent)
	}
}

func TestScanUnknownCategoryWithoutCustomConfig(t *testing.T) {
	h := newPIIHandler(t, customFake())
	rec := do(h, http.MethodPost, "/v1/scan", "application/json", `{"content":"x","pii_categories":["custom"]}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestSanitizePromptCustomPIICategory(t *testing.T) {
	tests := []struct {
		name       string
		anonymize  any
		server     []string
		want       string
		identified []string
	}{
		{"custom", []string{"custom", "email"}, nil, "社員番号は[REDACTED:EMPLOYEE_ID]、メールは[REDACTED:EMAIL_ADDRESS]", []string{"custom", "email"}},
		{"all", []string{"all"}, nil, "社員番号は[REDACTED:EMPLOYEE_ID]、メールは[REDACTED:EMAIL_ADDRESS]", []string{"custom", "email"}},
		{"email only", []string{"email"}, nil, "社員番号はEMP-123456、メールは[REDACTED:EMAIL_ADDRESS]", []string{"email"}},
		{"outside server limit", []string{"custom", "email"}, []string{"email"}, "社員番号はEMP-123456、メールは[REDACTED:EMAIL_ADDRESS]", []string{"email"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := rpc(t, customHandler(t, customFake(), tt.server), sanitizeBodyAnonymize(t, tt.anonymize, customText))
			if resp.Result == nil {
				t.Fatalf("error: %+v", resp.Error)
			}
			if got := resp.Result.Text[0].SanitizedText; got != tt.want {
				t.Errorf("sanitized_text = %q, want %q", got, tt.want)
			}
			if !slices.Equal(resp.Result.IdentifiedPII, tt.identified) {
				t.Errorf("identified_pii = %v, want %v", resp.Result.IdentifiedPII, tt.identified)
			}
		})
	}
}
