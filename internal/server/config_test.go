package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"betterleaks-server/internal/scan"
)

// Rules from a config file are listed and masked like the built-in ones.
func TestCustomRulesFromConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "betterleaks.toml")
	config := `[extend]
useDefault = true

[[rules]]
id = "employee-id"
description = "社員番号"
regex = 'EMP-[0-9]{6}'
`
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	sc, err := scan.NewBetterleaksScanner(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	h := New(sc, Options{Logger: discardLogger()})

	rules := decode[rulesResponse](t, do(h, http.MethodGet, "/v1/rules", "", ""))
	ids := make([]string, 0, len(rules.Rules))
	for _, r := range rules.Rules {
		ids = append(ids, r.ID)
	}
	if !slices.Contains(ids, "employee-id") || !slices.Contains(ids, "github-pat") {
		t.Fatalf("rules lack employee-id or github-pat: %v", ids)
	}

	body := scanBody(t, scanRequest{Content: "社員番号 EMP-123456、token " + testSecret})
	rec := do(h, http.MethodPost, "/v1/scan", "application/json", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decode[scanResponse](t, rec)
	for _, want := range []string{"[REDACTED:employee-id]", "[REDACTED:github-pat]"} {
		if !strings.Contains(resp.RedactedContent, want) {
			t.Errorf("redacted_content = %q, want it to contain %s", resp.RedactedContent, want)
		}
	}
	if strings.Contains(rec.Body.String(), "EMP-123456") {
		t.Error("response still contains EMP-123456")
	}
}
