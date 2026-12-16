package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// githubToken is assembled at runtime so no literal token sits in the repo.
var githubToken = "ghp_" + "x9Kd2LmQ7vRt4Yp8" + "Zs1Wn6Bc3Hf5Jg0Aa2Ee"

const employeeRule = `
[[rules]]
id = "employee-id"
description = "社員番号"
regex = 'EMP-[0-9]{6}'
`

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "betterleaks.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func hasRule(s Scanner, id string) bool {
	for _, r := range s.Rules() {
		if r.ID == id {
			return true
		}
	}
	return false
}

func findsRule(t *testing.T, s Scanner, text, id string) bool {
	t.Helper()
	res, err := Content(context.Background(), s, text, "")
	if err != nil {
		t.Fatalf("Content: %v", err)
	}
	for _, d := range res.Detections {
		if d.Finding.RuleID == id {
			return true
		}
	}
	return false
}

func TestNewBetterleaksScannerDefault(t *testing.T) {
	s, err := NewBetterleaksScanner(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(s, "github-pat") {
		t.Error("built-in rule github-pat is missing")
	}
	if hasRule(s, "employee-id") {
		t.Error("employee-id is loaded without a config file")
	}
}

func TestNewBetterleaksScannerExtendsDefault(t *testing.T) {
	path := writeConfig(t, "[extend]\nuseDefault = true\n"+employeeRule)
	s, err := NewBetterleaksScanner(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(s, "employee-id") || !hasRule(s, "github-pat") {
		t.Fatalf("rules = %d, want employee-id and github-pat", len(s.Rules()))
	}
	text := "id EMP-123456 token " + githubToken
	if !findsRule(t, s, text, "employee-id") {
		t.Error("EMP-123456 is not detected")
	}
	if !findsRule(t, s, text, "github-pat") {
		t.Error("the GitHub token is not detected")
	}
}

func TestNewBetterleaksScannerCustomOnly(t *testing.T) {
	// Without [extend] the file replaces the built-in rules.
	s, err := NewBetterleaksScanner(context.Background(), writeConfig(t, employeeRule))
	if err != nil {
		t.Fatal(err)
	}
	if got := len(s.Rules()); got != 1 || !hasRule(s, "employee-id") {
		t.Errorf("rules = %v, want only employee-id", s.Rules())
	}
}

func TestNewBetterleaksScannerInvalidConfig(t *testing.T) {
	tests := map[string]string{
		"missing file":  filepath.Join(t.TempDir(), "missing.toml"),
		"broken toml":   writeConfig(t, "[[rules]\nid = "),
		"bad regex":     writeConfig(t, "[[rules]]\nid = \"bad\"\nregex = '('\n"),
		"no regex":      writeConfig(t, "[[rules]]\nid = \"empty\"\n"),
		"no rules":      writeConfig(t, "title = \"empty\"\n"),
		"bad prefilter": writeConfig(t, "prefilter = 'path =='\n"+employeeRule),
	}
	for name, path := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := NewBetterleaksScanner(context.Background(), path)
			if err == nil {
				t.Fatal("err = nil, want an error")
			}
			if !strings.Contains(err.Error(), path) {
				t.Errorf("error %q does not name the file", err)
			}
		})
	}
}

// Global path allowlists (the config's prefilter) are not applied: the path
// comes from the sender, and a filter in front of an LLM must not let it turn
// masking off. This holds for the built-in rules and for a config file.
func TestPathAllowlistsAreNotApplied(t *testing.T) {
	custom := writeConfig(t, "[[allowlists]]\npaths = ['^ignore[.]txt$']\n"+employeeRule)
	tests := []struct {
		name, config, path, text, rule string
	}{
		{"config file", custom, "ignore.txt", "id EMP-123456", "employee-id"},
		{"built-in", "", "package-lock.json", "token " + githubToken, "github-pat"},
		{"built-in image", "", "logo.png", "token " + githubToken, "github-pat"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewBetterleaksScanner(context.Background(), tt.config)
			if err != nil {
				t.Fatal(err)
			}
			res, err := Content(context.Background(), s, tt.text, tt.path)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Masks) == 0 || res.Masks[0].Rule != tt.rule {
				t.Errorf("masks = %v, want a %s match in %s", res.Masks, tt.rule, tt.path)
			}
		})
	}
}
