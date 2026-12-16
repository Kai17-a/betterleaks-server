package pii

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const employeeConfig = `
recognizers:
  - entity: EMPLOYEE_ID
    context: [社員番号]
    patterns:
      - name: employee id
        regex: 'EMP-[0-9]{6}'
        score: 0.8
  - entity: CONTRACT_ID
    category: general
    patterns:
      - regex: 'CT-[0-9]{8}'
        score: 0.7
`

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pii.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadCustomEntities(t *testing.T) {
	got, err := LoadCustomEntities(writeConfig(t, employeeConfig))
	if err != nil {
		t.Fatal(err)
	}
	want := []CustomEntity{{Entity: "EMPLOYEE_ID", Category: "custom"}, {Entity: "CONTRACT_ID", Category: "general"}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestLoadCustomEntitiesErrors(t *testing.T) {
	const p = "    patterns: [{regex: 'a', score: 0.5}]\n"
	tests := map[string]string{
		"empty":            "",
		"no recognizers":   "recognizers: []\n",
		"unknown key":      "recognizers:\n  - entity: A\n    color: red\n" + p,
		"unknown top key":  "other: 1\nrecognizers:\n  - entity: A\n" + p,
		"lower entity":     "recognizers:\n  - entity: employee\n" + p,
		"no entity":        "recognizers:\n  -" + p[5:],
		"no patterns":      "recognizers:\n  - entity: A\n",
		"empty regex":      "recognizers:\n  - entity: A\n    patterns: [{regex: '', score: 0.5}]\n",
		"bad score":        "recognizers:\n  - entity: A\n    patterns: [{regex: 'a', score: 2}]\n",
		"zero score":       "recognizers:\n  - entity: A\n    patterns: [{regex: 'a', score: 0}]\n",
		"reserved":         "recognizers:\n  - entity: A\n    category: all\n" + p,
		"bad category":     "recognizers:\n  - entity: A\n    category: Custom\n" + p,
		"duplicate entity": "recognizers:\n  - entity: A\n" + p + "  - entity: A\n" + p,
		"broken yaml":      "recognizers: [\n",
		"reserved entity":  "recognizers:\n  - entity: PASSWORD\n" + p,
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			path := writeConfig(t, content)
			_, err := LoadCustomEntities(path)
			if err == nil {
				t.Fatal("err = nil, want an error")
			}
			if !strings.Contains(err.Error(), path) {
				t.Errorf("error %q does not name the file", err)
			}
		})
	}
	if _, err := LoadCustomEntities(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("missing file: err = nil")
	}
}

func TestWithCustom(t *testing.T) {
	builtin := BuiltinCategories()
	cats, err := builtin.WithCustom([]CustomEntity{{"EMPLOYEE_ID", "custom"}, {"CONTRACT_ID", "general"}, {"BADGE_ID", "staff"}})
	if err != nil {
		t.Fatal(err)
	}

	// The built-in set is left alone.
	if slices.Contains(builtin.AllEntities(), "EMPLOYEE_ID") {
		t.Fatal("WithCustom changed the built-in categories")
	}

	for _, c := range []string{"custom", "staff", "general", "email"} {
		if err := cats.Check([]string{c}); err != nil {
			t.Errorf("Check(%q) = %v", c, err)
		}
	}
	if got, _ := cats.EntitiesFor([]string{"custom"}, true); !slices.Equal(got, []string{"EMPLOYEE_ID"}) {
		t.Errorf("custom = %v", got)
	}
	if got, _ := cats.EntitiesFor([]string{"general"}, true); !slices.Contains(got, "CONTRACT_ID") || !slices.Contains(got, "PERSON") {
		t.Errorf("general = %v", got)
	}
	for _, e := range []string{"EMPLOYEE_ID", "CONTRACT_ID", "BADGE_ID"} {
		if !slices.Contains(cats.AllEntities(), e) {
			t.Errorf("all lacks %s", e)
		}
	}
	if got, _ := cats.EntitiesFor([]string{"all"}, true); !slices.Equal(got, cats.AllEntities()) {
		t.Errorf("all = %v", got)
	}

	// Default masking covers a custom type only through a default category.
	def := cats.DefaultScanEntities()
	if slices.Contains(def, "EMPLOYEE_ID") || slices.Contains(def, "BADGE_ID") || !slices.Contains(def, "CONTRACT_ID") {
		t.Errorf("default = %v", def)
	}

	for entity, want := range map[string]string{"EMPLOYEE_ID": "custom", "CONTRACT_ID": "general", "BADGE_ID": "staff", "URL": "url", "EMAIL_ADDRESS": "email"} {
		if got := cats.CategoryOf(entity); got != want {
			t.Errorf("CategoryOf(%s) = %q, want %q", entity, got, want)
		}
	}

	// Allowed entities limit custom categories like built-in ones.
	allowed, _ := cats.EntitiesFor([]string{"email"}, true)
	if err := cats.CheckAllowed(allowed, []string{"custom"}); err == nil {
		t.Error("CheckAllowed(custom) outside email = nil")
	}
}

func TestWithCustomRejectsBuiltinEntity(t *testing.T) {
	// PASSWORD is what credentials are reported as; a custom type of that
	// name would be reported as credentials.
	for _, e := range []string{"EMAIL_ADDRESS", CredentialEntity} {
		if _, err := BuiltinCategories().WithCustom([]CustomEntity{{e, "custom"}}); err == nil {
			t.Errorf("WithCustom(%s): err = nil, want an error", e)
		}
	}
}
