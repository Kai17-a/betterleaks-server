package main

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"betterleaks-server/internal/pii"
)

func TestListFlag(t *testing.T) {
	f := &listFlag{values: splitList("email, phone")}
	if !slices.Equal(f.values, []string{"email", "phone"}) {
		t.Fatalf("default = %v", f.values)
	}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.Var(f, "pii-categories", "")
	if err := fs.Parse([]string{"-pii-categories", "general,ip", "-pii-categories", " url ", "-pii-categories="}); err != nil {
		t.Fatal(err)
	}
	// The command line replaces the environment and its uses add up.
	if want := []string{"general", "ip", "url"}; !slices.Equal(f.values, want) {
		t.Errorf("values = %v, want %v", f.values, want)
	}
}

func TestSplitList(t *testing.T) {
	if got := splitList(" a, ,b,"); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("splitList = %q", got)
	}
	if got := splitList("  "); got != nil {
		t.Errorf("splitList(blank) = %q, want nil", got)
	}
}

func TestConfigFlag(t *testing.T) {
	tests := []struct {
		name string
		env  string
		args []string
		want string
	}{
		{"unset", "", nil, ""},
		{"env", "/config/env.toml", nil, "/config/env.toml"},
		{"flag", "", []string{"-config", "/config/flag.toml"}, "/config/flag.toml"},
		{"flag over env", "/config/env.toml", []string{"-config", "/config/flag.toml"}, "/config/flag.toml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			getenv := func(name string) string {
				if name == configEnv {
					return tt.env
				}
				return ""
			}
			path := configFlag(fs, getenv)
			if err := fs.Parse(tt.args); err != nil {
				t.Fatal(err)
			}
			if *path != tt.want {
				t.Errorf("config = %q, want %q", *path, tt.want)
			}
		})
	}
}

func TestLoadPIICatalog(t *testing.T) {
	cats, err := loadPIICatalog("")
	if err != nil || cats != pii.BuiltinCategories() {
		t.Fatalf("loadPIICatalog(\"\") = %v, %v; want the built-in categories", cats, err)
	}

	dir := t.TempDir()
	good := filepath.Join(dir, "pii.yaml")
	if err := os.WriteFile(good, []byte("recognizers:\n  - entity: EMPLOYEE_ID\n    patterns: [{regex: 'EMP-[0-9]{6}', score: 0.8}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cats, err = loadPIICatalog(good)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := cats.EntitiesFor([]string{"custom"}, true); !slices.Equal(got, []string{"EMPLOYEE_ID"}) {
		t.Errorf("custom = %v", got)
	}

	builtinEntity := filepath.Join(dir, "builtin.yaml")
	if err := os.WriteFile(builtinEntity, []byte("recognizers:\n  - entity: PERSON\n    patterns: [{regex: 'x', score: 0.8}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{builtinEntity, filepath.Join(dir, "missing.yaml")} {
		if _, err := loadPIICatalog(path); err == nil {
			t.Errorf("loadPIICatalog(%s) = nil error", path)
		}
	}
}
