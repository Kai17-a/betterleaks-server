package main

import (
	"flag"
	"slices"
	"testing"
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
