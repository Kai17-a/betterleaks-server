package scan

import "testing"

// Merging literal matches must not change which rule names the placeholder:
// the earliest, then widest, match of all, as without the merge.
func TestLiteralMergeKeepsRulePriority(t *testing.T) {
	content := "abcdefghijkl tail"
	res := Result{
		Masks:   []Mask{{Span: Span{0, 10}, Rule: "direct"}},
		Secrets: map[string]string{"abcdefgh": "short", "efghijkl": "later"},
	}
	got, _ := Redact(content, res.Masks, NewLiterals(res.Secrets))
	if want := "[REDACTED:direct] tail"; got != want {
		t.Errorf("redacted = %q, want %q", got, want)
	}
}
