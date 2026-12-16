package scan

import (
	"strings"
	"testing"
)

func TestLiteralsFind(t *testing.T) {
	lit := NewLiterals(map[string]string{
		"abcdefgh":     "r1",
		"efghijkl":     "r2", // overlaps r1 from a later start
		"abcdefghXYZW": "r3", // r1 is its prefix
		"short":        "r4", // below the length limit
	})
	tests := map[string]string{
		"abcdefghijkl":         "REDACTED",
		"<abcdefgh>":           "<REDACTED>",
		"abcdefghXYZW tail":    "REDACTED tail",
		"x abcdefghXY efghijk": "x REDACTEDXY efghijk",
		"short stays":          "short stays",
		"":                     "",
	}
	for in, want := range tests {
		if got := lit.Redact(in); got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
	if got := (*Literals)(nil).Redact("abcdefgh"); got != "abcdefgh" {
		t.Errorf("nil literals changed the text: %q", got)
	}
}

// Overlapping secrets of many lengths must not make the literal search return
// a match per secret per position: the matches are merged as they are found.
func TestLiteralsFindIsBoundedByText(t *testing.T) {
	const period = "a1B2c3D4e5F6g7H8i9J0"
	text := strings.Repeat(period, 400)
	secrets := make(map[string]string)
	for phase := range len(period) {
		for n := minLiteralSecretBytes; n <= 200; n++ {
			secrets[text[phase:phase+n]] = "r"
		}
	}
	lit := NewLiterals(secrets)
	masks := lit.find(text)
	if len(masks) > len(text)/minLiteralSecretBytes {
		t.Fatalf("find returned %d masks for %d bytes", len(masks), len(text))
	}
	if got := lit.Redact(text); got != Redacted {
		t.Fatalf("redact = %.40q, want %q", got, Redacted)
	}
}

// Merged matches keep the rule of the earliest, then longest, secret, and
// matches that only touch stay apart.
func TestLiteralsFindMerges(t *testing.T) {
	lit := NewLiterals(map[string]string{
		"abcdefgh":     "r1",
		"efghijkl":     "r2",
		"abcdefghXYZW": "r3",
		"mnopqrst":     "r4",
	})
	got := lit.find("abcdefghijkl mnopqrstabcdefghXYZW")
	want := []Mask{
		{Span: Span{0, 12}, Rule: "r1", leadEnd: 8},
		{Span: Span{13, 21}, Rule: "r4", leadEnd: 21},
		{Span: Span{21, 33}, Rule: "r3", leadEnd: 33},
	}
	if len(got) != len(want) {
		t.Fatalf("find = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("mask %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}
