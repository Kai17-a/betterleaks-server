package scan

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestWindows(t *testing.T) {
	tests := []struct {
		name          string
		content       string
		size, overlap int
		wantCount     int
	}{
		{"empty", "", 8, 2, 1},
		{"fits", "abcdefgh", 8, 2, 1},
		{"ascii", strings.Repeat("a", 20), 8, 2, 3},
		{"multibyte", strings.Repeat("あ", 20), 8, 2, 0},
		{"mixed", strings.Repeat("aあ🙂\n", 15), 9, 4, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wins := windows(tt.content, tt.size, tt.overlap)
			if tt.wantCount > 0 && len(wins) != tt.wantCount {
				t.Fatalf("got %d windows, want %d: %v", len(wins), tt.wantCount, wins)
			}
			if wins[0].Start != 0 || wins[len(wins)-1].End != len(tt.content) {
				t.Fatalf("windows do not cover the content: %v", wins)
			}
			for i, w := range wins {
				if w.Len() > tt.size {
					t.Errorf("window %d is %d bytes, limit %d", i, w.Len(), tt.size)
				}
				if !utf8.ValidString(tt.content[w.Start:w.End]) {
					t.Errorf("window %d splits a rune: %v", i, w)
				}
				if i == 0 {
					continue
				}
				prev := wins[i-1]
				if w.Start <= prev.Start || w.End <= prev.End {
					t.Errorf("window %d does not advance: %v after %v", i, w, prev)
				}
				if w.Start > prev.End {
					t.Errorf("gap between window %d and %d: %v, %v", i-1, i, prev, w)
				}
			}
		})
	}
}

func TestLocalSpan(t *testing.T) {
	text := "ab\ncdef\n\nSECRET\nxyz"
	starts := LineStarts(text)
	tests := []struct {
		name    string
		pos     position
		match   string
		decoded bool
		want    string
		ok      bool
	}{
		{"single line", position{2, 2, 2, 3}, "de", false, "de", true},
		{"multi line", position{1, 2, 2, 2}, "b\ncd", false, "b\ncd", true},
		{"ends right after a line break", position{2, 3, 3, 0}, "ef\n", false, "ef\n", true},
		// The library trims leading line breaks from the match but keeps the
		// untrimmed start, so the range is shifted left of the match.
		{"leading line break trimmed", position{2, 5, 3, 5}, "SECRET", false, "SECRET", true},
		{"decoded range is taken as is", position{2, 1, 2, 4}, "not in text", true, "cdef", true},
		{"line zero", position{0, 0, 0, 0}, "", false, "", false},
		{"line out of range", position{9, 1, 9, 2}, "x", false, "", false},
		{"past the end", position{5, 1, 5, 9}, "x", false, "", false},
		{"empty", position{2, 2, 2, 1}, "", false, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := localSpan(text, starts, tt.pos, tt.match, tt.decoded)
			if ok != tt.ok {
				t.Fatalf("ok = %v, want %v", ok, tt.ok)
			}
			if ok && text[got.Start:got.End] != tt.want {
				t.Fatalf("span = %q, want %q", text[got.Start:got.End], tt.want)
			}
		})
	}
}
