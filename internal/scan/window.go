package scan

import (
	"strings"
	"unicode/utf8"
)

// Span is a half-open byte range [Start, End) of the scanned content.
type Span struct{ Start, End int }

// Len is the number of bytes in s.
func (s Span) Len() int { return s.End - s.Start }

// windows returns the scan windows covering content, cut on rune boundaries.
func windows(content string, size, overlap int) []Span {
	n := len(content)
	if n <= size {
		return []Span{{0, n}}
	}
	var out []Span
	start := 0
	for {
		end := runeStart(content, min(start+size, n))
		if end <= start {
			// Only possible with invalid UTF-8; fall back to a byte cut.
			end = min(start+size, n)
		}
		out = append(out, Span{start, end})
		if end == n {
			return out
		}
		next := runeStart(content, end-overlap)
		if next <= start {
			next = end
		}
		start = next
	}
}

// runeStart moves i back to the start of the rune it points into.
func runeStart(s string, i int) int {
	for i > 0 && i < len(s) && !utf8.RuneStart(s[i]) {
		i--
	}
	return i
}

// LineStarts returns the byte offset at which each line of s begins.
func LineStarts(s string) []int {
	starts := []int{0}
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// position is where the library says a match is: 1-based lines, 1-based byte
// start column, and an end column that is the exclusive byte offset within the
// end line (0 when the match ends right after a line break).
type position struct{ startLine, startColumn, endLine, endColumn int }

// localSpan converts a library position into a byte range of the fragment
// text. decoded matches are not literally in the text, so only their range is
// used; for the others the range is checked against the match, because the
// library trims leading line breaks off a match without moving its start.
func localSpan(text string, starts []int, p position, match string, decoded bool) (Span, bool) {
	if p.startLine < 1 || p.endLine < p.startLine || p.endLine > len(starts) || p.startColumn < 1 || p.endColumn < 0 {
		return Span{}, false
	}
	s := Span{starts[p.startLine-1] + p.startColumn - 1, starts[p.endLine-1] + p.endColumn}
	if s.Start >= s.End || s.End > len(text) {
		return Span{}, false
	}
	if decoded || match == "" || text[s.Start:s.End] == match {
		return s, true
	}
	from := max(0, s.Start-len(match))
	to := min(len(text), s.End+len(match))
	if i := strings.Index(text[from:to], match); i >= 0 {
		return Span{from + i, from + i + len(match)}, true
	}
	return s, true
}
