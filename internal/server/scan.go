package server

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/report"
)

// Content is scanned in overlapping byte windows rather than as one fragment.
// The library's cost is quadratic in the findings of a fragment and it clones
// the whole containing line per finding, so bounding the fragment bounds both,
// whatever the line lengths. The overlap is what keeps a secret that straddles
// a cut detectable: anything up to scanOverlapBytes long lies entirely inside
// at least one window. That has to cover a match together with the context
// its rule looks at (up to 8 KiB on either side for generic-password).
const (
	scanWindowBytes  = 64 << 10
	scanOverlapBytes = 32 << 10
)

// minLiteralSecretBytes is the shortest secret that is also masked wherever
// else it literally occurs. Shorter values are too likely to be ordinary text.
const minLiteralSecretBytes = 8

const confidenceAttr = "confidence"

// span is a half-open byte range [start, end) of the scanned content.
type span struct{ start, end int }

func (s span) len() int { return s.end - s.start }

// mask is a part of the content to replace with a placeholder named after
// rule: a betterleaks rule ID, or an entity type when pii is set.
type mask struct {
	span
	rule string
	pii  bool
	// leadEnd, when not 0, is the end of the match that rule comes from, in
	// a mask that merged several literal matches. Masks are ranked by it
	// rather than by end, as the unmerged matches would be.
	leadEnd int
}

// rankEnd is the end that orders m among masks with the same start.
func (m mask) rankEnd() int {
	if m.leadEnd > 0 {
		return m.leadEnd
	}
	return m.end
}

// detection is a finding located in the whole content rather than in the
// window it was found in.
type detection struct {
	finding report.Finding
	// match is where the finding sits in the content. It is the zero span for
	// findings without a position (path-only rules).
	match span
}

// scanResult is what a scan of a whole content found. What to report and what
// to mask are kept apart on purpose: reporting drops duplicates and leftovers
// of the windowing, masking must not lose anything any window saw.
type scanResult struct {
	// detections are the findings to report, ordered by position.
	detections []detection
	// masks are the matches of every finding and component in every window.
	masks []mask
	// secrets maps each secret value of a finding or component to the rule
	// that found it first.
	secrets map[string]string
	// pii is the personal data found, ordered by position.
	pii []PIIEntity
}

func (d detection) positioned() bool { return d.match.len() > 0 }

// windows returns the scan windows covering content, cut on rune boundaries.
func windows(content string, size, overlap int) []span {
	n := len(content)
	if n <= size {
		return []span{{0, n}}
	}
	var out []span
	start := 0
	for {
		end := runeStart(content, min(start+size, n))
		if end <= start {
			// Only possible with invalid UTF-8; fall back to a byte cut.
			end = min(start+size, n)
		}
		out = append(out, span{start, end})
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

// lineStarts returns the byte offset at which each line of s begins.
func lineStarts(s string) []int {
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
func localSpan(text string, starts []int, p position, match string, decoded bool) (span, bool) {
	if p.startLine < 1 || p.endLine < p.startLine || p.endLine > len(starts) || p.startColumn < 1 || p.endColumn < 0 {
		return span{}, false
	}
	s := span{starts[p.startLine-1] + p.startColumn - 1, starts[p.endLine-1] + p.endColumn}
	if s.start >= s.end || s.end > len(text) {
		return span{}, false
	}
	if decoded || match == "" || text[s.start:s.end] == match {
		return s, true
	}
	from := max(0, s.start-len(match))
	to := min(len(text), s.end+len(match))
	if i := strings.Index(text[from:to], match); i >= 0 {
		return span{from + i, from + i + len(match)}, true
	}
	return s, true
}

func isDecoded(tags []string) bool {
	for _, t := range tags {
		if strings.HasPrefix(t, "decoded:") {
			return true
		}
	}
	return false
}

// scanContent scans content window by window.
func scanContent(ctx context.Context, sc Scanner, content, path string) (scanResult, error) {
	wins := windows(content, scanWindowBytes, scanOverlapBytes)
	res := scanResult{secrets: make(map[string]string)}
	seen := make(map[string]struct{})

	for i, w := range wins {
		if err := ctx.Err(); err != nil {
			return scanResult{}, err
		}
		text := content[w.start:w.end]
		found, err := sc.ScanFragment(ctx, text, path, i == 0)
		if err != nil {
			return scanResult{}, err
		}
		if len(found) == 0 {
			continue
		}

		starts := lineStarts(text)
		for _, f := range found {
			decoded := isDecoded(f.Tags)
			var d detection
			cut := false
			pos := position{f.StartLine, f.StartColumn, f.EndLine, f.EndColumn}
			if local, ok := localSpan(text, starts, pos, f.Match, decoded); ok {
				d.match = span{w.start + local.start, w.start + local.end}
				res.masks = append(res.masks, mask{span: d.match, rule: f.RuleID})
				cut = cutShort(local, len(text), i == 0, i == len(wins)-1)
			}
			// A match cut short by a window edge is masked but its secret is
			// only a fragment of the real one, which a neighbour reports.
			if !cut {
				res.addSecret(f.Secret, f.RuleID)
			}
			// Multi-part rules report the parts they combined; each part is
			// a credential in its own right.
			for _, set := range f.ComponentSets {
				for _, c := range set.Components {
					res.addSecret(c.Secret, c.RuleID)
					pos := position{c.StartLine, c.StartColumn, c.EndLine, c.EndColumn}
					if local, ok := localSpan(text, starts, pos, c.Match, decoded); ok {
						res.masks = append(res.masks, mask{span: span{w.start + local.start, w.start + local.end}, rule: c.RuleID})
					}
				}
			}
			if cut {
				continue
			}

			key := fmt.Sprintf("%s\x00%d\x00%d\x00%s", f.RuleID, d.match.start, d.match.end, f.Secret)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}

			// Drop everything that keeps the window and its lines alive.
			f.Line = ""
			f.Fragment = nil
			f.MatchContext = ""
			f.CaptureGroups = nil
			f.ComponentSets = nil
			d.finding = f
			res.detections = append(res.detections, d)
		}
	}

	res.detections = dropContained(res.detections)
	relocate(res.detections, content, path)
	return res, nil
}

func (r *scanResult) addSecret(secret, ruleID string) {
	if secret == "" {
		return
	}
	if _, ok := r.secrets[secret]; !ok {
		r.secrets[secret] = ruleID
	}
}

// cutShort reports whether a match touches a window edge that is a cut rather
// than the real start or end of the content, and is short enough that the
// neighbouring window holds the same text away from its own edges. Such a
// match may be a truncated secret; the neighbour reports the complete one.
func cutShort(local span, textLen int, first, last bool) bool {
	if local.len() >= scanOverlapBytes {
		return false
	}
	return (!last && local.end == textLen) || (!first && local.start == 0)
}

// dropContained sorts detections by position and removes those of a rule that
// lie strictly inside another detection of the same rule: leftovers of a
// secret that a window boundary cut in two.
func dropContained(dets []detection) []detection {
	sort.SliceStable(dets, func(i, j int) bool {
		a, b := dets[i].match, dets[j].match
		if a.start != b.start {
			return a.start < b.start
		}
		return a.end > b.end
	})

	widest := make(map[string]span)
	kept := dets[:0]
	for _, d := range dets {
		if d.positioned() {
			if w, ok := widest[d.finding.RuleID]; ok && d.match.end <= w.end && d.match != w {
				continue
			}
			if w, ok := widest[d.finding.RuleID]; !ok || d.match.end > w.end {
				widest[d.finding.RuleID] = d.match
			}
		}
		kept = append(kept, d)
	}
	return kept
}

// relocate rewrites line, column and fingerprint from window-relative to
// content-relative values.
func relocate(dets []detection, content, path string) {
	var starts []int
	for i := range dets {
		d := &dets[i]
		if !d.positioned() {
			continue
		}
		if starts == nil {
			starts = lineStarts(content)
		}
		last := d.match.end - 1
		startLine := sort.SearchInts(starts, d.match.start+1) - 1
		endLine := sort.SearchInts(starts, last+1) - 1

		f := &d.finding
		f.StartLine = startLine + 1
		f.StartColumn = d.match.start - starts[startLine] + 1
		f.EndLine = endLine + 1
		f.EndColumn = last - starts[endLine] + 1
		f.Fingerprint = fmt.Sprintf("%s:%s:%d", path, f.RuleID, f.StartLine)
	}
}

// literals finds the detected secrets wherever they occur verbatim. It is an
// Aho-Corasick automaton that keeps, at each end position, only the longest
// secret ending there, and merges overlapping matches while it searches: the
// secrets come from the scanned content, and overlapping ones of many lengths
// would otherwise give a match per secret per position.
type literals struct {
	// root holds the transitions out of the start state, 0 for none.
	root [256]int32
	// next holds the other transitions, keyed by state<<8 | byte.
	next map[uint64]int32
	fail []int32
	// out is the index in words of the longest secret that ends in the
	// state, -1 for none.
	out   []int32
	words []string
	rules map[string]string
}

// newLiterals returns nil if no secret is long enough to search for.
func newLiterals(secrets map[string]string) *literals {
	var words []string
	for secret := range secrets {
		if len(secret) >= minLiteralSecretBytes {
			words = append(words, secret)
		}
	}
	if len(words) == 0 {
		return nil
	}
	sort.Strings(words)

	l := &literals{next: make(map[uint64]int32), fail: []int32{0}, out: []int32{-1}, words: words, rules: secrets}
	kids := [][]int32{nil}
	label := []byte{0}
	for wi, w := range words {
		var s int32
		for i := 0; i < len(w); i++ {
			t, ok := l.step(s, w[i])
			if !ok {
				t = int32(len(l.fail))
				l.fail = append(l.fail, 0)
				l.out = append(l.out, -1)
				kids = append(kids, nil)
				label = append(label, w[i])
				kids[s] = append(kids[s], t)
				if s == 0 {
					l.root[w[i]] = t
				} else {
					l.next[uint64(s)<<8|uint64(w[i])] = t
				}
			}
			s = t
		}
		l.out[s] = int32(wi)
	}

	// Breadth first, so that the fail state of each state is done before it.
	queue := slices.Clone(kids[0])
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for _, t := range kids[s] {
			f := l.fail[s]
			for {
				if u, ok := l.step(f, label[t]); ok {
					l.fail[t] = u
					break
				}
				if f == 0 {
					break
				}
				f = l.fail[f]
			}
			if l.out[t] < 0 {
				l.out[t] = l.out[l.fail[t]]
			}
			queue = append(queue, t)
		}
	}
	return l
}

func (l *literals) step(s int32, c byte) (int32, bool) {
	if s == 0 {
		t := l.root[c]
		return t, t != 0
	}
	t, ok := l.next[uint64(s)<<8|uint64(c)]
	return t, ok
}

// find returns the ranges of text where secrets occur, ordered and with
// overlapping occurrences merged, so at most len(text)/minLiteralSecretBytes
// of them. A merged range is named after the rule of its earliest, then
// longest, secret, and keeps that secret's end as its leadEnd.
func (l *literals) find(text string) []mask {
	if l == nil {
		return nil
	}
	var out []mask
	var s int32
	for i := 0; i < len(text); i++ {
		for {
			if t, ok := l.step(s, text[i]); ok {
				s = t
				break
			}
			if s == 0 {
				break
			}
			s = l.fail[s]
		}
		w := l.out[s]
		if w < 0 {
			continue
		}
		word := l.words[w]
		m := mask{span: span{i + 1 - len(word), i + 1}, rule: l.rules[word], leadEnd: i + 1}
		for len(out) > 0 && out[len(out)-1].end > m.start {
			last := out[len(out)-1]
			out = out[:len(out)-1]
			if last.start < m.start {
				m.start, m.rule, m.leadEnd = last.start, last.rule, last.leadEnd
			}
		}
		out = append(out, m)
	}
	return out
}

// redact replaces every occurrence of a secret in text with "REDACTED".
func (l *literals) redact(text string) string {
	out, _ := applyMasks(text, l.find(text), func(string) string { return redacted })
	return out
}

// redactContent returns content with every match replaced by
// "[REDACTED:<rule id>]" and all personal data by "[REDACTED:<entity type>]".
// The whole match is replaced, not only the secret in it: a match can span
// more than one credential (e.g. a connection URI with a password and a
// token), and an encoded secret does not occur literally.
// Secrets are also masked wherever else they occur verbatim, because the
// library reports a secret only where a rule matched its surroundings.
func redactContent(content string, res scanResult, lit *literals) string {
	out, _ := redactContentSpans(content, res, lit)
	return out
}

// redactContentSpans is redactContent that also returns what it replaced,
// ordered by position.
func redactContentSpans(content string, res scanResult, lit *literals) (string, []replacement) {
	masks := make([]mask, 0, len(res.masks)+len(res.pii))
	all := slices.Clip(res.masks)
	for _, e := range res.pii {
		all = append(all, mask{span: span{e.Start, e.End}, rule: e.Type, pii: true})
	}
	for _, m := range all {
		// Rules may match a trailing delimiter; keep the surrounding
		// whitespace out of the placeholder.
		for m.end > m.start && isSpace(content[m.end-1]) {
			m.end--
		}
		for m.start < m.end && isSpace(content[m.start]) {
			m.start++
		}
		if m.len() > 0 {
			masks = append(masks, m)
		}
	}
	masks = append(masks, lit.find(content)...)

	labels := make(map[string]string)
	return applyMasks(content, masks, func(ruleID string) string {
		label, ok := labels[ruleID]
		if !ok {
			label = "[" + redacted + ":" + ruleID + "]"
			// A secret that happens to be part of the rule name must not
			// reappear through the placeholder.
			if len(lit.find(label)) > 0 {
				label = "[" + redacted + "]"
			}
			labels[ruleID] = label
		}
		return label
	})
}

// replacement is a range of the original text and the placeholder that took
// its place. rule and pii are those of the mask the placeholder is named
// after.
type replacement struct {
	span
	label string
	rule  string
	pii   bool
}

// applyMasks returns text with the masked ranges replaced, and the
// replacements made in order. Overlapping masks become one replacement, named
// after the earliest and widest of them, or after the first credential among
// them: personal data overlapping a credential is usually a misreading of it
// (a token taken for a name).
func applyMasks(text string, masks []mask, label func(ruleID string) string) (string, []replacement) {
	if len(masks) == 0 {
		return text, nil
	}
	sort.SliceStable(masks, func(i, j int) bool {
		if masks[i].start != masks[j].start {
			return masks[i].start < masks[j].start
		}
		return masks[i].rankEnd() > masks[j].rankEnd()
	})

	var b strings.Builder
	b.Grow(len(text))
	var reps []replacement
	pos := 0
	for i := 0; i < len(masks); {
		m := masks[i]
		for i++; i < len(masks) && masks[i].start < m.end; i++ {
			m.end = max(m.end, masks[i].end)
			if m.pii && !masks[i].pii {
				m.rule, m.pii = masks[i].rule, false
			}
		}
		l := label(m.rule)
		b.WriteString(text[pos:m.start])
		b.WriteString(l)
		reps = append(reps, replacement{span: m.span, label: l, rule: m.rule, pii: m.pii})
		pos = m.end
	}
	b.WriteString(text[pos:])
	return b.String(), reps
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}
