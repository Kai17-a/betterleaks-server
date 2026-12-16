package scan

import (
	"sort"
	"strings"
)

// Redacted is what takes the place of a secret.
const Redacted = "REDACTED"

// Mask is a part of the content to replace with a placeholder named after
// Rule: a betterleaks rule ID, or an entity type when PII is set.
type Mask struct {
	Span
	Rule string
	PII  bool
	// leadEnd, when not 0, is the end of the match that Rule comes from, in
	// a mask that merged several literal matches. Masks are ranked by it
	// rather than by End, as the unmerged matches would be.
	leadEnd int
}

// rankEnd is the end that orders m among masks with the same start.
func (m Mask) rankEnd() int {
	if m.leadEnd > 0 {
		return m.leadEnd
	}
	return m.End
}

// Replacement is a range of the original text and the placeholder that took
// its place. Rule and PII are those of the mask the placeholder is named
// after.
type Replacement struct {
	Span
	Label string
	Rule  string
	PII   bool
}

// Redact returns content with every mask replaced by "[REDACTED:<rule>]", and
// what it replaced, ordered by position. Masks cover whole matches, not only
// the secret in them: a match can span more than one credential (e.g. a
// connection URI with a password and a token), and an encoded secret does not
// occur literally. The secrets of lit are also masked wherever else they occur
// verbatim, because the library reports a secret only where a rule matched its
// surroundings.
func Redact(content string, masks []Mask, lit *Literals) (string, []Replacement) {
	trimmed := make([]Mask, 0, len(masks))
	for _, m := range masks {
		// Rules may match a trailing delimiter; keep the surrounding
		// whitespace out of the placeholder.
		for m.End > m.Start && isSpace(content[m.End-1]) {
			m.End--
		}
		for m.Start < m.End && isSpace(content[m.Start]) {
			m.Start++
		}
		if m.Len() > 0 {
			trimmed = append(trimmed, m)
		}
	}
	trimmed = append(trimmed, lit.find(content)...)

	labels := make(map[string]string)
	return applyMasks(content, trimmed, func(ruleID string) string {
		label, ok := labels[ruleID]
		if !ok {
			label = "[" + Redacted + ":" + ruleID + "]"
			// A secret that happens to be part of the rule name must not
			// reappear through the placeholder.
			if len(lit.find(label)) > 0 {
				label = "[" + Redacted + "]"
			}
			labels[ruleID] = label
		}
		return label
	})
}

// applyMasks returns text with the masked ranges replaced, and the
// replacements made in order. Overlapping masks become one replacement, named
// after the earliest and widest of them, or after the first credential among
// them: personal data overlapping a credential is usually a misreading of it
// (a token taken for a name).
func applyMasks(text string, masks []Mask, label func(ruleID string) string) (string, []Replacement) {
	if len(masks) == 0 {
		return text, nil
	}
	sort.SliceStable(masks, func(i, j int) bool {
		if masks[i].Start != masks[j].Start {
			return masks[i].Start < masks[j].Start
		}
		return masks[i].rankEnd() > masks[j].rankEnd()
	})

	var b strings.Builder
	b.Grow(len(text))
	var reps []Replacement
	pos := 0
	for i := 0; i < len(masks); {
		m := masks[i]
		for i++; i < len(masks) && masks[i].Start < m.End; i++ {
			m.End = max(m.End, masks[i].End)
			if m.PII && !masks[i].PII {
				m.Rule, m.PII = masks[i].Rule, false
			}
		}
		l := label(m.Rule)
		b.WriteString(text[pos:m.Start])
		b.WriteString(l)
		reps = append(reps, Replacement{Span: m.Span, Label: l, Rule: m.Rule, PII: m.PII})
		pos = m.End
	}
	b.WriteString(text[pos:])
	return b.String(), reps
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}
