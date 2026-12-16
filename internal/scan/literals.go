package scan

import (
	"slices"
	"sort"
)

// minLiteralSecretBytes is the shortest secret that is also masked wherever
// else it literally occurs. Shorter values are too likely to be ordinary text.
const minLiteralSecretBytes = 8

// Literals finds the detected secrets wherever they occur verbatim. It is an
// Aho-Corasick automaton that keeps, at each end position, only the longest
// secret ending there, and merges overlapping matches while it searches: the
// secrets come from the scanned content, and overlapping ones of many lengths
// would otherwise give a match per secret per position.
type Literals struct {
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

// NewLiterals searches for the secrets, which map to the rule that found
// them. It returns nil if no secret is long enough to search for; a nil
// *Literals finds nothing.
func NewLiterals(secrets map[string]string) *Literals {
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

	l := &Literals{next: make(map[uint64]int32), fail: []int32{0}, out: []int32{-1}, words: words, rules: secrets}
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

func (l *Literals) step(s int32, c byte) (int32, bool) {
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
func (l *Literals) find(text string) []Mask {
	if l == nil {
		return nil
	}
	var out []Mask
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
		m := Mask{Span: Span{i + 1 - len(word), i + 1}, Rule: l.rules[word], leadEnd: i + 1}
		for len(out) > 0 && out[len(out)-1].End > m.Start {
			last := out[len(out)-1]
			out = out[:len(out)-1]
			if last.Start < m.Start {
				m.Start, m.Rule, m.leadEnd = last.Start, last.Rule, last.leadEnd
			}
		}
		out = append(out, m)
	}
	return out
}

// Redact replaces every occurrence of a secret in text with Redacted.
func (l *Literals) Redact(text string) string {
	out, _ := applyMasks(text, l.find(text), func(string) string { return Redacted })
	return out
}
