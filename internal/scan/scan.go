package scan

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/betterleaks/betterleaks/report"
)

// Content is scanned in overlapping byte windows rather than as one fragment.
// The library's cost is quadratic in the findings of a fragment and it clones
// the whole containing line per finding, so bounding the fragment bounds both,
// whatever the line lengths. The overlap is what keeps a secret that straddles
// a cut detectable: anything up to OverlapBytes long lies entirely inside at
// least one window. That has to cover a match together with the context its
// rule looks at (up to 8 KiB on either side for generic-password).
const (
	WindowBytes  = 64 << 10
	OverlapBytes = 32 << 10
)

// Detection is a finding located in the whole content rather than in the
// window it was found in.
type Detection struct {
	Finding report.Finding
	// Match is where the finding sits in the content. It is the zero Span for
	// findings without a position (path-only rules).
	Match Span
}

func (d Detection) positioned() bool { return d.Match.Len() > 0 }

// Result is what a scan of a whole content found. What to report and what to
// mask are kept apart on purpose: reporting drops duplicates and leftovers of
// the windowing, masking must not lose anything any window saw.
type Result struct {
	// Detections are the findings to report, ordered by position.
	Detections []Detection
	// Masks are the matches of every finding and component in every window.
	Masks []Mask
	// Secrets maps each secret value of a finding or component to the rule
	// that found it first.
	Secrets map[string]string
}

func isDecoded(tags []string) bool {
	for _, t := range tags {
		if strings.HasPrefix(t, "decoded:") {
			return true
		}
	}
	return false
}

// Content scans content window by window.
func Content(ctx context.Context, sc Scanner, content, path string) (Result, error) {
	wins := windows(content, WindowBytes, OverlapBytes)
	res := Result{Secrets: make(map[string]string)}
	seen := make(map[string]struct{})

	for i, w := range wins {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		text := content[w.Start:w.End]
		found, err := sc.ScanFragment(ctx, text, path, i == 0)
		if err != nil {
			return Result{}, err
		}
		if len(found) == 0 {
			continue
		}

		starts := LineStarts(text)
		for _, f := range found {
			decoded := isDecoded(f.Tags)
			var d Detection
			cut := false
			pos := position{f.StartLine, f.StartColumn, f.EndLine, f.EndColumn}
			if local, ok := localSpan(text, starts, pos, f.Match, decoded); ok {
				d.Match = Span{w.Start + local.Start, w.Start + local.End}
				res.Masks = append(res.Masks, Mask{Span: d.Match, Rule: f.RuleID})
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
						res.Masks = append(res.Masks, Mask{Span: Span{w.Start + local.Start, w.Start + local.End}, Rule: c.RuleID})
					}
				}
			}
			if cut {
				continue
			}

			key := fmt.Sprintf("%s\x00%d\x00%d\x00%s", f.RuleID, d.Match.Start, d.Match.End, f.Secret)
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
			d.Finding = f
			res.Detections = append(res.Detections, d)
		}
	}

	res.Detections = dropContained(res.Detections)
	relocate(res.Detections, content, path)
	return res, nil
}

func (r *Result) addSecret(secret, ruleID string) {
	if secret == "" {
		return
	}
	if _, ok := r.Secrets[secret]; !ok {
		r.Secrets[secret] = ruleID
	}
}

// cutShort reports whether a match touches a window edge that is a cut rather
// than the real start or end of the content, and is short enough that the
// neighbouring window holds the same text away from its own edges. Such a
// match may be a truncated secret; the neighbour reports the complete one.
func cutShort(local Span, textLen int, first, last bool) bool {
	if local.Len() >= OverlapBytes {
		return false
	}
	return (!last && local.End == textLen) || (!first && local.Start == 0)
}

// dropContained sorts detections by position and removes those of a rule that
// lie strictly inside another detection of the same rule: leftovers of a
// secret that a window boundary cut in two.
func dropContained(dets []Detection) []Detection {
	sort.SliceStable(dets, func(i, j int) bool {
		a, b := dets[i].Match, dets[j].Match
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		return a.End > b.End
	})

	widest := make(map[string]Span)
	kept := dets[:0]
	for _, d := range dets {
		if d.positioned() {
			if w, ok := widest[d.Finding.RuleID]; ok && d.Match.End <= w.End && d.Match != w {
				continue
			}
			if w, ok := widest[d.Finding.RuleID]; !ok || d.Match.End > w.End {
				widest[d.Finding.RuleID] = d.Match
			}
		}
		kept = append(kept, d)
	}
	return kept
}

// relocate rewrites line, column and fingerprint from window-relative to
// content-relative values.
func relocate(dets []Detection, content, path string) {
	var starts []int
	for i := range dets {
		d := &dets[i]
		if !d.positioned() {
			continue
		}
		if starts == nil {
			starts = LineStarts(content)
		}
		last := d.Match.End - 1
		startLine := sort.SearchInts(starts, d.Match.Start+1) - 1
		endLine := sort.SearchInts(starts, last+1) - 1

		f := &d.Finding
		f.StartLine = startLine + 1
		f.StartColumn = d.Match.Start - starts[startLine] + 1
		f.EndLine = endLine + 1
		f.EndColumn = last - starts[endLine] + 1
		f.Fingerprint = fmt.Sprintf("%s:%s:%d", path, f.RuleID, f.StartLine)
	}
}
