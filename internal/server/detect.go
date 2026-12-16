package server

import (
	"context"
	"slices"

	"betterleaks-server/internal/pii"
	"betterleaks-server/internal/scan"
)

// scanned is what a scan for secrets and personal data found.
type scanned struct {
	scan.Result
	// pii is the personal data found, ordered by position.
	pii []pii.Entity
}

// piiError marks a failure of the PII analyzer.
type piiError struct{ err error }

func (e *piiError) Error() string { return "PII analysis: " + e.err.Error() }
func (e *piiError) Unwrap() error { return e.err }

// scanBoth scans content for secrets and, when entities is not empty, for
// personal data of those types. The two run side by side. The caller holds a
// scan slot.
func (h *handler) scanBoth(ctx context.Context, content, path string, entities []string) (scanned, error) {
	if h.pii == nil || len(entities) == 0 {
		res, err := scan.Content(ctx, h.scanner, content, path)
		return scanned{Result: res}, err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type piiResult struct {
		ents []pii.Entity
		err  error
	}
	piiDone := make(chan piiResult, 1)
	go func() {
		ents, err := h.pii.Analyze(ctx, content, entities)
		piiDone <- piiResult{ents, err}
	}()

	res, err := scan.Content(ctx, h.scanner, content, path)
	if err != nil {
		cancel()
		<-piiDone
		return scanned{}, err
	}
	p := <-piiDone
	if p.err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return scanned{}, ctxErr
		}
		return scanned{}, &piiError{p.err}
	}
	return scanned{Result: res, pii: p.ents}, nil
}

// redactContent returns content with every match replaced by
// "[REDACTED:<rule id>]" and all personal data by "[REDACTED:<entity type>]".
// Secrets are also masked wherever else they occur verbatim; see scan.Redact.
func redactContent(content string, found scanned, lit *scan.Literals) string {
	out, _ := redactContentSpans(content, found, lit)
	return out
}

// redactContentSpans is redactContent that also returns what it replaced,
// ordered by position.
func redactContentSpans(content string, found scanned, lit *scan.Literals) (string, []scan.Replacement) {
	masks := slices.Clip(found.Masks)
	for _, e := range found.pii {
		masks = append(masks, scan.Mask{Span: scan.Span{Start: e.Start, End: e.End}, Rule: e.Type, PII: true})
	}
	return scan.Redact(content, masks, lit)
}
