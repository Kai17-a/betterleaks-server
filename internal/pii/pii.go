// Package pii finds personal data through a PII service and names the
// categories of it that can be selected.
package pii

import "context"

// Entity is personal data found in a text. Start and End are byte offsets,
// End exclusive.
type Entity struct {
	Type  string
	Start int
	End   int
	Score float64
}

// Analyzer finds personal data. Implementations must not put the text in
// their errors.
type Analyzer interface {
	// Analyze returns the entities of the given types in text. entities is
	// never empty.
	Analyze(ctx context.Context, text string, entities []string) ([]Entity, error)
}
