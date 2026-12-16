package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// PIIEntity is personal data found in a text. Start and End are byte offsets,
// End exclusive.
type PIIEntity struct {
	Type  string
	Start int
	End   int
	Score float64
}

// PIIAnalyzer finds personal data. Implementations must not put the text in
// their errors.
type PIIAnalyzer interface {
	// Analyze returns the entities of the given types in text. entities is
	// never empty.
	Analyze(ctx context.Context, text string, entities []string) ([]PIIEntity, error)
}

// PIIFinding is the public view of personal data found by POST /v1/scan. It
// never holds the value. Lines and columns are as in Finding: 1-based, byte
// columns, end inclusive.
type PIIFinding struct {
	EntityType  string  `json:"entity_type"`
	Score       float64 `json:"score"`
	StartLine   int     `json:"start_line"`
	EndLine     int     `json:"end_line"`
	StartColumn int     `json:"start_column"`
	EndColumn   int     `json:"end_column"`
}

// piiCategories maps the category names of Kong's ai-sanitizer (its
// anonymize setting) to the entity types of the PII service.
var piiCategories = map[string][]string{
	"general":    {"PERSON", "LOCATION", "ORGANIZATION", "POSTAL_CODE"},
	"phone":      {"PHONE_NUMBER"},
	"email":      {"EMAIL_ADDRESS"},
	"creditcard": {"CREDIT_CARD"},
	"crypto":     {"CRYPTO"},
	"date":       {"DATE_TIME"},
	"ip":         {"IP_ADDRESS"},
	"nrp":        {"NRP"},
	"url":        {"URL"},
	"domain":     {"URL"},
	"bank":       {"IBAN_CODE", "JP_BANK_ACCOUNT"},
	"nationalid": {
		"JP_MY_NUMBER", "JP_PENSION_NUMBER", "JP_RESIDENCE_CARD", "JP_RESIDENT_CODE",
		"JP_EMPLOYMENT_INSURANCE",
	},
	"driverlicense": {"JP_DRIVER_LICENSE"},
	"passport":      {"JP_PASSPORT"},
	"medical":       {"JP_HEALTH_INSURANCE"},
}

// Category names that select every entity type.
const (
	categoryAll               = "all"
	categoryAllAndCredentials = "all_and_credentials"
)

const (
	presidioLanguage         = "ja"
	maxPresidioResponseBytes = 16 << 20
	maxPresidioErrorBytes    = 4 << 10
)

// defaultScanCategories are what POST /v1/scan masks when the request names
// none. Dates, URLs and nationalities are left out: they are rarely personal
// on their own and masking them damages ordinary prompts and code.
var defaultScanCategories = []string{
	"general", "phone", "email", "creditcard", "crypto", "ip", "bank", "nationalid",
	"driverlicense", "passport", "medical",
}

// allPIIEntities returns every entity type of every category, sorted.
func allPIIEntities() []string {
	var out []string
	for _, ents := range piiCategories {
		out = append(out, ents...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// entitiesFor returns the sorted entity types of the named categories.
// Unknown names are an error when strict. Otherwise they are ignored, so that
// a Kong configuration naming credentials, custom or a category the PII
// service has no entities for (ssn, ...) keeps working.
func entitiesFor(categories []string, strict bool) ([]string, error) {
	var out []string
	all := false
	for _, c := range categories {
		switch {
		case c == categoryAll || c == categoryAllAndCredentials:
			// Checked to the end: a wrong name after all is still an error.
			all = true
		case piiCategories[c] != nil:
			out = append(out, piiCategories[c]...)
		case strict:
			return nil, fmt.Errorf("unknown PII category %q", c)
		}
	}
	if all {
		return allPIIEntities(), nil
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// CheckPIICategories reports whether categories is a valid
// Options.PIICategories.
func CheckPIICategories(categories []string) error {
	if len(categories) == 0 {
		return errors.New("no PII categories")
	}
	for _, c := range categories {
		if c != categoryAll && piiCategories[c] == nil {
			return fmt.Errorf("unknown PII category %q", c)
		}
	}
	return nil
}

// limitPII keeps the entity types allowed by Options.PIICategories.
func (h *handler) limitPII(entities []string) []string {
	if h.piiAllowed == nil {
		return entities
	}
	return slices.DeleteFunc(entities, func(e string) bool { return !slices.Contains(h.piiAllowed, e) })
}

// checkPIIAllowed reports a requested category outside
// Options.PIICategories. "all" means every allowed category.
func (h *handler) checkPIIAllowed(categories []string) error {
	if h.piiAllowed == nil {
		return nil
	}
	for _, c := range categories {
		if c == categoryAll || c == categoryAllAndCredentials {
			continue
		}
		for _, e := range piiCategories[c] {
			if !slices.Contains(h.piiAllowed, e) {
				return fmt.Errorf("PII category %q is not enabled on this server", c)
			}
		}
	}
	return nil
}

// categoryOf names the category reported for an entity type.
func categoryOf(entity string) string {
	if entity == "URL" {
		return "url"
	}
	for c, ents := range piiCategories {
		if slices.Contains(ents, entity) {
			return c
		}
	}
	return "general"
}

// PresidioAnalyzer calls a PII service with presidio-analyzer's REST API
// (POST /analyze), such as the one in this repository's presidio directory.
type PresidioAnalyzer struct {
	endpoint string
	client   *http.Client
}

// NewPresidioAnalyzer returns a client for the service at baseURL. A nil
// client means one that does not follow redirects, so the text is only ever
// sent to baseURL. Deadlines come from the request context.
func NewPresidioAnalyzer(baseURL string, client *http.Client) (*PresidioAnalyzer, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("PII service URL must be an absolute http or https URL")
	}
	if client == nil {
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	return &PresidioAnalyzer{endpoint: strings.TrimSuffix(u.String(), "/") + "/analyze", client: client}, nil
}

type presidioRequest struct {
	Text     string   `json:"text"`
	Language string   `json:"language"`
	Entities []string `json:"entities"`
}

type presidioResult struct {
	EntityType string  `json:"entity_type"`
	Start      int     `json:"start"`
	End        int     `json:"end"`
	Score      float64 `json:"score"`
}

// Analyze is safe for concurrent use.
func (p *PresidioAnalyzer) Analyze(ctx context.Context, text string, entities []string) ([]PIIEntity, error) {
	body, err := json.Marshal(presidioRequest{Text: text, Language: presidioLanguage, Entities: entities})
	if err != nil {
		return nil, fmt.Errorf("encode PII request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build PII request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call PII service: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// The body may quote the text; only the status is reported.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxPresidioErrorBytes))
		return nil, fmt.Errorf("PII service returned status %d", resp.StatusCode)
	}
	results, err := decodePresidioResults(io.LimitReader(resp.Body, maxPresidioResponseBytes+1))
	if err != nil {
		return nil, err
	}
	return toByteOffsets(text, results)
}

// decodePresidioResults reads a response body that must be one JSON array and
// nothing else. Anything else, null included, is an error rather than "no
// personal data": the content would go out unmasked.
func decodePresidioResults(r io.Reader) ([]presidioResult, error) {
	// Decoder errors can quote the response; keep the messages generic.
	invalid := errors.New("PII service returned an invalid response")
	body, err := io.ReadAll(r)
	if err != nil {
		return nil, errors.New("read PII service response")
	}
	if len(body) > maxPresidioResponseBytes {
		return nil, errors.New("PII service response too large")
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '[' {
		return nil, invalid
	}
	// Unmarshal, unlike a Decoder, fails on data after the value.
	var results []presidioResult
	if err := json.Unmarshal(body, &results); err != nil {
		return nil, invalid
	}
	return results, nil
}

// toByteOffsets converts results with code point offsets into entities with
// byte offsets. Go's JSON encoding turns each invalid UTF-8 byte into one
// U+FFFD and RuneCountInString counts it as one rune, so offsets agree even
// for invalid input.
func toByteOffsets(text string, results []presidioResult) ([]PIIEntity, error) {
	n := utf8.RuneCountInString(text)
	points := make([]int, 0, 2*len(results))
	for _, r := range results {
		if r.EntityType == "" || r.Start < 0 || r.Start >= r.End || r.End > n {
			return nil, errors.New("PII service returned an invalid entity")
		}
		points = append(points, r.Start, r.End)
	}
	slices.Sort(points)
	points = slices.Compact(points)

	byteAt := make(map[int]int, len(points))
	runeIdx, byteIdx := 0, 0
	for _, p := range points {
		for runeIdx < p {
			_, size := utf8.DecodeRuneInString(text[byteIdx:])
			byteIdx += size
			runeIdx++
		}
		byteAt[p] = byteIdx
	}

	out := make([]PIIEntity, 0, len(results))
	for _, r := range results {
		out = append(out, PIIEntity{Type: r.EntityType, Start: byteAt[r.Start], End: byteAt[r.End], Score: r.Score})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out, nil
}

// piiFindings converts entities into their public view.
func piiFindings(content string, ents []PIIEntity) []PIIFinding {
	out := make([]PIIFinding, 0, len(ents))
	if len(ents) == 0 {
		return out
	}
	// In text order, whatever order the PII service returned them in.
	ents = slices.Clone(ents)
	slices.SortStableFunc(ents, func(a, b PIIEntity) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	starts := lineStarts(content)
	for _, e := range ents {
		last := e.End - 1
		startLine := sort.SearchInts(starts, e.Start+1) - 1
		endLine := sort.SearchInts(starts, last+1) - 1
		out = append(out, PIIFinding{
			EntityType:  e.Type,
			Score:       e.Score,
			StartLine:   startLine + 1,
			StartColumn: e.Start - starts[startLine] + 1,
			EndLine:     endLine + 1,
			EndColumn:   last - starts[endLine] + 1,
		})
	}
	return out
}
