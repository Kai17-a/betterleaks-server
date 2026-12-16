package pii

import (
	"bytes"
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

const (
	presidioLanguage         = "ja"
	maxPresidioResponseBytes = 16 << 20
	maxPresidioErrorBytes    = 4 << 10
)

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
func (p *PresidioAnalyzer) Analyze(ctx context.Context, text string, entities []string) ([]Entity, error) {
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
func toByteOffsets(text string, results []presidioResult) ([]Entity, error) {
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

	out := make([]Entity, 0, len(results))
	for _, r := range results {
		out = append(out, Entity{Type: r.EntityType, Start: byteAt[r.Start], End: byteAt[r.End], Score: r.Score})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out, nil
}
