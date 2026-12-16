// Package scan finds secrets in a content with betterleaks and masks them.
package scan

import (
	"context"
	"fmt"
	"sort"

	"github.com/betterleaks/betterleaks/config"
	"github.com/betterleaks/betterleaks/detect"
	"github.com/betterleaks/betterleaks/report"
	"github.com/betterleaks/betterleaks/sources"
)

// defaultMaxDecodeDepth mirrors the betterleaks CLI default for --max-decode-depth.
const defaultMaxDecodeDepth = 5

// Rule is the public view of a detection rule.
type Rule struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
}

// Scanner scans text for secrets and exposes the loaded rules.
type Scanner interface {
	// ScanFragment returns the findings in one fragment of a content. path is
	// an optional virtual file name used by path-based rules and allowlists.
	// first reports whether this is the first fragment of the content.
	ScanFragment(ctx context.Context, text, path string, first bool) ([]report.Finding, error)
	Rules() []Rule
}

// BetterleaksScanner is a Scanner backed by a betterleaks detector. Secret
// validation (outbound HTTP) is never enabled.
type BetterleaksScanner struct {
	detector *detect.Detector
	rules    []Rule
}

// NewBetterleaksScanner builds a scanner from the betterleaks config file at
// configPath, or from the built-in default config when configPath is empty.
// The file uses the betterleaks TOML format; with [extend] useDefault = true
// its rules are added to the built-in ones, otherwise they replace them.
func NewBetterleaksScanner(ctx context.Context, configPath string) (*BetterleaksScanner, error) {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return nil, err
	}

	d := detect.NewDetectorContext(ctx, cfg, detect.ValidationOptions{})
	d.MaxDecodeDepth = defaultMaxDecodeDepth
	// The scanned text is untrusted: a "betterleaks:allow" comment in it must
	// not be able to switch detection off.
	d.IgnoreGitleaksAllow = true

	rules := make([]Rule, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		tags := r.Tags
		if tags == nil {
			tags = []string{}
		}
		rules = append(rules, Rule{ID: r.RuleID, Description: r.Description, Tags: tags})
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	return &BetterleaksScanner{detector: d, rules: rules}, nil
}

// ScanFragment is safe for concurrent use.
func (s *BetterleaksScanner) ScanFragment(ctx context.Context, text, path string, first bool) ([]report.Finding, error) {
	fragment := sources.Fragment{Raw: text}
	if path != "" {
		fragment.SetAttr(sources.AttrPath, path)
		if !first {
			// Rules that match on the path alone must report once per
			// content, not once per fragment.
			fragment.SetAttr(sources.AttrFSFirstFragment, "false")
		}
	}

	// The config's prefilter (global [[allowlists]] on paths and the like)
	// is deliberately not evaluated: path comes from the sender, so a
	// prefilter would let it skip masking for a whole content. Only
	// allowlists applied to a finding (regexes, stopwords, rule allowlists)
	// take effect.
	//
	// DetectContext is used instead of Run: Run mutates detector-level state
	// (ValidationCounts, the legacy findings slice) without locking, so it
	// cannot be shared across concurrent requests. DetectContext only touches
	// state the detector already guards for concurrent scans.
	findings := s.detector.DetectContext(ctx, fragment)
	if err := ctx.Err(); err != nil {
		// The scan loop stops early on cancellation, so the result is partial.
		return nil, err
	}
	return findings, nil
}

func (s *BetterleaksScanner) Rules() []Rule {
	return s.rules
}

func loadConfig(path string) (*config.Config, error) {
	if path == "" {
		cfg, err := config.Default()
		if err != nil {
			return nil, fmt.Errorf("load default config: %w", err)
		}
		return cfg, nil
	}

	cfg, err := config.LoadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load config %s: %w", path, err)
	}
	if len(cfg.Rules) == 0 {
		// A secret scanner without rules would pass every secret through.
		return nil, fmt.Errorf("load config %s: no rules defined", path)
	}
	// The detector compiles the prefilter too, but exits the process when it
	// is invalid; compiling it here turns that into an error. The finding
	// filters compile lazily inside the library and cannot be checked here.
	if err := cfg.CompileFilters(nil); err != nil {
		return nil, fmt.Errorf("load config %s: %w", path, err)
	}
	return cfg, nil
}
