// Package server implements the HTTP API on top of a secret scanner and an
// optional PII analyzer.
package server

import (
	"log/slog"
	"net/http"
	"time"

	"betterleaks-server/internal/pii"
	"betterleaks-server/internal/scan"
)

// Default limits for POST /v1/scan.
const (
	DefaultMaxBodyBytes       int64 = 1 << 20
	DefaultMaxConcurrentScans       = 2
	DefaultMaxQueuedScans           = 32
	DefaultScanTimeout              = 30 * time.Second
)

// Options configures the handler returned by New.
type Options struct {
	// MaxBodyBytes limits the scan request body. Zero or negative means
	// DefaultMaxBodyBytes.
	MaxBodyBytes int64
	// MaxConcurrentScans limits scans running at once; further requests
	// wait. Zero or negative means DefaultMaxConcurrentScans.
	MaxConcurrentScans int
	// MaxQueuedScans limits requests waiting for a scan slot; further
	// requests are rejected with 503. Zero means DefaultMaxQueuedScans and a
	// negative value disables queueing.
	MaxQueuedScans int
	// ScanTimeout bounds a single scan, including the time it waits for a
	// slot. Zero or negative means DefaultScanTimeout.
	ScanTimeout time.Duration
	// AllowedHosts lists host names or IPs accepted in the Host and Origin
	// headers in addition to localhost and loopback IPs.
	AllowedHosts []string
	// Logger receives access logs. Nil means slog.Default().
	Logger *slog.Logger
	// PII, when set, also finds personal data. Its failure fails the scan.
	PII pii.Analyzer
	// PIICategories, when set, are the only PII categories masked, and the
	// ones masked when a request names none. Nil means every category, with
	// the default categories of POST /v1/scan. Check it with
	// PIICatalog.Check.
	PIICategories []string
	// PIICatalog names the categories requests select, with the custom
	// entity types of the PII service. Nil means pii.BuiltinCategories().
	PIICatalog *pii.Categories
}

type handler struct {
	scanner      scan.Scanner
	maxBodyBytes int64
	scanTimeout  time.Duration
	// admitted holds every request that is scanning or waiting to scan;
	// scanSlots holds those actually scanning.
	admitted     chan struct{}
	scanSlots    chan struct{}
	allowedHosts map[string]struct{}
	logger       *slog.Logger
	pii          pii.Analyzer
	piiCatalog   *pii.Categories
	// piiAllowed holds the entity types of Options.PIICategories, nil for
	// all. piiScanDefault and piiRPCDefault are masked when a request names
	// no categories.
	piiAllowed     []string
	piiScanDefault []string
	piiRPCDefault  []string
}

// New returns the API handler.
func New(scanner scan.Scanner, opts Options) http.Handler {
	return newHandler(scanner, opts).routes()
}

func newHandler(scanner scan.Scanner, opts Options) *handler {
	h := &handler{
		scanner:      scanner,
		maxBodyBytes: opts.MaxBodyBytes,
		scanTimeout:  opts.ScanTimeout,
		allowedHosts: make(map[string]struct{}, len(opts.AllowedHosts)),
		logger:       opts.Logger,
		pii:          opts.PII,
		piiCatalog:   opts.PIICatalog,
	}
	if h.piiCatalog == nil {
		h.piiCatalog = pii.BuiltinCategories()
	}
	if opts.PIICategories != nil {
		// Checked by PIICatalog.Check; an unknown name selects nothing.
		h.piiAllowed, _ = h.piiCatalog.EntitiesFor(opts.PIICategories, false)
		h.piiScanDefault = h.piiAllowed
		h.piiRPCDefault = h.piiAllowed
	} else {
		h.piiScanDefault = h.piiCatalog.DefaultScanEntities()
		h.piiRPCDefault = h.piiCatalog.AllEntities()
	}
	if h.maxBodyBytes <= 0 {
		h.maxBodyBytes = DefaultMaxBodyBytes
	}
	if h.scanTimeout <= 0 {
		h.scanTimeout = DefaultScanTimeout
	}
	slots := opts.MaxConcurrentScans
	if slots <= 0 {
		slots = DefaultMaxConcurrentScans
	}
	queued := opts.MaxQueuedScans
	if queued == 0 {
		queued = DefaultMaxQueuedScans
	}
	h.scanSlots = make(chan struct{}, slots)
	h.admitted = make(chan struct{}, slots+max(queued, 0))
	for _, host := range opts.AllowedHosts {
		if host = normalizeHost(host); host != "" {
			h.allowedHosts[host] = struct{}{}
		}
	}
	if h.logger == nil {
		h.logger = slog.Default()
	}
	return h
}

func (h *handler) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", h.healthz)
	mux.HandleFunc("GET /v1/rules", h.rules)
	mux.HandleFunc("POST /v1/scan", h.scan)
	// Kong's ai-sanitizer always posts to the root path.
	mux.HandleFunc("POST /{$}", h.jsonrpc)
	return h.accessLog(h.guardOrigin(mux))
}
