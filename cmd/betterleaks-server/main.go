// Command betterleaks-server exposes betterleaks secret scanning over a local
// HTTP API.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"betterleaks-server/internal/pii"
	"betterleaks-server/internal/scan"
	"betterleaks-server/internal/server"
)

const (
	defaultAddr      = "127.0.0.1:8080"
	addrEnv          = "BETTERLEAKS_SERVER_ADDR"
	piiURLEnv        = "BETTERLEAKS_SERVER_PII_URL"
	piiCategoriesEnv = "BETTERLEAKS_SERVER_PII_CATEGORIES"
	configEnv        = "BETTERLEAKS_SERVER_CONFIG"
	piiConfigEnv     = "BETTERLEAKS_SERVER_PII_CONFIG"
	shutdownTimeout  = 10 * time.Second
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("server exited", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	addrDefault := defaultAddr
	if v := os.Getenv(addrEnv); v != "" {
		addrDefault = v
	}
	addr := flag.String("addr", addrDefault, "listen address (env "+addrEnv+")")
	maxBodyBytes := flag.Int64("max-body-bytes", server.DefaultMaxBodyBytes, "maximum scan request body size in bytes")
	maxConcurrentScans := flag.Int("max-concurrent-scans", server.DefaultMaxConcurrentScans, "maximum number of scans running at once")
	maxQueuedScans := flag.Int("max-queued-scans", server.DefaultMaxQueuedScans, "maximum number of requests waiting for a scan slot (negative disables queueing)")
	scanTimeout := flag.Duration("scan-timeout", server.DefaultScanTimeout, "time limit for a single scan, including time spent waiting for a slot")
	allowedHostsFlag := flag.String("allowed-hosts", "", "comma-separated extra host names or IPs accepted in the Host and Origin headers (localhost and loopback IPs are always accepted)")
	piiURL := flag.String("pii-url", os.Getenv(piiURLEnv), "base URL of the PII service (presidio directory) to also mask personal data; empty disables it (env "+piiURLEnv+")")
	piiCategoriesFlag := &listFlag{values: splitList(os.Getenv(piiCategoriesEnv))}
	configPath := configFlag(flag.CommandLine, os.Getenv)
	piiConfig := flag.String("pii-config", os.Getenv(piiConfigEnv), "the PII service's custom recognizer file (YAML); its entity types become selectable in their categories (custom unless named); requires -pii-url (env "+piiConfigEnv+")")
	flag.Var(piiCategoriesFlag, "pii-categories", "comma-separated PII categories to mask (general, phone, email, creditcard, crypto, date, ip, nrp, url, domain, bank, nationalid, driverlicense, passport, medical, the categories of -pii-config, or all), repeatable; requests can select only these, and get these when they name none; unset means the built-in defaults (env "+piiCategoriesEnv+")")
	flag.Parse()

	var analyzer pii.Analyzer
	if *piiURL != "" {
		a, err := pii.NewPresidioAnalyzer(*piiURL, nil)
		if err != nil {
			return err
		}
		analyzer = a
	}
	piiCatalog, err := loadPIICatalog(*piiConfig)
	if err != nil {
		return err
	}
	if *piiConfig != "" && analyzer == nil {
		return errors.New("-pii-config requires -pii-url")
	}
	piiCategories := piiCategoriesFlag.values
	if len(piiCategories) > 0 {
		if analyzer == nil {
			return errors.New("-pii-categories requires -pii-url")
		}
		if err := piiCatalog.Check(piiCategories); err != nil {
			return fmt.Errorf("-pii-categories: %w", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	scanner, err := scan.NewBetterleaksScanner(ctx, *configPath)
	if err != nil {
		return err
	}

	allowedHosts := splitList(*allowedHostsFlag)
	if !isLoopback(*addr) {
		logger.Warn("listening on a non-loopback address; the API has no authentication", "addr", *addr)
		// A specific bind address is reachable under that name; a wildcard
		// address is not a name clients use, so it needs -allowed-hosts.
		if host, _, err := net.SplitHostPort(*addr); err == nil {
			if ip := net.ParseIP(host); host != "" && (ip == nil || !ip.IsUnspecified()) {
				allowedHosts = append(allowedHosts, host)
			} else if len(allowedHosts) == 0 {
				logger.Warn("only requests addressed to localhost or a loopback IP are accepted; set -allowed-hosts to accept other host names")
			}
		}
	}

	srv := &http.Server{
		Addr: *addr,
		Handler: server.New(scanner, server.Options{
			MaxBodyBytes:       *maxBodyBytes,
			MaxConcurrentScans: *maxConcurrentScans,
			MaxQueuedScans:     *maxQueuedScans,
			ScanTimeout:        *scanTimeout,
			AllowedHosts:       allowedHosts,
			Logger:             logger,
			PII:                analyzer,
			PIICategories:      piiCategories,
			PIICatalog:         piiCatalog,
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", *addr, "config", configSource(*configPath), "rules", len(scanner.Rules()), "pii", analyzer != nil, "pii_categories", piiCategories)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errCh; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// loadPIICatalog returns the built-in PII categories, with the custom entity
// types of the file at path when it is set.
func loadPIICatalog(path string) (*pii.Categories, error) {
	cats := pii.BuiltinCategories()
	if path == "" {
		return cats, nil
	}
	custom, err := pii.LoadCustomEntities(path)
	if err != nil {
		return nil, err
	}
	return cats.WithCustom(custom)
}

// configFlag defines -config, whose default comes from the environment, so
// the flag wins when both are given.
func configFlag(fs *flag.FlagSet, getenv func(string) string) *string {
	return fs.String("config", getenv(configEnv), "betterleaks TOML config file with the detection rules; [extend] useDefault = true keeps the built-in rules; empty means the built-in rules only (env "+configEnv+")")
}

func configSource(path string) string {
	if path == "" {
		return "built-in"
	}
	return path
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// splitList splits a comma-separated list, dropping blank entries.
func splitList(s string) []string {
	var out []string
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// listFlag is a comma-separated list flag that may be repeated. Its first
// use on the command line replaces the default from the environment.
type listFlag struct {
	values []string
	set    bool
}

func (f *listFlag) String() string { return strings.Join(f.values, ",") }

func (f *listFlag) Set(v string) error {
	if !f.set {
		f.values, f.set = nil, true
	}
	f.values = append(f.values, splitList(v)...)
	return nil
}
