package server

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/sources"
)

// writeTimeoutMargin is added to the configured request timeout to derive the
// http.Server WriteTimeout: it lets the 504 envelope flush before the socket
// deadline. DrainTimeout uses the same margin.
const writeTimeoutMargin = 30 * time.Second

// paddedRequestTimeout is the single source of the "request timeout + flush
// margin" arithmetic shared by the socket WriteTimeout and DrainTimeout, so the
// drain-covers-WriteTimeout invariant cannot drift apart by edit.
func paddedRequestTimeout(cfg *config.Config) time.Duration {
	return configuredRequestTimeout(cfg) + writeTimeoutMargin
}

// Server wraps the HTTP server with PC functionality
type Server struct {
	httpServer *http.Server
	pcConfig   *config.Config
	configPath string // where pcConfig was loaded from, for the startup log
	handler    *handler
}

// New creates a new server instance from the PC config loaded from configPath.
func New(pcConfig *config.Config, configPath string) (*Server, error) {
	// Fail fast at boot if the required CkanCollector attrs are missing or
	// wrong-typed: otherwise a bad/absent TOML key only surfaces as
	// an opaque internal_error 500 on the FIRST /analyze request.
	ckan, err := sources.NewCKANClient(pcConfig.CKAN)
	if err != nil {
		return nil, fmt.Errorf("invalid PC config: %w", err)
	}

	// Compile the rules once, here: an include/exclude pattern that does not
	// compile, an unknown section or a wrong-typed parameter is an operator
	// error.
	plan, err := checks.Compile(pcConfig, checks.NewRegistry())
	if err != nil {
		return nil, fmt.Errorf("invalid PC config: %w", err)
	}

	// The listen address comes from the [server] config (the server takes no
	// flags); fail fast if it - or any other [server] setting - is invalid, so
	// a bad value is caught at boot rather than at bind time or per request.
	if err := validateServerSettings(pcConfig); err != nil {
		return nil, fmt.Errorf("invalid PC config: %w", err)
	}

	// slog JSON handler to stdout for request/access logging. A run's
	// diagnostics are buffered per request and reach it as scan_diagnostic
	// records (convertScanDiagnostics).
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	handler, err := newHandler(pcConfig, logger, plan, ckan)
	if err != nil {
		return nil, err
	}

	// The TOML collector token is CLI-only. Blank it so the server can never
	// authenticate upstream with it: per-request Bearer tokens (or anonymous
	// access) are the only auth paths (see scrubConfigToken).
	scrubConfigToken(pcConfig)
	logger.Info("ignoring [collector.CkanCollector] token: the server authenticates CKAN calls with per-request Bearer tokens only")
	if len(handler.allowedClients) > 0 {
		logger.Info("client allow-list enabled", slog.Int("entries", len(handler.allowedClients)))
	}

	// Optional per-package result cache, keyed on CKAN's
	// metadata_modified, and cleared here at startup.
	if s := pcConfig.Server; s.ResultCacheDir != "" {
		cache, err := newResultCache(
			s.ResultCacheDir,
			s.ResultCacheMaxEntries,
			time.Duration(s.ResultCacheMaxAgeHours)*time.Hour,
		)
		if err != nil {
			return nil, fmt.Errorf("result cache startup: %v", err)
		}
		handler.cache = cache
		logger.Info("result cache enabled",
			slog.String("dir", s.ResultCacheDir),
			slog.String("entries_dir", cache.dir),
			slog.Bool("cleared", true),
			slog.Int("max_entries", s.ResultCacheMaxEntries),
			slog.Int("max_age_hours", s.ResultCacheMaxAgeHours),
		)
	}

	mux := http.NewServeMux()

	// Liveness: cheap static 200, no auth, exempt from rate limiting and the
	// concurrency semaphore.
	mux.HandleFunc("GET /health", handler.health)

	// Readiness: CKAN reachable (cached ~5s) AND storage mount readable.
	// Also exempt from the limiter and semaphore so health-check polling is free.
	mux.HandleFunc("GET /ready", handler.ready)

	analyze := http.Handler(extractToken(handler.analyze))
	analyze = handler.rateLimit(analyze)
	analyze = handler.rejectWhileDraining(analyze)
	if len(handler.allowedClients) > 0 {
		analyze = handler.enforceClientAllowlist(analyze)
	}
	mux.Handle("POST /api/v1/analyze", analyze)

	// Full middleware chain (outer -> inner): recover -> request_id ->
	// access-log -> CORS -> route-guard -> routes. The route guard turns the
	// mux's plain-text 404/405 defaults into catalogue envelopes.
	chain := handler.requestContext(handler.accessLog(handler.cors(enforceKnownRoutes(mux))))
	chain = handler.recoverPanics(chain)

	// Derive the socket WriteTimeout from the same request-timeout source the
	// handler uses for its analysis context deadline, plus a margin.
	writeTimeout := paddedRequestTimeout(pcConfig)

	return &Server{
		httpServer: &http.Server{
			Addr:              pcConfig.Server.ListenAddress,
			Handler:           chain,
			ReadTimeout:       30 * time.Second,
			ReadHeaderTimeout: 10 * time.Second, // slowloris guard
			WriteTimeout:      writeTimeout,     // requestTimeout + margin: handler's 504 must flush before this fires
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20, // 1 MiB header cap
		},
		pcConfig:   pcConfig,
		configPath: configPath,
		handler:    handler,
	}, nil
}

// DrainTimeout returns the bound the Shutdown context should use.
func (s *Server) DrainTimeout() time.Duration {
	return paddedRequestTimeout(s.pcConfig)
}

// ListenAndServe starts the HTTP server
func (s *Server) ListenAndServe() error {
	log.Printf("PC Server starting on %s", s.httpServer.Addr)
	log.Printf("PC Config loaded from: %s", s.configPath)
	log.Printf("CKAN URL: %s", s.pcConfig.CKAN.URL)

	return s.httpServer.ListenAndServe()
}

// Shutdown gracefully shuts down the server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.handler.beginDraining()
	err := s.httpServer.Shutdown(ctx)
	// Close the admin alerter only after Shutdown returns, so in-flight requests
	// that fault during the drain can still enqueue their alerts. Close is
	// nil-safe (alerts disabled). The Shutdown error is what we return.
	s.handler.alerter.Close()
	return err
}
