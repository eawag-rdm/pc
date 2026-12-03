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

// paddedRequestTimeout is the single source of the "request timeout + flush
// margin" arithmetic shared by the socket WriteTimeout and DrainTimeout, so the
// drain-covers-WriteTimeout invariant cannot drift apart by edit.
func paddedRequestTimeout(cfg *config.Config) time.Duration {
	return requestTimeout(cfg) + config.WriteTimeoutMargin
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
	ckan, err := sources.NewCKANClient(pcConfig.CKAN)
	if err != nil {
		return nil, fmt.Errorf("invalid PC config: %w", err)
	}

	plan, err := checks.Compile(pcConfig, checks.NewRegistry())
	if err != nil {
		return nil, fmt.Errorf("invalid PC config: %w", err)
	}

	if err := validateServerSettings(pcConfig); err != nil {
		return nil, fmt.Errorf("invalid PC config: %w", err)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	handler, err := newHandler(pcConfig, logger, plan, ckan)
	if err != nil {
		return nil, err
	}

	// The TOML collector token is CLI-only: blank it so the server never authenticates upstream with it.
	scrubConfigToken(pcConfig)
	logger.Info("ignoring [collector.CkanCollector] token: the server authenticates CKAN calls with per-request Bearer tokens only")
	if len(handler.allowedClients) > 0 {
		logger.Info("client allow-list enabled", slog.Int("entries", len(handler.allowedClients)))
	}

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

	mux.HandleFunc("GET /health", handler.health)

	mux.HandleFunc("GET /ready", handler.ready)

	analyze := http.Handler(extractToken(handler.analyze))
	analyze = handler.rateLimit(analyze)
	analyze = handler.rejectWhileDraining(analyze)
	if len(handler.allowedClients) > 0 {
		analyze = handler.enforceClientAllowlist(analyze)
	}
	mux.Handle("POST /api/v1/analyze", analyze)

	// Chain, outer to inner: recover, request_id, access-log, CORS, route-guard, routes.
	chain := handler.requestContext(handler.accessLog(handler.cors(enforceKnownRoutes(mux))))
	chain = handler.recoverPanics(chain)

	writeTimeout := paddedRequestTimeout(pcConfig)

	return &Server{
		httpServer: &http.Server{
			Addr:              pcConfig.Server.ListenAddress,
			Handler:           chain,
			ReadTimeout:       config.RequestReadTimeout,
			ReadHeaderTimeout: config.HeaderReadTimeout,
			WriteTimeout:      writeTimeout, // requestTimeout + margin: handler's 504 must flush before this fires
			IdleTimeout:       config.ConnIdleTimeout,
			MaxHeaderBytes:    config.HeaderBytesMax,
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
	// Closed only after Shutdown returns, so requests that fault during the drain can still alert.
	s.handler.alerter.Close()
	return err
}
