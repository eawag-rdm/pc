package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"sync/atomic"
	"time"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/checks/metadata"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	jsonformatter "github.com/eawag-rdm/pc/output/json"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/sources"
)

// packageIDPattern is CKAN's name grammar; it also matches lowercase UUIDs.
// A package_id that does not match is rejected as
// invalid_package_name before any CKAN call.
var packageIDPattern = regexp.MustCompile(`^[a-z0-9_-]{2,100}$`)

// handler processes HTTP requests for the PC server
type handler struct {
	pcConfig *config.Config
	// ckan is the client for the configured CKAN; nil in handler tests without one.
	ckan *sources.CKANClient

	// logger is the slog JSON handler used for request/access and lifecycle
	// logging. It is never used for check Messages.
	logger *slog.Logger
	// contactMsg is the contact suffix shown in error envelopes, sourced once
	// from the PC config's [server] section.
	contactMsg  string
	logClientIP bool
	// plan holds the bound rules of every check, compiled once at boot by New
	// (a bad pattern or parameter refuses the boot).
	plan *checks.Plan
	// rules is the plan's rule data for the report, built once with the
	// handler; Build only reads it.
	rules map[string]model.RuleInfo

	// limiter is the proxy-aware fixed-window rate limiter applied to /analyze
	// only. Only a test sets it to nil, to bypass the rate-limit middleware.
	limiter *rateLimiter
	sem     chan struct{}
	// analysisBusyWait is how long enterAnalysisSlot waits for the gate
	// slot before rejecting with service_busy (503). Sourced from
	// [server] analysisBusyWaitSeconds (default 2s).
	analysisBusyWait time.Duration

	// readiness computes and caches the /ready verdict (CKAN reachable AND
	// storage mount readable), refreshed at most every config.ReadinessTTL.
	readiness *readinessChecker

	// allowedOrigins is the CORS allow-list of origin URLs. Empty means CORS
	// is effectively disabled (no Access-Control-Allow-Origin is emitted).
	allowedOrigins []string

	// allowedClients holds the [server] allowedClients CIDRs, parsed once at boot
	// (newHandler). It is empty unless the operator configured the allow-list;
	// New then installs enforceClientAllowlist as the outermost analyze gate.
	allowedClients []netip.Prefix

	// draining is set (atomically) when graceful shutdown begins. While set, new
	// requests are rejected with server_restarting (503) so in-flight analyses
	// can drain.
	draining atomic.Bool

	// cache is the per-package on-disk result cache (nil = caching disabled).
	// The freshness probe reads it outside the analysis gate; runAnalysis reads
	// and writes it inside.
	cache *resultCache

	// alerter emails the admin list when the server returns a server-fault
	// response (internal_error, a recovered panic, or resource_unreadable).
	alerter *alerter
}

// newHandler builds the handler from a validated PC config. plan is required.
func newHandler(pcConfig *config.Config, logger *slog.Logger, plan *checks.Plan, ckan *sources.CKANClient) (*handler, error) {
	if plan == nil {
		panic("server: newHandler requires a compiled *checks.Plan")
	}
	s := pcConfig.Server
	allowedClients, err := parsePrefixList("allowedClients", s.AllowedClients)
	if err != nil {
		return nil, fmt.Errorf("invalid PC config: %w", err)
	}
	trustedProxies, err := parsePrefixList("trustedProxies", s.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("invalid PC config: %w", err)
	}

	contact := s.ContactMessage
	if contact == "" {
		contact = config.DefaultServerContactMessage
	}
	// The limiter alone ACTS on X-Real-IP; the access log only records it.
	limiter := newRateLimiter(s.PerIPRequestsPerHour, s.GlobalRequestsPerHour, s.MaxTrackedRateKeys)
	limiter.trustedProxies = trustedProxies
	h := &handler{
		pcConfig:    pcConfig,
		ckan:        ckan,
		logger:      logger,
		plan:        plan,
		rules:       plan.RuleInfo(),
		contactMsg:  contact,
		logClientIP: s.LogClientIP,
		limiter:     limiter,
		// One analysis at a time; only the busy-wait is configurable.
		sem:              make(chan struct{}, config.AnalysisSlots),
		analysisBusyWait: time.Duration(s.AnalysisBusyWaitSeconds) * time.Second,
		allowedOrigins:   s.AllowedOrigins,
		allowedClients:   allowedClients,
		alerter:          newAlerter(s.SMTP, logger),
	}
	h.readiness = newReadinessChecker(h)
	return h, nil
}

// analyzeRequest represents the request body for the analyze endpoint. The CKAN
// base URL is intentionally server-side only and is not accepted from the client
// (it was an SSRF + token-exfiltration vector).
type analyzeRequest struct {
	PackageID string `json:"package_id"`
}

type healthResponse struct {
	Status    string `json:"status"`
	Timestamp string `json:"timestamp"`
}

// health handles GET /health. It is a liveness probe: a cheap, static 200 with
// no upstream I/O. It is exempt from the rate limiter and concurrency
// semaphore so load balancers / Docker healthchecks can poll it freely.
func (h *handler) health(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, healthResponse{
		Status:    "ok",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
}

// ready handles GET /ready. It is a readiness probe: it verifies the CKAN API
// is reachable (cached ~5s) AND the storage mount is readable.
func (h *handler) ready(w http.ResponseWriter, r *http.Request) {
	if h.readiness == nil || !h.readiness.isReady() {
		writeError(w, r, codeServiceNotReady)
		return
	}
	respondJSON(w, http.StatusOK, healthResponse{
		Status:    "ready",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
}

// analyze handles POST /api/v1/analyze. The token is optional: an empty one follows the public-package path.
func (h *handler) analyze(w http.ResponseWriter, r *http.Request) {
	req, ok := readAnalyzeRequest(w, r)
	if !ok {
		return
	}
	token := tokenFromContext(r)
	ckanURL := h.ckanSettings().URL
	if ckanURL == "" {
		writeError(w, r, codeInternalError)
		return
	}

	// The hard timeout answers cleanly before the server WriteTimeout fires; a client disconnect ends it too.
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout(h.pcConfig))
	defer cancel()

	requestID := requestIDOf(r)
	start := time.Now()
	// A fresh cached result skips the fetch, the checks and the slot: a hit never waits behind an analysis.
	jsonResult, cached := h.cachedIfFresh(ctx, req.PackageID, token)
	var fileCount, withWarnings, withErrors int
	var errCode, errMsg string
	if cached {
		h.logStart(ctx, requestID, req.PackageID)
	} else {
		release, ok := h.enterAnalysisSlot(ctx, w, r)
		if !ok {
			return
		}
		defer release()
		h.logStart(ctx, requestID, req.PackageID)
		jsonResult, fileCount, withWarnings, withErrors, cached, errCode, errMsg = h.runAnalysis(ctx, req.PackageID, token)
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		h.logger.LogAttrs(context.Background(), slog.LevelWarn, "analysis_cancelled",
			slog.String("request_id", requestID),
			slog.String("package_id", req.PackageID),
			slog.Int64("duration_ms", time.Since(start).Milliseconds()),
			slog.String("cause", ctxErr.Error()),
		)
		writeError(w, r, cancelCode(ctxErr))
		return
	}

	if errCode != "" {
		writeAnalysisError(w, r, errCode, errMsg, token == "")
		return
	}

	if cached {
		h.recordCacheHit(ctx, r, requestID, req.PackageID, start)
	} else {
		h.logger.LogAttrs(ctx, slog.LevelInfo, "analysis_done",
			slog.String("request_id", requestID),
			slog.String("package_id", req.PackageID),
			slog.Int64("duration_ms", time.Since(start).Milliseconds()),
			slog.Int("file_count", fileCount),
			slog.Int("files_with_warnings", withWarnings),
			slog.Int("files_with_errors", withErrors),
		)
	}

	body, err := withRequestID(jsonResult, requestID)
	if err != nil {
		h.logger.LogAttrs(ctx, slog.LevelError, "response_body_failed",
			slog.String("request_id", requestID),
			slog.String("package_id", req.PackageID),
			slog.String("error", err.Error()),
		)
		writeError(w, r, codeInternalError)
		return
	}

	h.setCacheHeader(w, cached)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(body)
}

// readAnalyzeRequest reads the body, a tiny JSON object, capped so an oversized one is invalid_request
// without being read into memory. Its package_id goes to the access log, then must be non-empty and
// match CKAN's name grammar (lowercase UUIDs too) before any CKAN call.
func readAnalyzeRequest(w http.ResponseWriter, r *http.Request) (analyzeRequest, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, config.AnalyzeBodyMax)

	var req analyzeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, codeInvalidRequest)
		return req, false
	}
	setPackageID(r, req.PackageID)
	if req.PackageID == "" {
		writeError(w, r, codeMissingPackage)
		return req, false
	}
	if !packageIDPattern.MatchString(req.PackageID) {
		writeError(w, r, codeInvalidPackageName)
		return req, false
	}
	return req, true
}

// logStart logs analysis_start once the request is served, by the cache or in the analysis
// slot: a request the slot turns away ran nothing.
func (h *handler) logStart(ctx context.Context, requestID, packageID string) {
	h.logger.LogAttrs(ctx, slog.LevelInfo, "analysis_start",
		slog.String("request_id", requestID),
		slog.String("package_id", packageID),
	)
}

// cancelCode answers a request whose context ended: past the hard upper bound it timed out;
// otherwise the client went away or the server is draining, and it is busy.
func cancelCode(ctxErr error) string {
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		return codeAnalysisTimeout
	}
	return codeServiceBusy
}

// writeAnalysisError answers a failed analysis. A 403 on an anonymous request means the dataset
// needs a token, not that the token lacks rights: token_required (401) steers the user to give one.
// A dynamic, user-facing message (malformed_resource) is surfaced.
func writeAnalysisError(w http.ResponseWriter, r *http.Request, code, message string, anonymous bool) {
	if code == codeAccessDenied && anonymous {
		code = codeTokenRequired
	}
	if message != "" {
		writeErrorMessage(w, r, code, message)
		return
	}
	writeError(w, r, code)
}

// recordCacheHit refunds the request's rate charge, as a hit is cheap for us (up to the cache-hit
// cap), and logs analysis_cached in place of analysis_done: the checks phase never ran, so
// dashboards tell the two apart, and the counts are not recomputed.
func (h *handler) recordCacheHit(ctx context.Context, r *http.Request, requestID, packageID string, start time.Time) {
	h.limiter.refundCacheHit(rateChargeFrom(r))
	h.logger.LogAttrs(ctx, slog.LevelInfo, "analysis_cached",
		slog.String("request_id", requestID),
		slog.String("package_id", packageID),
		slog.Int64("duration_ms", time.Since(start).Milliseconds()),
	)
}

// setCacheHeader tells clients and ops whether the cache answered; only when caching is on.
func (h *handler) setCacheHeader(w http.ResponseWriter, cached bool) {
	if h.cache == nil {
		return
	}
	if cached {
		w.Header().Set("X-PC-Cache", "hit")
	} else {
		w.Header().Set("X-PC-Cache", "miss")
	}
}

// requestTimeout derives the hard request upper bound from
// the [server] requestTimeoutSeconds setting.
func requestTimeout(pcConfig *config.Config) time.Duration {
	return time.Duration(pcConfig.Server.RequestTimeoutSeconds) * time.Second
}

// ckanTimeout derives the upper bound for the CKAN
// package_show call from [server] ckanRequestTimeoutSeconds.
func ckanTimeout(pcConfig *config.Config) time.Duration {
	return time.Duration(pcConfig.Server.CKANRequestTimeoutSeconds) * time.Second
}

// runAnalysis returns the JSON body and the counts of files, files with warnings, files with errors.
func (h *handler) runAnalysis(ctx context.Context, packageID, token string) (body []byte, fileCount, withWarnings, withErrors int, cached bool, errCode, errMsg string) {
	scanLog := &model.Logger{}

	ckanStart := time.Now()
	ckanCtx, ckanCancel := context.WithTimeout(ctx, ckanTimeout(h.pcConfig))
	pkg, err := h.ckan.PackageShow(ckanCtx, packageID, token)
	ckanCancel()

	// The entry is keyed on the fetched metadata_modified; the probe only decides whether to read the cache.
	var metadataModified string
	if err == nil {
		metadataModified, _ = pkg.MetadataModified.Str()
		if cachedBody, ok := h.cache.get(packageID, metadataModified); ok {
			h.logCKANOutcome(ctx, packageID, "package_show", nil, time.Since(ckanStart))
			return cachedBody, 0, 0, 0, true, "", ""
		}
	}

	var files []model.File
	var notes []model.Message
	if err == nil {
		files, notes, err = sources.CollectCKAN(pkg, h.pcConfig.CKAN)
	}
	h.logCKANOutcome(ctx, packageID, "package_show", err, time.Since(ckanStart))
	if err != nil {
		code, msg := mapCKANError(err)
		return nil, 0, 0, 0, false, code, msg
	}

	res := checks.Run(ctx, scanLog, h.plan, files, metadata.FromCKAN(pkg), nil)
	messages := append(res.Messages, notes...)
	// Responses carry no internal paths or raw diagnostics: those go to the log only.
	h.logDiagnostics(ctx, packageID, res.Diagnostics, messages, files)

	rep := report.Build(messages, files, res.PDFFiles, h.rules, time.Now())
	jsonResult, err := jsonformatter.RenderCompact(rep)
	if err != nil {
		return nil, 0, 0, 0, false, codeInternalError, ""
	}

	if ctx.Err() == nil && !res.Transient {
		if cacheErr := h.cache.put(packageID, metadataModified, jsonResult); cacheErr != nil {
			if errors.Is(cacheErr, errUncacheableTimestamp) {
				h.logger.LogAttrs(ctx, slog.LevelInfo, "result_cache_uncacheable",
					slog.String("request_id", requestIDFromContext(ctx)),
					slog.String("package_id", packageID),
					slog.String("metadata_modified", metadataModified),
				)
			} else {
				h.logger.LogAttrs(ctx, slog.LevelWarn, "result_cache_write_failed",
					slog.String("request_id", requestIDFromContext(ctx)),
					slog.String("package_id", packageID),
					slog.String("error", cacheErr.Error()),
				)
			}
		}
	}
	return jsonResult, len(files), rep.Summary.FilesWithWarnings, rep.Summary.FilesWithErrors, false, "", ""
}

// cachedIfFresh returns the stored analysis when a package_search probe says the entry is still current.
func (h *handler) cachedIfFresh(ctx context.Context, packageID, token string) ([]byte, bool) {
	if h.cache == nil {
		return nil, false
	}
	if !h.cache.has(packageID) {
		return nil, false
	}
	start := time.Now()
	probeCtx, probeCancel := context.WithTimeout(ctx, min(ckanTimeout(h.pcConfig), config.FreshnessProbeMax))
	modified, ok, err := h.ckan.ModifiedAt(probeCtx, packageID, token)
	probeCancel()

	switch {
	case err != nil:
		// Not a request failure, but a broken search endpoint makes every hit pay a full fetch: tell the operator.
		if ctx.Err() == nil {
			h.logCKANProbeFailure(ctx, packageID, err, time.Since(start))
		}
	case !ok:
		h.logCKANProbeOutcome(ctx, packageID, probeResultUnusable, time.Since(start))
	default:
		if cachedBody, hit := h.cache.get(packageID, modified); hit {
			h.logCKANProbeOutcome(ctx, packageID, probeResultMatched, time.Since(start))
			return cachedBody, true
		}
		h.logCKANProbeOutcome(ctx, packageID, probeResultStale, time.Since(start))
	}
	return nil, false
}

// probe_result values, one per probe record.
const (
	probeResultMatched  = "matched"
	probeResultStale    = "stale"
	probeResultUnusable = "unusable"
	probeResultFailed   = "failed"
)

// logDiagnostics logs this analysis's run-wide diagnostics and the detail of
// every note that carries one; a member's archive is named by its path in the package.
func (h *handler) logDiagnostics(ctx context.Context, packageID string, diags []string, messages []model.Message, files []model.File) {
	requestID, archives := requestIDFromContext(ctx), report.ArchivePaths(files)
	for _, d := range diags {
		h.logger.LogAttrs(ctx, slog.LevelWarn, "scan_diagnostic",
			slog.String("request_id", requestID),
			slog.String("package_id", packageID),
			slog.String("message", d),
		)
	}
	for _, m := range messages {
		if m.Detail == "" {
			continue
		}
		attrs := []slog.Attr{slog.String("request_id", requestID), slog.String("package_id", packageID)}
		if f, ok := m.Source.(model.File); ok {
			attrs = append(attrs, slog.String("subject", f.Label()), slog.String("path", f.RelPath))
			if f.ArchiveName != "" {
				attrs = append(attrs, slog.String("archive", archives[f.Path]))
			}
		}
		attrs = append(attrs, slog.String("type", m.Type()), slog.String("check", m.Check),
			slog.String("message", m.Content), slog.String("detail", m.Detail))
		h.logger.LogAttrs(ctx, slog.LevelWarn, "scan_diagnostic", attrs...)
	}
}

// mapCKANError maps the package_show outcome to a catalogue code and an optional message.
func mapCKANError(err error) (code, msg string) {
	var malformed *sources.MalformedResourceError
	if errors.As(err, &malformed) {
		return codeMalformedResource, malformed.Error()
	}
	if errors.Is(err, sources.ErrResourceUnreadable) {
		return codeResourceUnreadable, ""
	}
	var ckanErr *sources.CKANError
	if errors.As(err, &ckanErr) {
		if ckanErr.Transport {
			return codeCKANUnavailable, ""
		}
		if ckanErr.Unusable {
			return codeCKANUnavailable, ""
		}
		switch ckanErr.StatusCode {
		case http.StatusUnauthorized:
			return codeInvalidToken, ""
		case http.StatusForbidden:
			return codeAccessDenied, ""
		case http.StatusNotFound:
			return codePackageNotFound, ""
		case http.StatusTooManyRequests:
			// CKAN throttling is an availability condition: retry later, no admin alert.
			return codeCKANUnavailable, ""
		}
		if ckanErr.StatusCode >= 500 {
			// A 200+success:false body with an unknown __type is a mapping gap, not an outage.
			if ckanErr.StatusFromBody {
				return codeInternalError, ""
			}
			return codeCKANUnavailable, ""
		}
		return codeInternalError, ""
	}
	return codeInternalError, ""
}

// logCKANOutcome logs the outcome of a CKAN call as a slog event.
func (h *handler) logCKANOutcome(ctx context.Context, packageID, action string, err error, latency time.Duration) {
	h.logger.LogAttrs(ctx, slog.LevelInfo, "ckan_upstream_outcome", ckanOutcomeAttrs(ctx, packageID, action, err, latency)...)
}

// logCKANProbeFailure reports a freshness probe that could not be made.
func (h *handler) logCKANProbeFailure(ctx context.Context, packageID string, err error, latency time.Duration) {
	attrs := append(ckanOutcomeAttrs(ctx, packageID, "package_search", err, latency), slog.String("probe_result", probeResultFailed))
	h.logger.LogAttrs(ctx, slog.LevelInfo, "ckan_probe_failed", attrs...)
}

// logCKANProbeOutcome emits the ckan_upstream_outcome record of a probe that
// reached CKAN, classified by probe_result.
func (h *handler) logCKANProbeOutcome(ctx context.Context, packageID, result string, latency time.Duration) {
	attrs := append(ckanOutcomeAttrs(ctx, packageID, "package_search", nil, latency), slog.String("probe_result", result))
	h.logger.LogAttrs(ctx, slog.LevelInfo, "ckan_upstream_outcome", attrs...)
}

// ckanOutcomeAttrs builds the attrs shared by both CKAN log events.
func ckanOutcomeAttrs(ctx context.Context, packageID, action string, err error, latency time.Duration) []slog.Attr {
	attrs := []slog.Attr{
		slog.String("request_id", requestIDFromContext(ctx)),
		slog.String("package_id", packageID),
		slog.String("ckan_action", action),
		slog.Int64("latency_ms", latency.Milliseconds()),
	}
	switch {
	case err == nil:
		attrs = append(attrs, slog.Int("ckan_status", http.StatusOK))
	case errors.Is(err, sources.ErrResourceUnreadable):
		attrs = append(attrs, slog.String("transport_error_class", "resource_unreadable"))
	default:
		var ckanErr *sources.CKANError
		if errors.As(err, &ckanErr) {
			switch {
			case ckanErr.Transport:
				attrs = append(attrs, slog.String("transport_error_class", "transport"))
			case ckanErr.Unusable:
				// Distinct from "transport": CKAN answered, but with garbage; Detail is a fixed string.
				attrs = append(attrs,
					slog.String("transport_error_class", "unusable_body"),
					slog.String("ckan_error_detail", ckanErr.Detail),
				)
			default:
				attrs = append(attrs, slog.Int("ckan_status", ckanErr.StatusCode))
			}
		} else {
			attrs = append(attrs, slog.String("transport_error_class", "collector"))
		}
	}
	return attrs
}

// withRequestID injects request_id into an already formatted JSON object (additive only).
func withRequestID(jsonResult []byte, requestID string) ([]byte, error) {
	if len(jsonResult) == 0 || jsonResult[0] != '{' {
		return nil, errors.New("result body is not a JSON object")
	}
	idBytes, err := json.Marshal(requestID)
	if err != nil {
		return nil, err
	}

	const idKey = `{"request_id":`
	out := make([]byte, 0, len(idKey)+len(idBytes)+len(jsonResult))
	out = append(out, idKey...)
	out = append(out, idBytes...)
	if string(jsonResult) == "{}" {
		return append(out, '}'), nil
	}
	out = append(out, ',')
	return append(out, jsonResult[1:]...), nil
}

// respondJSON writes a JSON body with the given status.
func respondJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}
