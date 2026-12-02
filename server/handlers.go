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

	// afterChecks is a test-only seam (nil in production) run immediately after
	// the checks phase; formatting and diagnostics conversion still follow. It
	// must not call back into the handler.
	afterChecks func()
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
	// The limiter is the only consumer that ACTS on X-Real-IP (the access log
	// merely records it); the [server] strings are parsed exactly once, above.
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
		// The analysis gate is always concurrency = 1: one analysis at a time.
		// The busy-wait duration is configurable; the capacity is not.
		sem:              make(chan struct{}, config.AnalysisSlots),
		analysisBusyWait: time.Duration(s.AnalysisBusyWaitSeconds) * time.Second,
		allowedOrigins:   s.AllowedOrigins,
		allowedClients:   allowedClients,
		// Admin alerts: nil unless [server.smtp] is configured (host + recipients).
		alerter: newAlerter(s.SMTP, logger),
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

// analyze handles POST /api/v1/analyze
func (h *handler) analyze(w http.ResponseWriter, r *http.Request) {
	// 1. Cap the request body: the body is a tiny JSON object, so an
	// oversized body is rejected as invalid_request rather than read into memory.
	r.Body = http.MaxBytesReader(w, r.Body, config.AnalyzeBodyMax)

	var req analyzeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, codeInvalidRequest)
		return
	}

	// Record package_id for the access log. This writes through the holder the
	// access-log middleware installed, so the emitted record carries it.
	setPackageID(r, req.PackageID)

	// 2. Validate request. Missing/empty -> missing_package; otherwise
	// it must match CKAN's name grammar (which also matches lowercase UUIDs) or
	// it is rejected as invalid_package_name before any CKAN call.
	if req.PackageID == "" {
		writeError(w, r, codeMissingPackage)
		return
	}
	if !packageIDPattern.MatchString(req.PackageID) {
		writeError(w, r, codeInvalidPackageName)
		return
	}

	// 3. Get CKAN token from context (set by middleware). The token is OPTIONAL:
	// an empty token follows the public-package path.
	token := tokenFromContext(r)

	// 4. Determine CKAN URL (server-side only, single source = collector config).
	ckanURL := h.ckanSettings().URL
	if ckanURL == "" {
		writeError(w, r, codeInternalError)
		return
	}

	// 5. Apply the hard request timeout via a context deadline so a
	// runaway analysis returns a clean envelope before the server WriteTimeout
	// fires. Client disconnects propagate through the same context.
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout(h.pcConfig))
	defer cancel()

	// 6-9. Answer from the cache, or run the CKAN package_show + analysis in
	// the single analysis slot. The double fetch is collapsed:
	// package_show is the only call that yields package data.
	requestID := requestIDOf(r)
	start := time.Now()
	// analysis_start is logged once the request is served, by the cache or in
	// the analysis slot: a request the slot turns away ran nothing.
	logStart := func() {
		h.logger.LogAttrs(ctx, slog.LevelInfo, "analysis_start",
			slog.String("request_id", requestID),
			slog.String("package_id", req.PackageID),
		)
	}

	// A cached result that the freshness probe still vouches for answers the
	// request without the document fetch or the checks phase, and without the
	// analysis slot: a hit never waits behind a running analysis.
	jsonResult, cached := h.cachedIfFresh(ctx, req.PackageID, token)
	var fileCount, skippedCount, incompleteCount int
	var errCode, errMsg string
	if cached {
		logStart()
	} else {
		release, ok := h.enterAnalysisSlot(ctx, w, r)
		if !ok {
			return
		}
		defer release()
		logStart()
		jsonResult, fileCount, skippedCount, incompleteCount, cached, errCode, errMsg = h.runAnalysis(ctx, req.PackageID, token)
	}

	// A cancelled/expired context means the client went away or the hard
	// timeout fired. Distinguish a deadline (the whole-analysis timeout) from a
	// cancellation and emit the analysis_cancelled lifecycle event.
	if ctxErr := ctx.Err(); ctxErr != nil {
		h.logger.LogAttrs(context.Background(), slog.LevelWarn, "analysis_cancelled",
			slog.String("request_id", requestID),
			slog.String("package_id", req.PackageID),
			slog.Int64("duration_ms", time.Since(start).Milliseconds()),
			slog.String("cause", ctxErr.Error()),
		)
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			// Past the hard upper bound.
			writeError(w, r, codeAnalysisTimeout)
		} else {
			// Client cancelled / server draining: busy.
			writeError(w, r, codeServiceBusy)
		}
		return
	}

	// A 403 on an anonymous request means the dataset needs a token, not that
	// the token lacks rights: steer the user to provide one (401 token_required).
	if errCode == codeAccessDenied && token == "" {
		errCode = codeTokenRequired
	}

	if errCode != "" {
		if errMsg != "" {
			// A dynamic, user-facing message (malformed_resource): surface it.
			writeErrorMessage(w, r, errCode, errMsg)
		} else {
			writeError(w, r, errCode)
		}
		return
	}

	if cached {
		// Served from the result cache: cheap for us, so it does not count
		// against the rate limits, up to the cache-hit cap.
		h.limiter.refundCacheHit(rateChargeFrom(r))
		// The expensive checks phase never ran: analysis_cached replaces
		// analysis_done so dashboards can tell the two apart; file/skip counts
		// are not recomputed on this path.
		h.logger.LogAttrs(ctx, slog.LevelInfo, "analysis_cached",
			slog.String("request_id", requestID),
			slog.String("package_id", req.PackageID),
			slog.Int64("duration_ms", time.Since(start).Milliseconds()),
		)
	} else {
		h.logger.LogAttrs(ctx, slog.LevelInfo, "analysis_done",
			slog.String("request_id", requestID),
			slog.String("package_id", req.PackageID),
			slog.Int64("duration_ms", time.Since(start).Milliseconds()),
			slog.Int("file_count", fileCount),
			slog.Int("skipped_count", skippedCount),
			slog.Int("incomplete_count", incompleteCount),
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

	if h.cache != nil {
		// Cache observability for clients/ops; only meaningful when caching is on.
		if cached {
			w.Header().Set("X-PC-Cache", "hit")
		} else {
			w.Header().Set("X-PC-Cache", "miss")
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(body)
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

// runAnalysis performs an analysis and returns the formatted JSON body plus the
// analyzed-file, skipped and scanned-in-part counts.
func (h *handler) runAnalysis(ctx context.Context, packageID, token string) (body []byte, fileCount, skippedCount, incompleteCount int, cached bool, errCode, errMsg string) {
	// The run's diagnostics. The CKAN calls report to none: logCKANOutcome
	// logs package_show's outcome, and the freshness probe logs its own
	// probe_result.
	scanLog := &model.Logger{}

	// The package data comes from one call: package_show.
	ckanStart := time.Now()
	ckanCtx, ckanCancel := context.WithTimeout(ctx, ckanTimeout(h.pcConfig))
	pkg, err := h.ckan.PackageShow(ckanCtx, packageID, token)
	ckanCancel()

	// The fetched document's metadata_modified is what the entry is keyed on:
	// the probe only decides whether the cache is worth reading, never what is
	// written.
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
		// File mapping + local path resolution work from the fetched document
		// (no further CKAN calls), as does the metadata mapping below.
		files, notes, err = sources.CollectCKAN(pkg, h.pcConfig.CKAN)
	}
	h.logCKANOutcome(ctx, packageID, "package_show", err, time.Since(ckanStart))
	if err != nil {
		code, msg := mapCKANError(err)
		return nil, 0, 0, 0, false, code, msg
	}

	// A package with no analyzable upload resources is not an error.

	// Metadata checks first, then the file checks. ctx carries the
	// whole-analysis deadline.
	res := checks.Run(ctx, scanLog, h.plan, files, metadata.FromCKAN(pkg), nil)
	messages := append(res.Messages, notes...)

	if h.afterChecks != nil {
		h.afterChecks()
	}

	// Server responses carry no internal paths and no raw diagnostics: convert
	// them first.
	soft := h.diagnosticSkips(ctx, packageID, res.Diagnostics, messages)
	messages = append(messages, soft...)
	// res.Transient covers the run's messages. The acknowledgements above are
	// built with model.Skip, which never sets Transient today; the OR keeps
	// the cache gate correct if one ever does.
	transient := res.Transient || model.AnyTransient(soft)

	rep := report.Build(messages, nil, files, res.PDFFiles, h.rules, time.Now())
	jsonResult, err := jsonformatter.RenderCompact(rep)
	if err != nil {
		return nil, 0, 0, 0, false, codeInternalError, ""
	}

	if ctx.Err() == nil && !transient {
		if cacheErr := h.cache.put(packageID, metadataModified, jsonResult); cacheErr != nil {
			if errors.Is(cacheErr, errUncacheableTimestamp) {
				// Nothing else reports it: this package stays uncacheable for good.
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
	return jsonResult, len(files), rep.Summary.FilesSkipped, rep.Summary.FilesIncomplete, false, "", ""
}

// cachedIfFresh returns the stored analysis of packageID when a package_search
// probe says the entry still matches the package's live metadata_modified.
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
		// Not a request failure - the analysis continues with package_show -
		// but a search endpoint that is broken or unreachable makes every hit
		// pay for a full fetch again, so it must reach the operator.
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

// diagnosticSkips logs this analysis's diagnostics and gives each file they
// name the general skip, unless messages already hold a note on that file.
func (h *handler) diagnosticSkips(ctx context.Context, packageID string, diags []model.Diagnostic, messages []model.Message) []model.Message {
	if len(diags) == 0 {
		return nil
	}
	type fileID struct{ path, member, name string }
	idOf := func(f model.File) fileID {
		if f.ArchiveName != "" {
			return fileID{path: f.Path, member: f.RelPath}
		}
		return fileID{path: f.Path}
	}
	var soft []model.Message
	seen := make(map[fileID]struct{}, len(diags))
	for _, m := range messages {
		if f, ok := m.Source.(model.File); ok && m.Kind != model.Finding {
			seen[idOf(f)] = struct{}{}
		}
	}
	for _, d := range diags {
		level := slog.LevelWarn
		switch d.Level {
		case model.DiagError:
			level = slog.LevelError
		case model.DiagInfo:
			level = slog.LevelInfo
		}
		attrs := []slog.Attr{
			slog.String("request_id", requestIDFromContext(ctx)),
			slog.String("package_id", packageID),
			slog.String("subject", d.Subject),
			slog.String("message", d.Message),
		}
		if d.File != nil && d.File.ArchiveName != "" {
			attrs = append(attrs, slog.String("archive", d.File.ArchiveName))
		}
		h.logger.LogAttrs(ctx, level, "scan_diagnostic", attrs...)
		if d.Subject == "" {
			continue
		}
		// A file known by its display name alone: the name stands in for its
		// path too, which keeps two such files apart in the report.
		id, source := fileID{name: d.Subject}, model.File{Path: d.Subject, Name: d.Subject, RelPath: d.Subject}
		if d.File != nil {
			id, source = idOf(*d.File), *d.File
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		soft = append(soft, model.NewSkip(source, model.SomeChecks, model.Cause{Reason: model.ReasonNotFullyChecked}))
	}
	return soft
}

// mapCKANError maps the package_show outcome to a catalogue code and an
// optional user-facing message.
func mapCKANError(err error) (code, msg string) {
	var malformed *sources.MalformedResourceError
	if errors.As(err, &malformed) {
		// The collector authored this message for the end user (resource +
		// package name, no secrets); surface it verbatim.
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
			// The Detail stays out of the envelope; it goes to the outcome log.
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
			// CKAN throttling us is an upstream availability condition: the
			// client should retry later, and no admin alert is warranted.
			return codeCKANUnavailable, ""
		}
		if ckanErr.StatusCode >= 500 {
			// A status derived from a 200+success:false body (unrecognised
			// __type) is an internal mapping gap, not a real upstream outage:
			// CKAN was reachable.
			if ckanErr.StatusFromBody {
				return codeInternalError, ""
			}
			return codeCKANUnavailable, ""
		}
		return codeInternalError, ""
	}
	// An unrecognised non-CKAN collector error: treat as internal.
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

// ckanOutcomeAttrs builds the attrs shared by both CKAN slog events: the
// request_id, the package id, the CKAN action, the latency, and the outcome
// discriminators.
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
				// Distinct from "transport": CKAN was reachable and answered, but
				// the answer was garbage. Ops must be able to tell the two apart.
				// The Detail is a fixed, non-secret string chosen by the CKAN client.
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

// withRequestID injects request_id into an already-formatted JSON object,
// preserving the existing shape (additive only).
func withRequestID(jsonResult []byte, requestID string) ([]byte, error) {
	// Every body reaching here is a formatter-produced object; anything else is
	// corruption, not a shape to support.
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
