package server

import (
	"context"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

// contextKey is a custom type for context keys to avoid collisions
type contextKey string

const (
	// ckanTokenKey is the context key for the CKAN API token
	ckanTokenKey contextKey = "ckan_token"
	// requestIDKey is the context key for the per-request ULID.
	requestIDKey contextKey = "request_id"
	// contactKey is the context key for the contact suffix shown in error envelopes.
	contactKey contextKey = "contact_message"
	// packageIDKey is the context key for the request's package_id holder. The
	// holder is a pointer installed by requestContext BEFORE the handler runs, so
	// the handler can write the id through it and the (outer) access-log
	// middleware reads it back from the same holder. A plain value would not
	// work: the handler's r.WithContext reassignment is local to the handler and
	// never propagates up to the request the access-log middleware holds.
	packageIDKey contextKey = "package_id"
	// alerterKey is the context key for the handler's admin alerter. requestContext
	// stashes it so renderError can fire a server-fault alert without a reference
	// to the handler. The stored value may be a typed-nil *alerter (alerts
	// disabled); the getter and Notify are both nil-safe.
	alerterKey contextKey = "alerter"
)

// packageIDHolder is a mutable cell shared between the access-log middleware and
// the handler via the request context. The middleware installs it (empty)
// before invoking the handler; the handler writes the resolved package_id into
// it; the middleware reads it after the handler returns.
type packageIDHolder struct {
	mu sync.Mutex
	id string
}

// extractToken extracts the Bearer token from the Authorization header and
// stores it in the request context. The Authorization header is OPTIONAL: a
// missing header is treated as "no token" (public-package path). A present but
// malformed header is rejected with invalid_request (§2).
func extractToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			// No token: proceed on the public-package path.
			next(w, r)
			return
		}

		// Parse Bearer token
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			writeError(w, r, codeInvalidRequest)
			return
		}

		token := strings.TrimSpace(parts[1])
		if token == "" {
			writeError(w, r, codeInvalidRequest)
			return
		}

		// Store token in context and proceed
		ctx := context.WithValue(r.Context(), ckanTokenKey, token)
		next(w, r.WithContext(ctx))
	}
}

// tokenFromContext retrieves the CKAN token from the request context.
func tokenFromContext(r *http.Request) string {
	if token, ok := r.Context().Value(ckanTokenKey).(string); ok {
		return token
	}
	return ""
}

// requestIDOf retrieves the per-request ULID from the request context.
func requestIDOf(r *http.Request) string {
	return requestIDFromContext(r.Context())
}

// requestIDFromContext retrieves the per-request ULID from a context. It is
// used by lifecycle logging that holds a context rather than the *http.Request.
func requestIDFromContext(ctx context.Context) string {
	if id, ok := ctx.Value(requestIDKey).(string); ok {
		return id
	}
	return ""
}

// contactMessage retrieves the contact suffix from the request context.
func contactMessage(r *http.Request) string {
	if c, ok := r.Context().Value(contactKey).(string); ok {
		return c
	}
	return ""
}

// withPackageIDHolder returns a request whose context carries a fresh, empty
// package_id holder. The access-log middleware installs this before invoking the
// handler so both sides share the same cell.
func withPackageIDHolder(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), packageIDKey, &packageIDHolder{}))
}

// setPackageID writes the resolved package_id into the holder on the request
// context (installed by withPackageIDHolder). It is a no-op if no holder is
// present (e.g. a handler exercised in isolation in a test).
func setPackageID(r *http.Request, packageID string) {
	if h, ok := r.Context().Value(packageIDKey).(*packageIDHolder); ok {
		h.mu.Lock()
		h.id = packageID
		h.mu.Unlock()
	}
}

// getPackageID retrieves the package_id from the holder on the request context.
func getPackageID(r *http.Request) string {
	if h, ok := r.Context().Value(packageIDKey).(*packageIDHolder); ok {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.id
	}
	return ""
}

// withAlerter returns a context carrying the handler's admin alerter so
// renderError can fire a server-fault alert. The alerter may be nil (alerts
// disabled); storing it anyway keeps alerterFromContext uniform.
func withAlerter(ctx context.Context, a *alerter) context.Context {
	return context.WithValue(ctx, alerterKey, a)
}

// alerterFromContext retrieves the admin alerter from the request context. It
// tolerates both an absent value and a typed-nil *alerter; Notify is nil-safe,
// so returning nil simply means "no alert".
func alerterFromContext(ctx context.Context) *alerter {
	a, _ := ctx.Value(alerterKey).(*alerter)
	return a
}

// requestContext generates a per-request ULID, propagates it (and the contact
// suffix) through the request context, and echoes the id in the X-Request-Id
// header. It is the outermost application middleware so downstream handlers and
// error responses can reference the same id.
func (h *handler) requestContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := newRequestID()
		w.Header().Set("X-Request-Id", requestID)

		ctx := context.WithValue(r.Context(), requestIDKey, requestID)
		ctx = context.WithValue(ctx, contactKey, h.contactMsg)
		ctx = withAlerter(ctx, h.alerter)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// statusRecorder wraps http.ResponseWriter to capture the status code written,
// for access logging.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	if sr.status == 0 {
		sr.status = http.StatusOK
	}
	return sr.ResponseWriter.Write(b)
}

// accessLog emits exactly one structured (slog JSON) access record per request
// at completion: ts, level, request_id, method, path, package_id, status,
// latency_ms, client_ip, and real_ip when the request carries a present and
// non-blank X-Real-IP header, whitespace-trimmed and capped at 45 bytes (both
// IP fields gated by logClientIP). Successful /health and /ready probes are
// not logged (only failing ones). It never routes check Messages and never
// logs the token.
func (h *handler) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 0}

		// Install a mutable package_id holder before invoking the handler so the
		// handler's setPackageID write is visible here after it returns. A plain
		// context value written downstream via r.WithContext would not propagate
		// back up to this request.
		r = withPackageIDHolder(r)

		next.ServeHTTP(rec, r)

		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}

		// Successful probe hits are pure noise (a healthcheck every 30s would
		// dominate the log); probes are logged only when they fail.
		if (r.URL.Path == "/health" || r.URL.Path == "/ready") && status < 400 {
			return
		}

		attrs := []slog.Attr{
			slog.String("request_id", requestIDOf(r)),
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.String("package_id", getPackageID(r)),
			slog.Int("status", status),
			slog.Int64("latency_ms", time.Since(start).Milliseconds()),
		}
		if h.logClientIP {
			attrs = append(attrs, slog.String("client_ip", clientIP(r)))
			// Untrusted: any client can set this header. Not the limiter key - see rateLimiter.clientIP.
			if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
				// 45 = longest IPv6 text form; caps attacker-controlled log volume.
				if len(realIP) > 45 {
					realIP = realIP[:45]
				}
				attrs = append(attrs, slog.String("real_ip", realIP))
			}
		}

		h.logger.LogAttrs(r.Context(), slog.LevelInfo, "access", attrs...)
	})
}

// clientIP returns the connection's remote address (host portion), for access
// logging. Rate-limit keying uses the proxy-aware rateLimiter.clientIPKey
// instead; this function records only what is on the connection.
func clientIP(r *http.Request) string {
	addr := r.RemoteAddr
	if i := strings.LastIndex(addr, ":"); i != -1 {
		return addr[:i]
	}
	return addr
}

// rateLimit enforces the per-client and global hourly limits (§4). The client
// key is the proxy-aware client IP (X-Real-IP only from trustedProxies; IPv6 on
// the /64 prefix). It runs before any CKAN call and before the concurrency gate.
// On refusal it emits the rate_limited slog event and renders the rate_limited
// envelope with a Retry-After header. An admitted request carries its charge in
// the context for a later refund. It wraps /analyze only.
func (h *handler) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.limiter == nil {
			next.ServeHTTP(w, r)
			return
		}
		key := h.limiter.clientIPKey(r)
		charge, scope, count, limit, retryAfter := h.limiter.take(key)
		if charge == nil {
			if scope == scopeGlobal {
				key = globalKey
			}
			h.logRateLimited(r, scope, hashIPKey(key), count, limit, retryAfter)
			writeRateLimited(w, r, retryAfter)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), rateChargeKey, charge)))
	})
}

// enforceClientAllowlist refuses requests from peers outside the [server]
// allowedClients CIDRs. It is the OUTERMOST gate on the analyze route, ahead of
// rateLimit, so a denied request never creates a limiter entry and cannot push
// an honest client into the overflow counter. server.New installs it only when
// the allow-list is non-empty; an empty list matches nothing, so an installed
// gate would deny every request. /health and /ready are never wrapped by it.
//
// A POST from an unlisted peer renders the client_not_allowed envelope (403);
// the denial appears in the access log as an ordinary 403 request, with no
// separate event. Only POST is gated, so a method probe (GET /api/v1/analyze)
// still draws the route guard's 405 + Allow: POST from outside the mux.
func (h *handler) enforceClientAllowlist(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.clientAllowed(r) {
			writeError(w, r, codeClientNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// clientAllowed reports whether the connection's peer address falls inside an
// allow-list prefix. It matches RemoteAddr and NEVER X-Real-IP: the peer address
// is established by the kernel, while the header is set by whoever is upstream -
// any client reaching a proxy that does not overwrite it could present an
// allow-listed address. The gate is therefore independent of the
// trustedProxies setting the limiter's own key derivation uses. It fails
// closed: a peer address that cannot be parsed - a zoned IPv6 address such as
// fe80::1%eth0 included - is not allowed.
func (h *handler) clientAllowed(r *http.Request) bool {
	return containsAddr(h.allowedClients, hostIP(r.RemoteAddr))
}

// enterAnalysisSlot takes the single analysis slot (concurrency = 1, §4/§9):
// one analysis at a time. When the slot is busy, a request WAITS up to
// analysisBusyWait (default 2s, from [server] analysisBusyWaitSeconds) for it
// to free; if it frees in time the request proceeds, otherwise it is rejected
// with the service_busy envelope (503) plus a Retry-After header so the
// frontend can render a busy state and clients can back off. There is no
// unbounded queue - the wait is capped, and by ctx too: ctx is the request's
// context with its deadline, and a deadline that falls during the wait is
// answered like the end of the grace period. On ok the caller holds the slot
// until it calls release; otherwise the rejection is written.
func (h *handler) enterAnalysisSlot(ctx context.Context, w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	if h.sem == nil {
		return func() {}, true
	}
	release = func() { <-h.sem }
	// Fast path: slot free right now.
	select {
	case h.sem <- struct{}{}:
		return release, true
	default:
	}
	// Busy: wait up to analysisBusyWait for the slot, honouring client
	// cancellation and the deadline. The timer is always stopped so it cannot
	// leak.
	timer := time.NewTimer(h.analysisBusyWait)
	defer timer.Stop()
	select {
	case h.sem <- struct{}{}:
		return release, true
	case <-ctx.Done():
		h.limiter.refund(rateChargeFrom(r))
		if r.Context().Err() != nil {
			// Client went away while waiting: nothing to serve, nothing charged.
			writeError(w, r, codeServiceBusy)
		} else {
			// The request's deadline fell during the wait: no time is left to
			// analyze in, so it is turned away as busy, as below.
			writeServiceBusy(w, r)
		}
	case <-timer.C:
		// Still busy after the grace period: reject with a backoff hint, and
		// refund the rate-limit charge as no analysis ran.
		h.limiter.refund(rateChargeFrom(r))
		writeServiceBusy(w, r)
	}
	return nil, false
}

// busyRetryAfterSeconds is the Retry-After advertised on a service_busy
// rejection. It matches the catalogue message ("try again in a minute").
const busyRetryAfterSeconds = 60

// writeServiceBusy renders the service_busy envelope (503) with a Retry-After
// header so clients/frontends can back off. The header is set before writeError
// writes the status/body.
func writeServiceBusy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", strconv.Itoa(busyRetryAfterSeconds))
	writeError(w, r, codeServiceBusy)
}

// writeRateLimited renders the rate_limited envelope (429) and the Retry-After
// header (seconds until the next hour boundary, rounded up, at least 1, §4).
// Retry-After is set before writeError writes the status/body.
func writeRateLimited(w http.ResponseWriter, r *http.Request, retryAfter time.Duration) {
	secs := int((retryAfter + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeError(w, r, codeRateLimited)
}

// logRateLimited emits the rate_limited slog event (§8): request_id, scope,
// key (a hashed/truncated IP - never the token), count, limit, retry_after.
func (h *handler) logRateLimited(r *http.Request, scope rateScope, key string, count, limit int, retryAfter time.Duration) {
	h.logger.LogAttrs(r.Context(), slog.LevelWarn, "rate_limited",
		slog.String("request_id", requestIDOf(r)),
		slog.String("scope", string(scope)),
		slog.String("key", key),
		slog.Int("count", count),
		slog.Int("limit", limit),
		slog.Int("retry_after", int(retryAfter.Seconds())),
	)
}

// recoverPanics is the OUTERMOST middleware (§9). It turns a panic in any downstream
// handler/middleware into a clean internal_error envelope instead of crashing
// the process or leaking a stack trace to the client. The panic value and stack
// are logged (keyed by request_id) but never sent to the client. If the
// response was already partially written there is nothing safe to do but log;
// writeError will then be a no-op on the headers it could not set.
func (h *handler) recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				// recoverPanics is the OUTERMOST middleware, so r's context predates
				// requestContext and carries no request_id. Fall back to the
				// X-Request-Id response header (set by requestContext on the shared
				// ResponseWriter) so the panic stack is keyed by the SAME id the
				// client envelope and admin alert cite - the same fallback renderError
				// uses. Without this the only record carrying the stack would have an
				// empty request_id, breaking log correlation.
				rid := requestIDOf(r)
				if rid == "" {
					rid = w.Header().Get("X-Request-Id")
				}
				h.logger.LogAttrs(r.Context(), slog.LevelError, "panic_recovered",
					slog.String("request_id", rid),
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					slog.Any("panic", rec),
					slog.String("stack", string(debug.Stack())),
				)
				// recoverPanics is the OUTERMOST middleware, so r's context predates
				// requestContext and carries no alerter. Stash it here so renderError
				// fires the internal_error alert exactly once (no second direct
				// Notify, to avoid double-sending).
				r = r.WithContext(withAlerter(r.Context(), h.alerter))
				writeError(w, r, codeInternalError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// cors applies the cross-origin policy (§9): it allows the configured
// allowedOrigins (an allow-list of exact origin URLs), the methods GET/POST/
// OPTIONS, and the Authorization (plus Content-Type) request headers. A request
// whose Origin is in the allow-list receives the matching
// Access-Control-Allow-Origin (echoing the request's origin, never "*", so
// credentials are permitted) and Access-Control-Allow-Credentials: true. An
// OPTIONS preflight short-circuits with 204 and the cors headers. A request from
// an unlisted origin is NOT blocked here (cors is a browser-enforced policy); it
// simply receives no allow headers, so the browser blocks the cross-origin read.
func (h *handler) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		// Vary on Origin UNCONDITIONALLY so a shared cache keys on the request
		// Origin for every CORS-handled request. Setting it only for allowed
		// origins would let a cache store a header-less response for a disallowed
		// origin and replay it to an allowed one (or vice-versa) - a
		// cache-poisoning vector. It must be set whether or not the origin passes
		// the allow-list check below.
		w.Header().Add("Vary", "Origin")
		if origin != "" && h.originAllowed(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Max-Age", "600")
		}

		// Preflight: answer OPTIONS here without invoking the route handler.
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// originAllowed reports whether origin is in the configured CORS allow-list.
func (h *handler) originAllowed(origin string) bool {
	for _, allowed := range h.allowedOrigins {
		if allowed == origin {
			return true
		}
	}
	return false
}

// knownRoutes maps every path registered on the mux (server.go New) to the
// methods it serves, so requests that match no route get catalogue envelopes -
// not_found (404) / method_not_allowed (405) - instead of the mux's plain-text
// defaults (§3: every failure uses the envelope). HEAD is listed alongside GET
// because the mux serves it implicitly; OPTIONS never reaches this (the CORS
// middleware answers preflights upstream). MUST be kept in sync with the mux
// registrations in New.
var knownRoutes = map[string][]string{
	"/health":         {http.MethodGet, http.MethodHead},
	"/ready":          {http.MethodGet, http.MethodHead},
	"/api/v1/analyze": {http.MethodPost},
}

// enforceKnownRoutes wraps the mux and replaces its plain-text 404/405
// defaults with catalogue envelopes. It sits INSIDE the CORS middleware (so
// preflights are already answered) and delegates every known path+method to
// the mux untouched.
func enforceKnownRoutes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowed, ok := knownRoutes[r.URL.Path]
		if !ok {
			writeError(w, r, codeNotFound)
			return
		}
		if !methodAllowed(allowed, r.Method) {
			// RFC 9110: a 405 must carry Allow listing the supported methods.
			w.Header().Set("Allow", strings.Join(allowed, ", "))
			writeError(w, r, codeMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// methodAllowed reports whether method is in the route's allowed list.
func methodAllowed(allowed []string, method string) bool {
	for _, m := range allowed {
		if m == method {
			return true
		}
	}
	return false
}

// rejectWhileDraining rejects new requests with server_restarting (503) once graceful
// shutdown has begun (§9). It wraps the application routes so that, while the
// server drains in-flight analyses, freshly arriving requests get a clean
// envelope instead of being accepted into a shutting-down server. In-flight
// requests are unaffected; they continue under the shutdown drain timeout.
func (h *handler) rejectWhileDraining(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.draining.Load() {
			writeError(w, r, codeServerRestarting)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// beginDraining marks the server as draining so the rejectWhileDraining middleware starts
// rejecting new requests with server_restarting (§9). Called from the graceful
// shutdown path before httpServer.Shutdown.
func (h *handler) beginDraining() {
	h.draining.Store(true)
}
