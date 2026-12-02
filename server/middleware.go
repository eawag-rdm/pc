package server

import (
	"context"
	"crypto/rand"
	"encoding/binary"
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
	ckanTokenKey contextKey = "ckan_token"
	requestIDKey contextKey = "request_id"
	contactKey   contextKey = "contact_message"
	packageIDKey contextKey = "package_id"
	// alerterKey is the context key for the handler's admin alerter.
	// requestContext stashes it so renderError can fire a server-fault alert
	// without a reference to the handler.
	alerterKey contextKey = "alerter"
)

// packageIDHolder is a mutable cell shared between the access-log middleware
// and the handler via the request context.
type packageIDHolder struct {
	mu sync.Mutex
	id string
}

// extractToken extracts the Bearer token from the Authorization header and
// stores it in the request context.
func extractToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			next(w, r)
			return
		}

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

		ctx := context.WithValue(r.Context(), ckanTokenKey, token)
		next(w, r.WithContext(ctx))
	}
}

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
// header.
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
// at completion.
func (h *handler) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 0}

		// Install a mutable package_id holder before invoking the handler so
		// the handler's setPackageID write is visible here after it returns.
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

// rateLimit enforces the per-client and global hourly limits.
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
// allowedClients CIDRs. It is the outermost gate on /analyze, before the limiter;
// New installs it only for a non-empty list (an empty one would deny all).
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
// allow-list prefix. It matches RemoteAddr, never X-Real-IP (any client can set
// it), and fails closed on an unparsable address.
func (h *handler) clientAllowed(r *http.Request) bool {
	return containsAddr(h.allowedClients, hostIP(r.RemoteAddr))
}

// enterAnalysisSlot takes the single analysis slot (concurrency = 1):
// one analysis at a time.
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
// header (seconds until the next hour boundary, rounded up, at least 1).
// Retry-After is set before writeError writes the status/body.
func writeRateLimited(w http.ResponseWriter, r *http.Request, retryAfter time.Duration) {
	secs := int((retryAfter + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeError(w, r, codeRateLimited)
}

// logRateLimited emits the rate_limited slog event: request_id, scope,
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

// recoverPanics is the outermost middleware.
func (h *handler) recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				// recoverPanics is the outermost middleware, so r's context
				// predates requestContext and carries no request_id.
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
				// recoverPanics is the outermost middleware, so r's context
				// predates requestContext and carries no alerter.
				r = r.WithContext(withAlerter(r.Context(), h.alerter))
				writeError(w, r, codeInternalError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// cors applies the cross-origin policy: it allows the configured
// allowedOrigins (an allow-list of exact origin URLs), the methods GET/POST/
// OPTIONS, and the Authorization (plus Content-Type) request headers.
func (h *handler) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		// Vary on Origin even for disallowed origins, or a cache can replay a
		// response to the wrong origin.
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

// knownRoutes maps every path registered on the mux to the methods it serves,
// so unmatched requests get not_found or method_not_allowed envelopes. Keep it
// in sync with the mux registrations in New.
var knownRoutes = map[string][]string{
	"/health":         {http.MethodGet, http.MethodHead},
	"/ready":          {http.MethodGet, http.MethodHead},
	"/api/v1/analyze": {http.MethodPost},
}

// enforceKnownRoutes wraps the mux and replaces its plain-text 404/405 defaults
// with catalogue envelopes.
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

// rejectWhileDraining rejects new requests with server_restarting (503) once
// graceful shutdown has begun.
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
// rejecting new requests with server_restarting. Called from the graceful
// shutdown path before httpServer.Shutdown.
func (h *handler) beginDraining() {
	h.draining.Store(true)
}

// Crockford's base32 alphabet, used by ULID (no I, L, O, U to avoid ambiguity).
const ulidAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// newRequestID returns a ULID-style identifier: a 48-bit big-endian millisecond
// timestamp followed by 80 bits of cryptographic randomness, encoded as 26
// Crockford base32 characters.
func newRequestID() string {
	var buf [16]byte

	ms := uint64(time.Now().UnixMilli())
	// 48-bit timestamp in the first 6 bytes (big-endian).
	binary.BigEndian.PutUint64(buf[:8], ms<<16)

	// 80 bits of randomness in the last 10 bytes. crypto/rand should never
	// fail; if it somehow does, buf keeps the timestamp with zeroed randomness
	// rather than panicking inside a request.
	_, _ = rand.Read(buf[6:])

	return encodeULID(buf)
}

// encodeULID renders the 128-bit value as 26 Crockford base32 characters.
func encodeULID(buf [16]byte) string {
	out := make([]byte, 26)

	// The first character only encodes the top 3 bits (so the first symbol is always 0-7).
	out[0] = ulidAlphabet[(buf[0]&0xE0)>>5]
	out[1] = ulidAlphabet[buf[0]&0x1F]
	out[2] = ulidAlphabet[(buf[1]&0xF8)>>3]
	out[3] = ulidAlphabet[((buf[1]&0x07)<<2)|((buf[2]&0xC0)>>6)]
	out[4] = ulidAlphabet[(buf[2]&0x3E)>>1]
	out[5] = ulidAlphabet[((buf[2]&0x01)<<4)|((buf[3]&0xF0)>>4)]
	out[6] = ulidAlphabet[((buf[3]&0x0F)<<1)|((buf[4]&0x80)>>7)]
	out[7] = ulidAlphabet[(buf[4]&0x7C)>>2]
	out[8] = ulidAlphabet[((buf[4]&0x03)<<3)|((buf[5]&0xE0)>>5)]
	out[9] = ulidAlphabet[buf[5]&0x1F]
	out[10] = ulidAlphabet[(buf[6]&0xF8)>>3]
	out[11] = ulidAlphabet[((buf[6]&0x07)<<2)|((buf[7]&0xC0)>>6)]
	out[12] = ulidAlphabet[(buf[7]&0x3E)>>1]
	out[13] = ulidAlphabet[((buf[7]&0x01)<<4)|((buf[8]&0xF0)>>4)]
	out[14] = ulidAlphabet[((buf[8]&0x0F)<<1)|((buf[9]&0x80)>>7)]
	out[15] = ulidAlphabet[(buf[9]&0x7C)>>2]
	out[16] = ulidAlphabet[((buf[9]&0x03)<<3)|((buf[10]&0xE0)>>5)]
	out[17] = ulidAlphabet[buf[10]&0x1F]
	out[18] = ulidAlphabet[(buf[11]&0xF8)>>3]
	out[19] = ulidAlphabet[((buf[11]&0x07)<<2)|((buf[12]&0xC0)>>6)]
	out[20] = ulidAlphabet[(buf[12]&0x3E)>>1]
	out[21] = ulidAlphabet[((buf[12]&0x01)<<4)|((buf[13]&0xF0)>>4)]
	out[22] = ulidAlphabet[((buf[13]&0x0F)<<1)|((buf[14]&0x80)>>7)]
	out[23] = ulidAlphabet[(buf[14]&0x7C)>>2]
	out[24] = ulidAlphabet[((buf[14]&0x03)<<3)|((buf[15]&0xE0)>>5)]
	out[25] = ulidAlphabet[buf[15]&0x1F]

	return string(out)
}
