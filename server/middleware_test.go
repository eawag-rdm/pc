package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
)

func TestExtractToken_Valid(t *testing.T) {
	handler := extractToken(func(w http.ResponseWriter, r *http.Request) {
		token := tokenFromContext(r)
		if token != "test-token-123" {
			t.Errorf("Expected token 'test-token-123', got '%s'", token)
		}
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest("POST", "/test", nil)
	req.Header.Set("Authorization", "Bearer test-token-123")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}
}

// A missing Authorization header is OPTIONAL: the handler is still invoked, with
// an empty token (public-package path).
func TestExtractToken_MissingHeader_PublicPath(t *testing.T) {
	called := false
	handler := extractToken(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if tokenFromContext(r) != "" {
			t.Error("Expected empty token on public path")
		}
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest("POST", "/test", nil)
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if !called {
		t.Error("Handler should be called on missing (optional) token")
	}
	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}
}

// A present-but-malformed Authorization header is rejected with invalid_request.
func TestExtractToken_MalformedHeader_InvalidRequest(t *testing.T) {
	cases := []string{"Basic test-token", "BearerNoSpace", "Bearer "}
	for _, h := range cases {
		t.Run(h, func(t *testing.T) {
			handler := extractToken(func(w http.ResponseWriter, r *http.Request) {
				t.Error("Handler should not be called for malformed auth")
			})

			req := httptest.NewRequest("POST", "/test", nil)
			req.Header.Set("Authorization", h)
			req = withRequestContext(req, "REQ-MALFORMED", config.DefaultServerContactMessage)
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)

			if rr.Code != http.StatusBadRequest {
				t.Errorf("Expected status 400, got %d", rr.Code)
			}
			var resp errorResponse
			if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if resp.Error.Code != codeInvalidRequest {
				t.Errorf("Expected code %q, got %q", codeInvalidRequest, resp.Error.Code)
			}
		})
	}
}

func TestExtractToken_CaseInsensitiveBearer(t *testing.T) {
	for _, prefix := range []string{"bearer", "BEARER"} {
		req := httptest.NewRequest("POST", "/test", nil)
		req.Header.Set("Authorization", prefix+" my-token")
		rr := httptest.NewRecorder()

		called := false
		extractToken(func(w http.ResponseWriter, r *http.Request) {
			called = true
			if tokenFromContext(r) != "my-token" {
				t.Errorf("Expected token 'my-token', got '%s'", tokenFromContext(r))
			}
			w.WriteHeader(http.StatusOK)
		}).ServeHTTP(rr, req)

		if !called {
			t.Errorf("handler must run for %q bearer (a short-circuit would hide the token assertion)", prefix)
		}
		if rr.Code != http.StatusOK {
			t.Errorf("Expected status 200 for %q bearer, got %d", prefix, rr.Code)
		}
	}
}

// TestRequestContext_GeneratesIDAndHeader verifies the middleware generates a
// request_id, exposes it via context, and echoes it in X-Request-Id.
func TestRequestContext_GeneratesIDAndHeader(t *testing.T) {
	handler := testHandler(&config.Config{Server: &config.ServerConfig{ContactMessage: "C"}}, discardLogger())

	var ctxID string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctxID = requestIDOf(r)
		if contactMessage(r) != "C" {
			t.Errorf("contact not propagated, got %q", contactMessage(r))
		}
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest("GET", "/health", nil)
	rr := httptest.NewRecorder()
	handler.requestContext(inner).ServeHTTP(rr, req)

	header := rr.Header().Get("X-Request-Id")
	if header == "" {
		t.Fatal("X-Request-Id header not set")
	}
	if header != ctxID {
		t.Errorf("header %q != context id %q", header, ctxID)
	}
	if len(header) != 26 {
		t.Errorf("expected 26-char ULID, got %d chars: %q", len(header), header)
	}
}

// TestAccessLog_NeverLogsToken asserts captured slog access output never
// contains the token value (secret hygiene).
func TestAccessLog_NeverLogsToken(t *testing.T) {
	const secret = "super-secret-ckan-token-XYZ"

	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&syncWriter{w: &buf, mu: &mu}, nil))

	handler := testHandler(&config.Config{Server: &config.ServerConfig{LogClientIP: true}}, logger)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Token is in the context, as it would be after extractToken.
		_ = tokenFromContext(r)
		// The handler writes the package_id through the holder accessLog
		// installed, exactly as analyze does.
		setPackageID(r, "some-package")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	req = req.WithContext(context.WithValue(req.Context(), ckanTokenKey, secret))
	req = withRequestContext(req, "REQ-LOG", config.DefaultServerContactMessage)

	rr := httptest.NewRecorder()
	handler.accessLog(inner).ServeHTTP(rr, req)

	mu.Lock()
	out := buf.String()
	mu.Unlock()

	if out == "" {
		t.Fatal("expected an access log record, got none")
	}
	if strings.Contains(out, secret) {
		t.Errorf("access log leaked the token: %s", out)
	}
	// Sanity: the access record carries the expected non-secret fields.
	for _, want := range []string{`"request_id":"REQ-LOG"`, `"package_id":"some-package"`, `"method":"POST"`, `"status":200`} {
		if !strings.Contains(out, want) {
			t.Errorf("access log missing %q; got %s", want, out)
		}
	}
}

// corsHandler builds a handler whose CORS allow-list contains origin.
func corsHandler(origin string) *handler {
	cfg := &config.Config{
		Server: &config.ServerConfig{AllowedOrigins: []string{origin}},
	}
	return testHandler(cfg, discardLogger())
}

// TestCORS_PreflightAllowedOrigin asserts an OPTIONS preflight from an allowed
// origin returns that origin, allows the Authorization header, and the GET/POST/
// OPTIONS methods, and short-circuits (the inner handler is NOT invoked).
func TestCORS_PreflightAllowedOrigin(t *testing.T) {
	const origin = "https://frontend.example.org"
	h := corsHandler(origin)

	called := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest("OPTIONS", "/api/v1/analyze", nil)
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "Authorization")
	rr := httptest.NewRecorder()

	h.cors(inner).ServeHTTP(rr, req)

	if called {
		t.Error("preflight must short-circuit; inner handler should not run")
	}
	if rr.Code != http.StatusNoContent {
		t.Errorf("expected 204 for preflight, got %d", rr.Code)
	}
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != origin {
		t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, origin)
	}
	if got := rr.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(got, "Authorization") {
		t.Errorf("Allow-Headers %q must include Authorization", got)
	}
	methods := rr.Header().Get("Access-Control-Allow-Methods")
	for _, m := range []string{"GET", "POST", "OPTIONS"} {
		if !strings.Contains(methods, m) {
			t.Errorf("Allow-Methods %q must include %s", methods, m)
		}
	}
	if got := rr.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Errorf("Allow-Credentials = %q, want true", got)
	}
}

// TestCORS_DisallowedOrigin asserts a request from an unlisted origin receives
// no allow-origin header (the browser then blocks the cross-origin read).
func TestCORS_DisallowedOrigin(t *testing.T) {
	h := corsHandler("https://frontend.example.org")

	req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	rr := httptest.NewRecorder()

	h.cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, req)

	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("unlisted origin must not get an allow-origin header, got %q", got)
	}
	// A non-preflight request still reaches the handler.
	if rr.Code != http.StatusOK {
		t.Errorf("non-preflight request should pass through, got %d", rr.Code)
	}
}

// TestCORS_ActualRequestAllowedOrigin pins that a real cross-origin request from an allowed
// origin carries the allow-origin and Vary: Origin headers and still reaches the inner handler.
func TestCORS_ActualRequestAllowedOrigin(t *testing.T) {
	const origin = "https://frontend.example.org"
	h := corsHandler(origin)

	for _, method := range []string{"GET", "POST"} {
		t.Run(method, func(t *testing.T) {
			called := false
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			})

			req := httptest.NewRequest(method, "/api/v1/analyze", nil)
			req.Header.Set("Origin", origin)
			rr := httptest.NewRecorder()

			h.cors(inner).ServeHTTP(rr, req)

			if !called {
				t.Errorf("%s: non-preflight request must reach the inner handler", method)
			}
			if rr.Code != http.StatusOK {
				t.Errorf("%s: expected 200 passthrough, got %d", method, rr.Code)
			}
			if got := rr.Header().Get("Access-Control-Allow-Origin"); got != origin {
				t.Errorf("%s: Access-Control-Allow-Origin = %q, want %q", method, got, origin)
			}
			vary := rr.Header().Values("Vary")
			if !containsString(vary, "Origin") {
				t.Errorf("%s: Vary must include Origin (cache-poisoning guard), got %v", method, vary)
			}
		})
	}
}

// containsString reports whether s is present in vs.
func containsString(vs []string, s string) bool {
	for _, v := range vs {
		if v == s {
			return true
		}
	}
	return false
}

// TestRecover_PanicBecomesInternalError asserts a panic in a downstream
// handler is turned into a clean internal_error envelope (500) by the
// recoverPanics middleware, and the process does not crash.
func TestRecover_PanicBecomesInternalError(t *testing.T) {
	h := testHandler(&config.Config{Server: &config.ServerConfig{}}, discardLogger())

	boom := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("kaboom")
	})

	// Real chain order: recoverPanics wraps requestContext (which generates the id),
	// matching production wiring in server.New.
	chain := h.recoverPanics(h.requestContext(boom))

	req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	rr := httptest.NewRecorder()

	chain.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 after recovered panic, got %d", rr.Code)
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeInternalError {
		t.Errorf("expected %q, got %q", codeInternalError, resp.Error.Code)
	}

	headerID := rr.Header().Get("X-Request-Id")
	if headerID == "" {
		t.Fatal("expected a non-empty X-Request-Id header")
	}
	if resp.Error.RequestID == "" {
		t.Error("internal_error envelope must carry a non-empty request_id")
	}
	if resp.Error.RequestID != headerID {
		t.Errorf("envelope request_id %q must equal X-Request-Id header %q", resp.Error.RequestID, headerID)
	}
	// internal_error cites the request_id in its message and must not leave the
	// reference blank.
	if !strings.Contains(resp.Error.Message, headerID) {
		t.Errorf("internal_error message must quote the request_id %q, got %q", headerID, resp.Error.Message)
	}
}

// TestDraining_RejectsNewRequests asserts that once BeginDraining is called,
// the Draining middleware rejects new requests with server_restarting (503)
// and the inner handler is not invoked.
func TestEnforceKnownRoutes_UnknownPath(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("inner handler must not be called for an unknown path")
	})

	req := httptest.NewRequest(http.MethodGet, "/nope", nil)
	req = withRequestContext(req, "REQ-404", config.DefaultServerContactMessage)
	rr := httptest.NewRecorder()
	enforceKnownRoutes(inner).ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rr.Code)
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeNotFound {
		t.Errorf("expected code %q, got %q", codeNotFound, resp.Error.Code)
	}
	if resp.Error.RequestID != "REQ-404" {
		t.Errorf("expected request_id in envelope, got %q", resp.Error.RequestID)
	}
}

// TestEnforceKnownRoutes_WrongMethod asserts a known path with an unsupported
// method yields the method_not_allowed envelope plus the RFC 9110 Allow header.
func TestEnforceKnownRoutes_WrongMethod(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("inner handler must not be called for a wrong method")
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/analyze", nil)
	req = withRequestContext(req, "REQ-405", config.DefaultServerContactMessage)
	rr := httptest.NewRecorder()
	enforceKnownRoutes(inner).ServeHTTP(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rr.Code)
	}
	if allow := rr.Header().Get("Allow"); allow != "POST" {
		t.Errorf("expected Allow: POST, got %q", allow)
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeMethodNotAllowed {
		t.Errorf("expected code %q, got %q", codeMethodNotAllowed, resp.Error.Code)
	}
}

func TestDraining_RejectsNewRequests(t *testing.T) {
	h := testHandler(&config.Config{Server: &config.ServerConfig{}}, discardLogger())

	called := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	guarded := h.rejectWhileDraining(inner)

	// Before draining: request passes through.
	req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	req = withRequestContext(req, "REQ-OK", config.DefaultServerContactMessage)
	rr := httptest.NewRecorder()
	guarded.ServeHTTP(rr, req)
	if !called || rr.Code != http.StatusOK {
		t.Fatalf("pre-drain request should pass: called=%v code=%d", called, rr.Code)
	}

	// After BeginDraining: rejected with server_restarting.
	h.beginDraining()
	called = false
	req = httptest.NewRequest("POST", "/api/v1/analyze", nil)
	req = withRequestContext(req, "REQ-DRAIN", config.DefaultServerContactMessage)
	rr = httptest.NewRecorder()
	guarded.ServeHTTP(rr, req)

	if called {
		t.Error("draining must not invoke the inner handler")
	}
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 while draining, got %d", rr.Code)
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeServerRestarting {
		t.Errorf("expected %q, got %q", codeServerRestarting, resp.Error.Code)
	}
}

// TestAccessLog_SkipsSuccessfulProbes asserts successful /health and /ready
// hits emit no access record (probe noise), while failing probes and normal
// routes are still logged.
func TestAccessLog_SkipsSuccessfulProbes(t *testing.T) {
	cases := []struct {
		name    string
		path    string
		status  int
		wantLog bool
	}{
		{"health 200 skipped", "/health", http.StatusOK, false},
		{"ready 200 skipped", "/ready", http.StatusOK, false},
		{"ready 503 logged", "/ready", http.StatusServiceUnavailable, true},
		{"health 503 logged", "/health", http.StatusServiceUnavailable, true},
		{"analyze 200 logged", "/api/v1/analyze", http.StatusOK, true},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			var mu sync.Mutex
			logger := slog.New(slog.NewJSONHandler(&syncWriter{w: &buf, mu: &mu}, nil))
			handler := testHandler(&config.Config{Server: &config.ServerConfig{}}, logger)

			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
			})

			req := httptest.NewRequest("GET", tt.path, nil)
			req = withRequestContext(req, "REQ-PROBE", config.DefaultServerContactMessage)
			rr := httptest.NewRecorder()
			handler.accessLog(inner).ServeHTTP(rr, req)

			mu.Lock()
			out := buf.String()
			mu.Unlock()

			if tt.wantLog && !strings.Contains(out, `"msg":"access"`) {
				t.Errorf("expected an access record, got: %q", out)
			}
			if !tt.wantLog && strings.Contains(out, `"msg":"access"`) {
				t.Errorf("expected no access record, got: %q", out)
			}
		})
	}
}

// TestAccessLog_RealIP pins that the X-Real-IP header is logged trimmed and length-capped, only
// when present and non-blank, and only under the same logClientIP gate as client_ip.
func TestAccessLog_RealIP(t *testing.T) {
	// Exactly 45 bytes, the cap the middleware applies, so a longer header must
	// be recorded as this prefix alone.
	const longestIPv6 = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"

	cases := []struct {
		name        string
		logClientIP bool
		header      string
		wantRealIP  string // "" = the attribute must be absent
	}{
		{"header trimmed", true, "  203.0.113.7  ", "203.0.113.7"},
		{"blank header, no attribute", true, "  \t ", ""},
		{"no header, no attribute", true, "", ""},
		{"over-long header truncated", true, longestIPv6 + ":and-more-attacker-bytes", longestIPv6},
		{"privacy gate closed", false, "203.0.113.7", ""},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			var mu sync.Mutex
			logger := slog.New(slog.NewJSONHandler(&syncWriter{w: &buf, mu: &mu}, nil))
			cfg := &config.Config{Server: &config.ServerConfig{LogClientIP: tt.logClientIP}}
			handler := testHandler(cfg, logger)

			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})

			req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
			if tt.header != "" {
				req.Header.Set("X-Real-IP", tt.header)
			}
			req = withRequestContext(req, "REQ-REALIP", config.DefaultServerContactMessage)
			handler.accessLog(inner).ServeHTTP(httptest.NewRecorder(), req)

			mu.Lock()
			out := buf.Bytes()
			mu.Unlock()

			var rec map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(out), &rec); err != nil {
				t.Fatalf("access record is not JSON: %v (%s)", err, out)
			}
			realIP, hasRealIP := rec["real_ip"]
			if tt.wantRealIP == "" {
				if hasRealIP {
					t.Errorf("real_ip must be absent, got %v", realIP)
				}
			} else if realIP != tt.wantRealIP {
				t.Errorf("real_ip = %v, want %q", realIP, tt.wantRealIP)
			}
			if _, hasClientIP := rec["client_ip"]; hasClientIP != tt.logClientIP {
				t.Errorf("client_ip present = %v, want %v", hasClientIP, tt.logClientIP)
			}
		})
	}
}

// allowlistHandler builds a handler whose allow-list holds the given CIDRs, wiring proxy trust into
// the limiter as in production, so rows that send a header run against live header trust.
func allowlistHandler(t *testing.T, srv *config.ServerConfig, cidrs ...string) *handler {
	t.Helper()
	srv.AllowedClients = cidrs
	return testHandler(&config.Config{Server: srv}, discardLogger())
}

// TestEnforceClientAllowlist_PeerAddress asserts which client the gate
// admits.
func TestEnforceClientAllowlist_PeerAddress(t *testing.T) {
	const allowedV4 = "192.0.2.0/24"

	tests := []struct {
		name        string
		proxies     []string
		allowed     []string
		remoteAddr  string
		realIP      string
		wantAllowed bool
	}{
		{name: "listed peer", allowed: []string{allowedV4}, remoteAddr: "192.0.2.9:1111", wantAllowed: true},
		{name: "unlisted peer", allowed: []string{allowedV4}, remoteAddr: "198.51.100.9:1111"},
		// An empty list matches nobody, which is why server.New installs the gate
		// only when the list is non-empty.
		{name: "empty list denies", allowed: nil, remoteAddr: "192.0.2.9:1111"},
		{name: "listed IPv6 peer", allowed: []string{"2001:db8::/32"}, remoteAddr: "[2001:db8::5]:1111", wantAllowed: true},
		// A /128 entry admits exactly that host: an implementation matching on the
		// limiter's /64-masked key would let the whole subnet in.
		{name: "IPv6 host entry excludes its neighbour", allowed: []string{"2001:db8::/128"}, remoteAddr: "[2001:db8::1]:1111"},
		// The peer is a fully trusted proxy and its header names a listed address,
		// which the limiter would key on - the gate still matches the proxy itself
		// and denies.
		{
			name: "trusted proxy, header inside the list", proxies: []string{"127.0.0.1/32"},
			allowed: []string{allowedV4}, remoteAddr: "127.0.0.1:1111", realIP: "192.0.2.9",
		},
		// The header has no effect from an untrusted peer either.
		{
			name: "untrusted peer, spoofed header inside the list", proxies: []string{"127.0.0.1/32"},
			allowed: []string{allowedV4}, remoteAddr: "198.51.100.9:1111", realIP: "192.0.2.9",
		},
		// The header cannot deny a listed peer either: it is not consulted at all.
		{
			name: "listed peer, header naming an unlisted address", proxies: []string{"192.0.2.0/24"},
			allowed: []string{allowedV4}, remoteAddr: "192.0.2.9:1111", realIP: "198.51.100.9", wantAllowed: true,
		},
		// The families are disjoint after unmapping: an IPv4-only list admits no
		// IPv6 client, however wide its prefixes are.
		{name: "IPv6 peer against an IPv4-only list", allowed: []string{allowedV4, "0.0.0.0/0"}, remoteAddr: "[2001:db8::5]:1111"},
		// Listing the proxy admits it, and with it every client connecting through
		// it: behind a reverse proxy the list controls which HOSTS may reach the
		// endpoint.
		{
			name: "trusted and listed proxy without header", proxies: []string{"127.0.0.1/32"},
			allowed: []string{"127.0.0.1/32"}, remoteAddr: "127.0.0.1:1111", wantAllowed: true,
		},
		// The zone makes the peer address unparseable, so the gate fails closed -
		// even against a list that admits every parseable address of both families.
		{name: "unparseable zoned peer", allowed: []string{"::/0", "0.0.0.0/0"}, remoteAddr: "[fe80::1%eth0]:1111"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := &config.ServerConfig{
				TrustedProxies:     tt.proxies,
				MaxTrackedRateKeys: 100,
			}
			h := allowlistHandler(t, srv, tt.allowed...)

			called := false
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			})

			req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
			req.RemoteAddr = tt.remoteAddr
			if tt.realIP != "" {
				req.Header.Set("X-Real-IP", tt.realIP)
			}
			req = withRequestContext(req, "REQ-ALLOWLIST", config.DefaultServerContactMessage)
			rr := httptest.NewRecorder()
			h.enforceClientAllowlist(inner).ServeHTTP(rr, req)

			if called != tt.wantAllowed {
				t.Errorf("inner handler called = %v, want %v", called, tt.wantAllowed)
			}
			wantStatus := http.StatusForbidden
			if tt.wantAllowed {
				wantStatus = http.StatusOK
			}
			if rr.Code != wantStatus {
				t.Errorf("status = %d, want %d", rr.Code, wantStatus)
			}
		})
	}

	// The gate does not depend on the rate limiter (server.New no longer refuses
	// that combination): a handler assembled without one must still admit the
	// listed peer and deny the unlisted one.
	t.Run("nil limiter", func(t *testing.T) {
		h := allowlistHandler(t, &config.ServerConfig{MaxTrackedRateKeys: 100}, allowedV4)
		h.limiter = nil

		do := func(remoteAddr string) (bool, int) {
			called := false
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			})
			req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
			req.RemoteAddr = remoteAddr
			req = withRequestContext(req, "REQ-NOLIMITER", config.DefaultServerContactMessage)
			rr := httptest.NewRecorder()
			h.enforceClientAllowlist(inner).ServeHTTP(rr, req)
			return called, rr.Code
		}

		if called, code := do("192.0.2.9:1111"); !called || code != http.StatusOK {
			t.Errorf("listed peer without a limiter: called = %v, status = %d, want true and 200", called, code)
		}
		if called, code := do("198.51.100.9:1111"); called || code != http.StatusForbidden {
			t.Errorf("unlisted peer without a limiter: called = %v, status = %d, want false and 403", called, code)
		}
	})
}

// TestRecover_PanicFiresExactlyOneAlert pins that a panic recovered by recoverPanics fires
// exactly one internal_error alert: a second direct Notify would double-send.
func TestRecover_PanicFiresExactlyOneAlert(t *testing.T) {
	a, got := newRecordingAlerter(t, nil)

	h := &handler{logger: discardLogger(), contactMsg: config.DefaultServerContactMessage, alerter: a}

	boom := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("kaboom")
	})
	// Production chain order: recoverPanics wraps requestContext (which generates the id
	// and also stashes the alerter for the non-panic path).
	chain := h.recoverPanics(h.requestContext(boom))

	req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	rr := httptest.NewRecorder()
	chain.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 after recovered panic, got %d", rr.Code)
	}
	expectOneAlert(t, a, got, codeInternalError)
}

// TestAccessLog_RecordsPackageID wraps the REAL analyze handler with
// accessLog (as the server does) and asserts the emitted access record
// carries a non-empty package_id.
func TestAccessLog_RecordsPackageID(t *testing.T) {
	ckan := fakeCKAN(t, nil, nil)
	defer ckan.Close()

	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&syncWriter{w: &buf, mu: &mu}, nil))
	handler := testHandler(ckanPCConfig(ckan.URL), logger)

	body := bytes.NewBufferString(`{"package_id": "log-me-pkg"}`)
	req := httptest.NewRequest("POST", "/api/v1/analyze", body)
	req = withRequestContext(req, "REQ-ACCESSLOG", config.DefaultServerContactMessage)
	req = req.WithContext(context.WithValue(req.Context(), ckanTokenKey, "tok"))

	rr := httptest.NewRecorder()
	// accessLog wraps the real handler - exactly the production layering.
	handler.accessLog(http.HandlerFunc(handler.analyze)).ServeHTTP(rr, req)

	mu.Lock()
	out := buf.String()
	mu.Unlock()

	if out == "" {
		t.Fatal("expected an access log record, got none")
	}
	if !strings.Contains(out, `"package_id":"log-me-pkg"`) {
		t.Errorf("access record missing non-empty package_id; got %s", out)
	}
}

// TestConcurrency_ServiceBusyNoQueueing exercises the single serialization
// gate (concurrency = 1) and its bounded busy-wait:
func TestConcurrency_ServiceBusyNoQueueing(t *testing.T) {
	// Sub-case (a): the waiter proceeds once the holder releases within the
	// busy-wait grace period.
	t.Run("ProceedsIfSlotFreesWithinGrace", func(t *testing.T) {
		srv := &config.ServerConfig{MaxTrackedRateKeys: 100}
		h, _, _ := rateTestHandler(t, srv)
		h.analysisBusyWait = time.Second // generous grace for the holder to finish

		release := make(chan struct{})
		entered := make(chan struct{}, 1)
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-release // hold the single slot until the test releases it
			w.WriteHeader(http.StatusOK)
		})
		mw := inAnalysisSlot(h, inner)

		// Occupy the single slot with a blocked holder.
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := withRequestContext(httptest.NewRequest("POST", "/api/v1/analyze", nil), "REQ-HOLD", config.DefaultServerContactMessage)
			mw.ServeHTTP(httptest.NewRecorder(), req)
		}()
		<-entered // holder is inside the handler, owns the slot

		// A second request arrives while busy; it must WAIT, not reject.
		rr := httptest.NewRecorder()
		waiterDone := make(chan struct{})
		go func() {
			req := withRequestContext(httptest.NewRequest("POST", "/api/v1/analyze", nil), "REQ-WAIT", config.DefaultServerContactMessage)
			mw.ServeHTTP(rr, req)
			close(waiterDone)
		}()

		// Prove the waiter is genuinely blocked in the gate before freeing the
		// slot.
		select {
		case <-waiterDone:
			t.Fatal("waiter returned before the slot was freed (it must WAIT in the gate, not reject)")
		case <-time.After(50 * time.Millisecond):
		}

		// Free the slot well within the busy-wait window; the waiter should now
		// acquire it and run the inner handler to a 200.
		close(release)
		select {
		case <-waiterDone:
		case <-time.After(2 * time.Second):
			t.Fatal("waiter never completed after the slot freed")
		}
		if rr.Code != http.StatusOK {
			t.Errorf("waiter status = %d, want 200 (should proceed once slot freed)", rr.Code)
		}
		wg.Wait()
	})

	// Sub-case (b): the waiter is still blocked after the busy-wait window and
	// must get the busy response. The status and code are asserted
	// UNCONDITIONALLY (not gated behind a successful decode).
	t.Run("RejectsAfterGraceWithBusyEnvelope", func(t *testing.T) {
		srv := &config.ServerConfig{MaxTrackedRateKeys: 100}
		h, _, _ := rateTestHandler(t, srv)
		h.analysisBusyWait = 50 * time.Millisecond // short grace so the test is fast

		release := make(chan struct{})
		entered := make(chan struct{}, 1)
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-release // hold the single slot past the busy-wait window
			w.WriteHeader(http.StatusOK)
		})
		mw := inAnalysisSlot(h, inner)

		// Occupy the single slot and keep it occupied past the grace period.
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := withRequestContext(httptest.NewRequest("POST", "/api/v1/analyze", nil), "REQ-HOLD", config.DefaultServerContactMessage)
			mw.ServeHTTP(httptest.NewRecorder(), req)
		}()
		<-entered

		// The second request waits out the busy-wait window and is rejected.
		req := withRequestContext(httptest.NewRequest("POST", "/api/v1/analyze", nil), "REQ-BUSY", config.DefaultServerContactMessage)
		rr := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			mw.ServeHTTP(rr, req)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			close(release)
			wg.Wait()
			t.Fatal("busy request never returned (gate did not time out)")
		}

		// Assert the busy response UNCONDITIONALLY.
		if rr.Code != http.StatusServiceUnavailable {
			t.Errorf("busy request: status %d, want 503", rr.Code)
		}
		if ra := rr.Header().Get("Retry-After"); ra == "" {
			t.Error("busy request: missing Retry-After header on 503")
		}
		var resp errorResponse
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatalf("decode busy envelope: %v", err)
		}
		if resp.Error.Code != codeServiceBusy {
			t.Errorf("code = %q, want %q", resp.Error.Code, codeServiceBusy)
		}

		// Release the holder.
		close(release)
		wg.Wait()
	})
}
