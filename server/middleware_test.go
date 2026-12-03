package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
)

func TestExtractToken(t *testing.T) {
	tests := []struct {
		header    string
		wantToken string
		wantCode  string // "" = the handler runs
	}{
		{"Bearer test-token-123", "test-token-123", ""},
		{"", "", ""},
		{"bearer my-token", "my-token", ""},
		{"BEARER my-token", "my-token", ""},
		{"Basic test-token", "", codeInvalidRequest},
		{"BearerNoSpace", "", codeInvalidRequest},
		{"Bearer ", "", codeInvalidRequest},
	}
	for _, tt := range tests {
		t.Run(tt.header, func(t *testing.T) {
			called, token := false, ""
			handler := extractToken(func(w http.ResponseWriter, r *http.Request) {
				called, token = true, tokenFromContext(r)
			})
			req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			rr := httptest.NewRecorder()
			handler(rr, withRequestContext(req, "REQ-TOKEN", config.DefaultServerContactMessage))

			if tt.wantCode == "" {
				if !called || token != tt.wantToken {
					t.Errorf("handler called = %v with token %q, want true and %q", called, token, tt.wantToken)
				}
				return
			}
			if called {
				t.Error("the handler must not run for a malformed Authorization header")
			}
			if code := decodeEnvelope(t, rr).Error.Code; rr.Code != http.StatusBadRequest || code != tt.wantCode {
				t.Errorf("status %d, code %q; want 400 %q", rr.Code, code, tt.wantCode)
			}
		})
	}
}

func TestCORS(t *testing.T) {
	const allowed = "https://frontend.example.org"
	h := testHandler(&config.Config{Server: &config.ServerConfig{AllowedOrigins: []string{allowed}}}, discardLogger())

	for _, tt := range []struct {
		method, origin string
		wantStatus     int
	}{
		{"OPTIONS", allowed, http.StatusNoContent},
		{"POST", allowed, http.StatusOK},
		{"POST", "https://evil.example.com", http.StatusOK},
	} {
		t.Run(tt.method+" "+tt.origin, func(t *testing.T) {
			called := false
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true })
			req := httptest.NewRequest(tt.method, "/api/v1/analyze", nil)
			req.Header.Set("Origin", tt.origin)
			rr := httptest.NewRecorder()
			h.cors(inner).ServeHTTP(rr, req)

			if rr.Code != tt.wantStatus || called != (tt.method != "OPTIONS") {
				t.Errorf("status %d, route ran = %v; want %d and %v", rr.Code, called, tt.wantStatus, tt.method != "OPTIONS")
			}
			if vary := rr.Header().Values("Vary"); !strings.Contains(strings.Join(vary, ","), "Origin") {
				t.Errorf("Vary must include Origin (cache-poisoning guard), got %v", vary)
			}
			got := rr.Header()
			if tt.origin != allowed {
				if o := got.Get("Access-Control-Allow-Origin"); o != "" {
					t.Errorf("unlisted origin must not get an allow-origin header, got %q", o)
				}
				return
			}
			if got.Get("Access-Control-Allow-Origin") != allowed || got.Get("Access-Control-Allow-Credentials") != "true" ||
				!strings.Contains(got.Get("Access-Control-Allow-Headers"), "Authorization") {
				t.Errorf("allow headers = %v, want the origin, credentials and Authorization", got)
			}
			for _, m := range []string{"GET", "POST", "OPTIONS"} {
				if !strings.Contains(got.Get("Access-Control-Allow-Methods"), m) {
					t.Errorf("Allow-Methods %q must include %s", got.Get("Access-Control-Allow-Methods"), m)
				}
			}
		})
	}
}

func TestRecoverPanics(t *testing.T) {
	a, got := newRecordingAlerter(t, nil)
	h := testHandler(&config.Config{Server: &config.ServerConfig{}}, discardLogger())
	h.alerter = a
	boom := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("kaboom") })

	rr := httptest.NewRecorder()
	h.recoverPanics(h.requestContext(boom)).ServeHTTP(rr, httptest.NewRequest("POST", "/api/v1/analyze", nil))

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 after recovered panic, got %d", rr.Code)
	}
	resp := decodeEnvelope(t, rr).Error
	id := rr.Header().Get("X-Request-Id")
	if resp.Code != codeInternalError || id == "" || resp.RequestID != id || !strings.Contains(resp.Message, id) {
		t.Errorf("envelope %+v, X-Request-Id %q; want %q citing the request id", resp, id, codeInternalError)
	}
	expectOneAlert(t, a, got, codeInternalError)
}

func TestAccessLog_SkipsSuccessfulProbes(t *testing.T) {
	cases := []struct {
		path    string
		status  int
		wantLog bool
	}{
		{"/health", http.StatusOK, false},
		{"/ready", http.StatusOK, false},
		{"/ready", http.StatusServiceUnavailable, true},
		{"/api/v1/analyze", http.StatusOK, true},
	}
	for _, tt := range cases {
		logger, logged := captureLogger()
		handler := testHandler(&config.Config{Server: &config.ServerConfig{}}, logger)
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tt.status) })
		req := withRequestContext(httptest.NewRequest("GET", tt.path, nil), "REQ-PROBE", config.DefaultServerContactMessage)
		handler.accessLog(inner).ServeHTTP(httptest.NewRecorder(), req)

		if got := strings.Contains(logged(), `"msg":"access"`); got != tt.wantLog {
			t.Errorf("%s %d: access record = %v, want %v (log %q)", tt.path, tt.status, got, tt.wantLog, logged())
		}
	}
}

func TestAccessLog_RealIP(t *testing.T) {
	cases := []struct {
		name        string
		logClientIP bool
		header      string
		wantRealIP  string // "" = the attribute must be absent
	}{
		{"header trimmed", true, "  203.0.113.7  ", "203.0.113.7"},
		{"no header, no attribute", true, "", ""},
		{"privacy gate closed", false, "203.0.113.7", ""},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			logger, logged := captureLogger()
			handler := testHandler(&config.Config{Server: &config.ServerConfig{LogClientIP: tt.logClientIP}}, logger)
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
			req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
			if tt.header != "" {
				req.Header.Set("X-Real-IP", tt.header)
			}
			handler.accessLog(inner).ServeHTTP(httptest.NewRecorder(), withRequestContext(req, "REQ-REALIP", config.DefaultServerContactMessage))

			var rec map[string]any
			if err := json.Unmarshal(bytes.TrimSpace([]byte(logged())), &rec); err != nil {
				t.Fatalf("access record is not JSON: %v (%s)", err, logged())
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

func TestEnforceClientAllowlist_PeerAddress(t *testing.T) {
	const allowedV4 = "192.0.2.0/24"
	tests := []struct {
		name        string
		allowed     []string
		remoteAddr  string
		realIP      string
		wantAllowed bool
	}{
		{name: "listed peer", allowed: []string{allowedV4}, remoteAddr: "192.0.2.9:1111", wantAllowed: true},
		{name: "unlisted peer", allowed: []string{allowedV4}, remoteAddr: "198.51.100.9:1111"},
		{name: "listed IPv6 peer", allowed: []string{"2001:db8::/32"}, remoteAddr: "[2001:db8::5]:1111", wantAllowed: true},
		{name: "IPv6 host entry excludes its neighbour", allowed: []string{"2001:db8::/128"}, remoteAddr: "[2001:db8::1]:1111"},
		{name: "trusted proxy, header inside the list", allowed: []string{allowedV4}, remoteAddr: "127.0.0.1:1111", realIP: "192.0.2.9"},
		{name: "IPv6 peer against an IPv4-only list", allowed: []string{allowedV4, "0.0.0.0/0"}, remoteAddr: "[2001:db8::5]:1111"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := &config.ServerConfig{TrustedProxies: []string{"127.0.0.1/32"}, AllowedClients: tt.allowed, MaxTrackedRateKeys: 100}
			h := testHandler(&config.Config{Server: srv}, discardLogger())
			called := false
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true })
			req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
			req.RemoteAddr = tt.remoteAddr
			if tt.realIP != "" {
				req.Header.Set("X-Real-IP", tt.realIP)
			}
			rr := httptest.NewRecorder()
			h.enforceClientAllowlist(inner).ServeHTTP(rr, withRequestContext(req, "REQ-ALLOWLIST", config.DefaultServerContactMessage))

			wantStatus := http.StatusForbidden
			if tt.wantAllowed {
				wantStatus = http.StatusOK
			}
			if called != tt.wantAllowed || rr.Code != wantStatus {
				t.Errorf("inner handler called = %v, status %d; want %v, %d", called, rr.Code, tt.wantAllowed, wantStatus)
			}
		})
	}
}

func TestAccessLog_RecordsPackageID(t *testing.T) {
	const secret = "super-secret-ckan-token-XYZ"
	ckan := fakeCKAN(t, nil, nil)
	defer ckan.Close()
	logger, logged := captureLogger()
	handler := testHandler(ckanPCConfig(ckan.URL), logger)

	req := newAnalyzeRequest("log-me-pkg", secret)
	req.Header.Set("Authorization", "Bearer "+secret)
	handler.accessLog(http.HandlerFunc(handler.analyze)).ServeHTTP(httptest.NewRecorder(), req)

	for _, want := range []string{`"msg":"access","request_id":"REQ-log-me-pkg","method":"POST"`, `"package_id":"log-me-pkg","status":200`} {
		if !strings.Contains(logged(), want) {
			t.Errorf("access record missing %s; got %s", want, logged())
		}
	}
	if strings.Contains(logged(), secret) {
		t.Errorf("the log leaked the token: %s", logged())
	}
}
