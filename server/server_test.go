package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/outputtest"
	"github.com/eawag-rdm/pc/testkit"
)

// testChecksTOML is a small, well-typed check configuration on the [[rule]]
// surface; boot validation is checks.Compile, which binds every rule's
// parameters at server.New.
const testChecksTOML = "" +
	"[[rule]]\n" +
	"name  = \"IsFreeOfKeywords\"\n" +
	"check = \"IsFreeOfKeywords\"\n" +
	"params = [{keywords = [\"password\"], info = \"Sensitive keyword found:\"}]\n" +
	"[[rule]]\n" +
	"name  = \"IsValidName\"\n" +
	"check = \"IsValidName\"\n" +
	"params = [{disallowed_names = [\".DS_Store\"]}]\n" +
	"[[rule]]\n" +
	"name  = \"HasReadme\"\n" +
	"check = \"HasReadme\"\n" +
	"params = [{readme_names = [\"readme.md\", \"readme.txt\"]}]\n"

// deadCKAN is a CKAN URL nothing answers, for tests that never reach CKAN.
const deadCKAN = "http://127.0.0.1:1"

// serverConfig writes a pc.toml of serverLines in its [server] section, then
// rules, then a CKAN collector at ckanURL over a fresh storage directory, and
// returns it loaded, to serve on 127.0.0.1:0, with its path.
func serverConfig(t *testing.T, serverLines, rules, ckanURL string) (*config.Config, string) {
	t.Helper()
	return loadConfig(t, testkit.WriteFile(t, filepath.Join(t.TempDir(), "pc.toml"), []byte("[server]\n"+serverLines+"\n"+rules+
		"[collector.CkanCollector]\n"+
		"attrs = {url = \""+ckanURL+"\", token = \"\", verify = false, ckan_storage_path = \""+t.TempDir()+"\"}\n")))
}

// loadConfig loads the pc.toml at path, to serve on 127.0.0.1:0, and returns
// it with its path.
func loadConfig(t *testing.T, path string) (*config.Config, string) {
	t.Helper()
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.ListenAddress = "127.0.0.1:0"
	return cfg, path
}

// waitListening blocks until addr accepts a TCP connection, giving tests a
// deterministic "the server is serving" signal instead of a fixed sleep that is
// CI-flaky (too short races the accept loop, too long wastes wall-clock).
func waitListening(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not start listening on %s within deadline: %v", addr, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestNew_RejectsInvalidFilterPattern pins the boot gate: a rule's include or exclude pattern
// that does not compile refuses startup, instead of failing every /analyze request.
func TestNew_RejectsInvalidFilterPattern(t *testing.T) {
	srv, err := New(serverConfig(t, "", testChecksTOML+"[[rule]]\nname    = \"HasOnlyASCII\"\ncheck   = \"HasOnlyASCII\"\ninclude = [\"(\"]\n", deadCKAN))
	if err == nil {
		t.Fatal("New accepted a config whose filter pattern does not compile")
	}
	if srv != nil {
		t.Error("New must not return a server when the config is invalid")
	}
	if !strings.Contains(err.Error(), "HasOnlyASCII") {
		t.Errorf("error must name the offending rule: %v", err)
	}
}

// TestNew_ScrubsConfigToken pins that the server blanks the CLI-only TOML collector token at boot,
// so no path can authenticate a CKAN call with the operator's token.
func TestNew_ScrubsConfigToken(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/pc.toml"
	contents := testChecksTOML +
		"[collector.CkanCollector]\n" +
		"attrs = {url = \"http://127.0.0.1:1\", token = \"toml-secret\", verify = false, ckan_storage_path = \"" + dir + "\"}\n"
	testkit.WriteFile(t, path, []byte(contents))

	srv, err := New(loadConfig(t, path))
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if got := srv.pcConfig.CKAN.Token; got != "" {
		t.Errorf("config token survived boot as %q; the server must blank it", got)
	}
}

// TestNew_MissingCKANAttr_FailsAtBoot pins that an incomplete [collector.CkanCollector] section
// makes server.New fail at startup, not as a per-request internal_error.
func TestNew_MissingCKANAttr_FailsAtBoot(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/pc.toml"
	// A CkanCollector with url + token + verify but NO ckan_storage_path:
	// previously this booted and only failed when /analyze called the collector.
	contents := "" +
		"[collector.CkanCollector]\n" +
		"attrs = {url = \"http://127.0.0.1:1\", token = \"\", verify = false}\n"
	testkit.WriteFile(t, path, []byte(contents))

	_, err := New(loadConfig(t, path))
	if err == nil {
		t.Fatal("expected New to fail at boot for missing CkanCollector attrs")
	}
	if !strings.Contains(err.Error(), "ckan_storage_path") {
		t.Errorf("startup error should name the missing attr, got: %v", err)
	}
}

// TestNew_BadCheckParams_FailsAtBoot asserts that a wrong-typed check
// parameter makes server.New fail at startup with a clear error - instead of
// booting and misbehaving on the first /analyze.
func TestNew_BadCheckParams_FailsAtBoot(t *testing.T) {
	// Valid CkanCollector, one [[rule]] with a wrong-typed parameter.
	badRule := "[[rule]]\nname  = \"credentials\"\ncheck = \"IsFreeOfKeywords\"\n  [rule.params]\n  keywords = \"password\"\n  info     = \"found\"\n"
	_, err := New(serverConfig(t, "", badRule, deadCKAN))
	if err == nil {
		t.Fatal("expected New to fail at boot for a wrong-typed rule parameter")
	}
	if !strings.Contains(err.Error(), "keywords") {
		t.Errorf("startup error should name the bad parameter, got: %v", err)
	}
}

// TestNew_ResultCacheEnabled_ClearsEntriesAtBoot asserts the success path of the
// same contract: with a healthy cache dir, New wires the cache into the handler
// and the (cleared) entries subdir exists before the first request.
func TestNew_ResultCacheEnabled_ClearsEntriesAtBoot(t *testing.T) {
	cacheDir := t.TempDir()
	srv, err := New(serverConfig(t, `resultCacheDir = "`+cacheDir+`"`, testChecksTOML, deadCKAN))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if srv.handler.cache == nil {
		t.Fatal("a configured resultCacheDir must leave the handler with a cache")
	}
	entriesDir := filepath.Join(cacheDir, entriesDirName)
	if fi, statErr := os.Stat(entriesDir); statErr != nil || !fi.IsDir() {
		t.Fatalf("%s must exist after boot (err=%v)", entriesDir, statErr)
	}
	if srv.handler.cache.dir != entriesDir {
		t.Errorf("cache dir = %q, want %q", srv.handler.cache.dir, entriesDir)
	}
}

// TestNew_ResultCacheWipeFailure_FailsAtBoot pins that a cache whose entries subdir cannot be
// cleared makes New refuse to build the server, not boot on entries of unknown provenance.
func TestNew_ResultCacheWipeFailure_FailsAtBoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	cacheDir := t.TempDir()
	cfg, path := serverConfig(t, `resultCacheDir = "`+cacheDir+`"`, testChecksTOML, deadCKAN)
	// r-x: the entries subdir cannot be created (nor removed once it exists).
	if err := os.Chmod(cacheDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(cacheDir, 0o700) })

	_, err := New(cfg, path)
	if err == nil {
		t.Fatal("expected New to fail at boot when the result cache cannot be cleared")
	}
	if !strings.Contains(err.Error(), cacheDir) {
		t.Errorf("startup error should name the cache directory, got: %v", err)
	}
	if !strings.HasPrefix(err.Error(), "result cache startup: ") {
		t.Errorf("startup error should carry New's category prefix, got: %v", err)
	}
}

// TestNew_BadAllowedClientsCIDR_FailsAtBoot pins that a bad allowedClients entry is a startup
// failure naming the entry, not silently dropped, since a dropped entry changes who reaches /analyze.
func TestNew_BadAllowedClientsCIDR_FailsAtBoot(t *testing.T) {
	srv, err := New(serverConfig(t, `allowedClients = ["192.0.2.0/24", "10.0.0.1"]`, testChecksTOML, deadCKAN))
	if err == nil {
		t.Fatal("expected New to fail at boot for a non-CIDR allowedClients entry")
	}
	if srv != nil {
		t.Error("New must not return a server when the config is invalid")
	}
	if !strings.Contains(err.Error(), "10.0.0.1") {
		t.Errorf("startup error should name the offending entry, got: %v", err)
	}
}

// TestNew_BadTrustedProxiesCIDR_FailsAtBoot asserts trustedProxies runs the
// same strict boot parse as allowedClients: an entry with host bits set
// stops the start naming both readings.
func TestNew_BadTrustedProxiesCIDR_FailsAtBoot(t *testing.T) {
	srv, err := New(serverConfig(t, `trustedProxies = ["127.0.0.1/32", "192.0.2.7/24"]`, testChecksTOML, deadCKAN))
	if err == nil {
		t.Fatal("expected New to fail at boot for a trustedProxies entry with host bits")
	}
	if srv != nil {
		t.Error("New must not return a server when the config is invalid")
	}
	const want = `trustedProxies entry "192.0.2.7/24" has host bits set: write "192.0.2.0/24" for the network, or "192.0.2.7/32" for the single host`
	if !strings.Contains(err.Error(), want) {
		t.Errorf("startup error should name the key and both readings of the entry, got: %v", err)
	}
}

// TestNew_TrustedProxies_ReachTheLimiter asserts the parsed prefixes are
// wired into the limiter New builds.
func TestNew_TrustedProxies_ReachTheLimiter(t *testing.T) {
	srv, err := New(serverConfig(t, `trustedProxies = ["127.0.0.1/32"]`, testChecksTOML, deadCKAN))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("X-Real-IP", "203.0.113.7")
	if got := srv.handler.limiter.clientIPKey(req); got != "203.0.113.7" {
		t.Errorf("key from the trusted proxy = %q, want the X-Real-IP client 203.0.113.7", got)
	}
}

// TestNew_ClientAllowlist_GatesAnalyzeAheadOfTheLimiter pins that the client gate is the outermost
// analyze middleware: a denied client gets 403 and never reaches the limiter. /health and /ready are not gated.
func TestNew_ClientAllowlist_GatesAnalyzeAheadOfTheLimiter(t *testing.T) {
	srv, err := New(serverConfig(t, `allowedClients = ["192.0.2.0/24"]`, testChecksTOML, deadCKAN))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	const unlisted = "198.51.100.9:1111"
	do := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(`{"package_id":"some-package"}`))
		req.RemoteAddr = unlisted
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr
	}

	rr := do("POST", "/api/v1/analyze")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("unlisted client: status %d, want 403", rr.Code)
	}
	if code := decodeEnvelope(t, rr).Error.Code; code != codeClientNotAllowed {
		t.Errorf("unlisted client: code %q, want %q", code, codeClientNotAllowed)
	}
	if got := srv.handler.limiter.trackedKeys(); got != 0 {
		t.Errorf("denied request created %d limiter entries; the gate must run before RateLimit", got)
	}

	if rr := do("GET", "/health"); rr.Code != http.StatusOK {
		t.Errorf("/health from an unlisted client: status %d, want 200", rr.Code)
	}
}

// TestNew_NoAllowedClients_GateNotInstalled asserts the feature is off by
// default: with the key absent no gate is installed at all, so an arbitrary
// client still reaches the analyze chain exactly as before.
func TestNew_NoAllowedClients_GateNotInstalled(t *testing.T) {
	srv, err := New(serverConfig(t, "", testChecksTOML, deadCKAN))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if len(srv.handler.allowedClients) != 0 {
		t.Fatalf("allowedClients = %v, want none when the key is absent", srv.handler.allowedClients)
	}

	req := httptest.NewRequest("POST", "/api/v1/analyze", strings.NewReader(`{}`))
	req.RemoteAddr = "198.51.100.9:1111"
	rr := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rr, req)

	// A wrongly-installed gate answers 403 client_not_allowed; the 404 check
	// keeps the route itself pinned as registered.
	if rr.Code == http.StatusForbidden {
		t.Fatalf("an arbitrary client was refused with %d; without allowedClients no gate may be installed", rr.Code)
	}
	if code := decodeEnvelope(t, rr).Error.Code; code == codeClientNotAllowed {
		t.Fatalf("response carries %q; without allowedClients no gate may be installed", code)
	}
	if rr.Code == http.StatusNotFound {
		t.Fatal("the analyze route is not registered")
	}
}

// TestNew_WriteTimeout_ExceedsRequestTimeout pins that the socket WriteTimeout is strictly longer
// than requestTimeoutSeconds (by writeTimeoutMargin), so the handler can still write its 504
// analysis_timeout envelope.
func TestNew_WriteTimeout_ExceedsRequestTimeout(t *testing.T) {
	const requestTimeoutSeconds = 600 // raised above the old hardcoded 300s
	srv, err := New(serverConfig(t, fmt.Sprintf("requestTimeoutSeconds = %d", requestTimeoutSeconds), testChecksTOML, deadCKAN))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	requestTimeout := time.Duration(requestTimeoutSeconds) * time.Second
	got := srv.httpServer.WriteTimeout
	if got <= requestTimeout {
		t.Fatalf("WriteTimeout (%s) must exceed the analysis request timeout (%s) so the 504 envelope can flush", got, requestTimeout)
	}
	if want := requestTimeout + writeTimeoutMargin; got != want {
		t.Errorf("WriteTimeout = %s, want requestTimeout+margin = %s", got, want)
	}
}

// TestNew_WriteTimeout_DefaultRequestTimeout asserts that with no [server]
// requestTimeoutSeconds set, the WriteTimeout falls back to the default request
// timeout plus the margin (so the invariant holds for the default too).
func TestNew_WriteTimeout_DefaultRequestTimeout(t *testing.T) {
	cfg, path := serverConfig(t, "", testChecksTOML, deadCKAN)
	srv, err := New(cfg, path)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if want := 300*time.Second + writeTimeoutMargin; srv.httpServer.WriteTimeout != want {
		t.Errorf("WriteTimeout = %s, want default+margin = %s", srv.httpServer.WriteTimeout, want)
	}
}

// TestServer_DrainTimeout pins that the shutdown drain follows the configured request timeout
// plus writeTimeoutMargin, not a constant: a fixed drain would cut a long analysis short.
func TestServer_DrainTimeout(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		cfg, path := serverConfig(t, "", testChecksTOML, deadCKAN)
		srv, err := New(cfg, path)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if got, want := srv.DrainTimeout(), 330*time.Second; got != want {
			t.Errorf("DrainTimeout = %s, want %s", got, want)
		}
	})

	t.Run("custom request timeout", func(t *testing.T) {
		srv, err := New(serverConfig(t, "requestTimeoutSeconds = 600", testChecksTOML, deadCKAN))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		// 630s pinned literally: re-deriving from writeTimeoutMargin would let
		// an edited margin pass unnoticed.
		if got, want := srv.DrainTimeout(), 630*time.Second; got != want {
			t.Errorf("DrainTimeout = %s, want requestTimeout+margin = %s", got, want)
		}
	})
}

// TestServer_BindFailure_ReturnsError pins that a bind failure (e.g. port in use) returns an error
// other than ErrServerClosed, so main exits non-zero instead of hanging.
func TestServer_BindFailure_ReturnsError(t *testing.T) {
	// Occupy a port so the server's bind fails.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	cfg, path := serverConfig(t, "", testChecksTOML, deadCKAN)
	cfg.Server.ListenAddress = addr
	srv, err := New(cfg, path)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected a bind error, got nil (would hang main)")
		}
		if errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("bind failure must NOT be ErrServerClosed, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe neither bound nor errored: bind-failure hang regression")
	}
}

// TestServer_CleanShutdown_ReturnsErrServerClosed asserts a graceful Shutdown
// causes ListenAndServe to return http.ErrServerClosed (the value main treats as
// the non-fatal, expected path).
func TestServer_CleanShutdown_ReturnsErrServerClosed(t *testing.T) {
	cfg, path := serverConfig(t, "", testChecksTOML, deadCKAN)
	srv, err := New(cfg, path)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Bind explicitly so we can serve on an ephemeral port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.httpServer.Serve(ln) }()

	// Wait deterministically until Serve is accepting connections, then shut
	// down - polling the bound address beats a fixed sleep (CI-flaky).
	waitListening(t, ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("expected ErrServerClosed after Shutdown, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after Shutdown")
	}
}

// chainServer is the handler New builds for a pc.toml whose [server] section holds serverLines,
// against a fake CKAN where package "slow" waits for release and every other package answers at once.
func chainServer(t *testing.T, serverLines string, started chan<- struct{}, release <-chan struct{}) (*Server, *httptest.Server) {
	t.Helper()
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") == "slow" {
			started <- struct{}{}
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"result":{"resources":[`+
			`{"url_type":"link","url":"https://example.org/external.csv","name":"external.csv","size":10}]}}`)
	}))
	t.Cleanup(ckan.Close)
	srv, err := New(serverConfig(t, serverLines, testChecksTOML, ckan.URL))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.httpServer.Handler)
	t.Cleanup(ts.Close)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	})
	return srv, ts
}

// send makes one request and returns its status, its envelope's error code
// (empty for a non-error body) and its headers.
func send(t *testing.T, method, url string, header http.Header, body string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range header {
		req.Header[k] = vs
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var env errorResponse
	raw, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(raw, &env)
	return resp.StatusCode, env.Error.Code, resp.Header
}

// TestNewWiresTheMiddlewareChain drives the handler New builds, so each middleware is pinned where
// production puts it. recoverPanics is not pinned here: no handler behind it can panic.
func TestNewWiresTheMiddlewareChain(t *testing.T) {
	const analyze = "/api/v1/analyze"
	const origin = "https://portal.example.org"

	t.Run("gates", func(t *testing.T) {
		started, release := make(chan struct{}, 1), make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		// Before the cleanups: a held package_show would keep the fake CKAN
		// from closing.
		defer unblock()
		srv, ts := chainServer(t, `allowedOrigins = ["`+origin+`"]`, started, release)
		srv.handler.analysisBusyWait = 10 * time.Millisecond
		var logBuf bytes.Buffer
		var logMu sync.Mutex
		srv.handler.logger = slog.New(slog.NewJSONHandler(&syncWriter{w: &logBuf, mu: &logMu}, nil))

		status, _, h := send(t, "GET", ts.URL+"/health", http.Header{"Origin": {origin}}, "")
		if status != http.StatusOK || h.Get("X-Request-Id") == "" || h.Get("Access-Control-Allow-Origin") != origin || h.Get("Vary") != "Origin" {
			t.Errorf("/health: status %d, headers %v; want 200 with a request id and the CORS headers", status, h)
		}
		if status, _, _ := send(t, "OPTIONS", ts.URL+analyze, http.Header{"Origin": {origin}}, ""); status != http.StatusNoContent {
			t.Errorf("preflight: status %d, want 204", status)
		}
		status, code, h := send(t, "GET", ts.URL+"/nope", nil, "")
		if status != http.StatusNotFound || code != codeNotFound {
			t.Errorf("unknown route: %d %q, want 404 %q", status, code, codeNotFound)
		}
		logMu.Lock()
		logged := logBuf.String()
		logMu.Unlock()
		if want := `"msg":"access","request_id":"` + h.Get("X-Request-Id") + `","method":"GET","path":"/nope"`; !strings.Contains(logged, want) {
			t.Errorf("access log %q lacks %q", logged, want)
		}
		if status, code, _ := send(t, "POST", ts.URL+analyze, http.Header{"Authorization": {"Basic abc"}}, `{"package_id":"fast"}`); status != http.StatusBadRequest || code != codeInvalidRequest {
			t.Errorf("malformed Authorization: %d %q, want 400 %q", status, code, codeInvalidRequest)
		}

		// One analysis holds the slot; a second is turned away busy.
		inflight := make(chan int, 1)
		go func() {
			resp, err := http.Post(ts.URL+analyze, "application/json", strings.NewReader(`{"package_id":"slow"}`))
			if err != nil {
				inflight <- -1
				return
			}
			resp.Body.Close()
			inflight <- resp.StatusCode
		}()
		select {
		case <-started:
		case status := <-inflight:
			t.Fatalf("the first analysis ended (status %d) before it held the slot", status)
		case <-time.After(10 * time.Second):
			t.Fatal("the first analysis never reached CKAN")
		}
		if status, code, _ := send(t, "POST", ts.URL+analyze, nil, `{"package_id":"fast"}`); status != http.StatusServiceUnavailable || code != codeServiceBusy {
			t.Errorf("second analysis: %d %q, want 503 %q", status, code, codeServiceBusy)
		}

		// rejectWhileDraining refuses new analyses, keeps answering health checks and
		// lets the one in flight finish.
		srv.handler.beginDraining()
		if status, code, _ := send(t, "POST", ts.URL+analyze, nil, `{"package_id":"fast"}`); status != http.StatusServiceUnavailable || code != codeServerRestarting {
			t.Errorf("analysis while draining: %d %q, want 503 %q", status, code, codeServerRestarting)
		}
		if status, _, _ := send(t, "GET", ts.URL+"/health", nil, ""); status != http.StatusOK {
			t.Errorf("/health while draining: status %d, want 200", status)
		}
		unblock()
		if status := <-inflight; status != http.StatusOK {
			t.Errorf("the analysis in flight: status %d, want 200", status)
		}
	})

	t.Run("rate limits", func(t *testing.T) {
		_, ts := chainServer(t, "perIPRequestsPerHour = 1\nglobalRequestsPerHour = 2\ntrustedProxies = [\"127.0.0.1/32\"]", nil, nil)
		from := func(ip string) (int, string) {
			status, code, _ := send(t, "POST", ts.URL+analyze, http.Header{"X-Real-Ip": {ip}}, `{"package_id":"fast"}`)
			return status, code
		}
		for _, step := range []struct {
			ip, why  string
			status   int
			wantCode string
		}{
			{"192.0.2.1", "first client", http.StatusOK, ""},
			{"192.0.2.1", "first client again: its own budget is spent", http.StatusTooManyRequests, codeRateLimited},
			{"192.0.2.2", "second client: the refusal above took nothing from the global budget", http.StatusOK, ""},
			{"192.0.2.3", "third client: the global budget is spent", http.StatusTooManyRequests, codeRateLimited},
		} {
			if status, code := from(step.ip); status != step.status || code != step.wantCode {
				t.Errorf("%s: %d %q, want %d %q", step.why, status, code, step.status, step.wantCode)
			}
		}
		for _, path := range []string{"/health", "/ready"} {
			if status, _, _ := send(t, "GET", ts.URL+path, http.Header{"X-Real-Ip": {"192.0.2.1"}}, ""); status != http.StatusOK {
				t.Errorf("%s past the limits: status %d, want 200 (not rate limited)", path, status)
			}
		}
	})
}

// The server's response body: the report document, compact. Rewrite the
// golden with `go test ./server -run TestServerBodyGolden -update`.

// serverNotes name the known flaws where the server golden shows them.
var serverNotes = []outputtest.Note{
	{After: `"files": [`, Contains: `"name": "results.csv"`,
		Text: "two CKAN resources named results.csv have the same name and path; only their order (by FileStore path) tells them apart (plan-output-json.md, open point 1)."},
}

// contractResourceID is the id of the contract package's one resource.
const contractResourceID = "abcdef0123456789"

// contractCKAN serves one package whose only upload resource is a file named
// report.pdf in a temp FileStore, and a search index that vouches for it.
func contractCKAN(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	storage := t.TempDir()
	const mm = "2026-11-26T10:00:00.000000"
	srv := testkit.FakeCKAN(t, storage, "golden-pkg", `"metadata_modified":"`+mm+`"`,
		`{"success":true,"result":{"count":1,"results":[{"id":"golden-pkg","metadata_modified":"`+mm+`"}]}}`,
		testkit.Upload{ID: contractResourceID, Name: "report.pdf", Data: []byte("%PDF-1.4\n%%EOF\n")})
	return srv, storage
}

// fixturePlan hands the fixture's file and repository messages to the engine, one repository
// entry per check name, since the engine stamps each message with its entry's name.
func fixturePlan(f outputtest.Fixture) *checks.Plan {
	var order []string
	byCheck := map[string][]model.Message{}
	for _, m := range f.Messages {
		if _, isMeta := m.Source.(*checks.MetaEntity); isMeta {
			continue
		}
		if _, seen := byCheck[m.TestName]; !seen {
			order = append(order, m.TestName)
		}
		byCheck[m.TestName] = append(byCheck[m.TestName], m)
	}
	var entries []checks.PlanEntry
	for i, name := range order {
		emitDiags := i == 0
		msgs := byCheck[name]
		ct := &checks.CheckType{
			Name:   name,
			Scopes: checks.ScopesOf(checks.ScopeRepository),
			RunRepository: func(_ context.Context, _ model.Repository, batch *checks.Batch, _ []*checks.BoundRule) []model.Message {
				if emitDiags {
					for _, d := range f.Diagnostics {
						// The logger carries only warnings; the response
						// does not show the level.
						if d.File != nil {
							batch.Logger().FileWarningOf(*d.File, "%s", d.Message)
						} else {
							batch.Logger().Warning("%s", d.Message)
						}
					}
				}
				return append([]model.Message(nil), msgs...)
			},
		}
		entries = append(entries, checks.PlanEntry{Def: ct, Batch: &checks.Batch{}, Rules: []*checks.BoundRule{{Rule: name}}})
	}
	return checks.NewPlan(map[checks.Scope][]checks.PlanEntry{checks.ScopeRepository: entries})
}

// contractHandler serves the fixture from the CKAN FileStore at storage.
// cacheable clears its one Transient skip, which would otherwise keep the
// result out of the cache.
func contractHandler(t *testing.T, cacheable bool) (h *handler, storage string) {
	t.Helper()
	f := outputtest.Build()
	if cacheable {
		for i := range f.Messages {
			f.Messages[i].Transient = false
		}
	}
	ckan, storage := contractCKAN(t)
	cfg := ckanPCConfig(ckan.URL)
	cfg.CKAN.StoragePath = storage
	return testHandlerWithPlan(cfg, discardLogger(), fixturePlan(f)), storage
}

// fixturePaths is every File.Path the fixture hands the server: its files,
// PDFs, message sources and diagnostic files.
func fixturePaths(f outputtest.Fixture) []string {
	var paths []string
	add := func(file model.File) { paths = append(paths, file.Path) }
	for _, file := range f.Files {
		add(file)
	}
	for _, file := range f.PDFs {
		add(file)
	}
	for _, m := range f.Messages {
		if file, ok := m.Source.(model.File); ok {
			add(file)
		}
	}
	for _, d := range f.Diagnostics {
		if d.File != nil {
			add(*d.File)
		}
	}
	return paths
}

// TestServerBodyGolden pins the response body for the fixture, in its own
// order, the timestamp masked. No path is absolute, errors and warnings are
// empty, and each file a diagnostic named got one skip without a check.
func TestServerBodyGolden(t *testing.T) {
	handler, storage := contractHandler(t, false)
	rr := analyzeWithToken(handler, "golden-pkg", "tok")
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d, body %s", rr.Code, rr.Body.String())
	}
	// Anywhere in the body, texts included: no input path, no FileStore
	// path, no resource id.
	leaks := append(fixturePaths(outputtest.Build()), storage, contractResourceID, "/scan/", "/store/", `"path":"/`, `"archive":"/`)
	for _, leak := range leaks {
		if bytes.Contains(rr.Body.Bytes(), []byte(leak)) {
			t.Errorf("%q reached the response: %s", leak, rr.Body.String())
		}
	}
	ordered, err := outputtest.OrderedJSON(rr.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	outputtest.Golden(t, "testdata/body.golden", string(ordered), serverNotes)
}

// TestServerCacheHitByteIdentical pins that a cache hit serves the very bytes
// of the analysis that stored them: same request id, so the bodies must be
// equal byte for byte, timestamp and array order included.
func TestServerCacheHitByteIdentical(t *testing.T) {
	handler, _ := contractHandler(t, true)
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	handler.cache = cache

	first := analyzeWithToken(handler, "golden-pkg", "tok")
	second := analyzeWithToken(handler, "golden-pkg", "tok")
	if first.Code != http.StatusOK || second.Code != http.StatusOK {
		t.Fatalf("status %d then %d", first.Code, second.Code)
	}
	if got := second.Header().Get("X-PC-Cache"); got != "hit" {
		t.Fatalf("second X-PC-Cache = %q, want hit", got)
	}
	if !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Errorf("cache hit body differs from the stored analysis:\nfirst:  %s\nsecond: %s", first.Body.String(), second.Body.String())
	}
}
