package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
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

func TestNew_RefusesBadConfig(t *testing.T) {
	with := func(serverLines, rules string) func(*testing.T) (*config.Config, string) {
		return func(t *testing.T) (*config.Config, string) { return serverConfig(t, serverLines, rules, deadCKAN) }
	}
	tests := []struct {
		name   string
		config func(*testing.T) (*config.Config, string)
		want   string
	}{
		{"filter pattern that does not compile", with("", testChecksTOML+"[[rule]]\nname    = \"HasOnlyASCII\"\ncheck   = \"HasOnlyASCII\"\ninclude = [\"(\"]\n"), "HasOnlyASCII"},
		{"wrong-typed rule parameter", with("", "[[rule]]\nname  = \"credentials\"\ncheck = \"IsFreeOfKeywords\"\n  [rule.params]\n  keywords = \"password\"\n  info     = \"found\"\n"), "keywords"},
		{"CKAN storage path missing", func(t *testing.T) (*config.Config, string) {
			return loadConfig(t, testkit.WriteFile(t, filepath.Join(t.TempDir(), "pc.toml"),
				[]byte("[collector.CkanCollector]\nattrs = {url = \"http://127.0.0.1:1\", token = \"\", verify = false}\n")))
		}, "ckan_storage_path"},
		{"allowedClients entry that is no CIDR", with(`allowedClients = ["192.0.2.0/24", "10.0.0.1"]`, testChecksTOML), "10.0.0.1"},
		{"trustedProxies entry with host bits", with(`trustedProxies = ["127.0.0.1/32", "192.0.2.7/24"]`, testChecksTOML),
			`trustedProxies entry "192.0.2.7/24" has host bits set: write "192.0.2.0/24" for the network, or "192.0.2.7/32" for the single host`},
		{"allowedOrigins entry that is no origin URL", with(`allowedOrigins = ["app.example.org"]`, testChecksTOML), `allowedOrigins entry "app.example.org"`},
		{"secrets timeout longer than the request timeout", func(t *testing.T) (*config.Config, string) {
			scanner := testkit.SilentSecretsRule(t).Params[0]["binary"]
			secrets := fmt.Sprintf("[[rule]]\nname = \"IsFreeOfSecrets\"\ncheck = \"IsFreeOfSecrets\"\nparams = [{binary = %q, timeoutSeconds = 120}]\n", scanner)
			return serverConfig(t, "requestTimeoutSeconds = 60", testChecksTOML+secrets, deadCKAN)
		}, "IsFreeOfSecrets timeoutSeconds (120) must not exceed [server] requestTimeoutSeconds (60)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, err := New(tt.config(t))
			if err == nil || srv != nil {
				t.Fatalf("New = %v, %v; want no server and an error", srv, err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("startup error must name %q, got: %v", tt.want, err)
			}
		})
	}
}

func TestNew_ResultCacheEnabled_ClearsEntriesAtBoot(t *testing.T) {
	// The wipe at start is the only invalidation a config or binary change gets.
	cacheDir := t.TempDir()
	previous, err := newResultCache(cacheDir, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := previous.put("pkg-a", modifiedFixture, []byte(bodyFixture)); err != nil {
		t.Fatal(err)
	}
	operatorFiles := []string{filepath.Join(cacheDir, "README.txt"), filepath.Join(cacheDir, "foreign.json")}
	for _, path := range operatorFiles {
		testkit.WriteFile(t, path, []byte("{}"))
	}

	srv, err := New(serverConfig(t, `resultCacheDir = "`+cacheDir+`"`, testChecksTOML, deadCKAN))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	entriesDir := filepath.Join(cacheDir, entriesDirName)
	if srv.handler.cache == nil || srv.handler.cache.dir != entriesDir {
		t.Fatalf("a configured resultCacheDir must leave the handler with a cache in %s, got %+v", entriesDir, srv.handler.cache)
	}
	if left, err := os.ReadDir(entriesDir); err != nil || len(left) != 0 {
		t.Errorf("entries dir after boot holds %d files (err %v), want an empty dir", len(left), err)
	}
	for _, path := range operatorFiles {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("the wipe must not touch %s: %v", filepath.Base(path), err)
		}
	}
}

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

func TestNew_Timeouts(t *testing.T) {
	for _, tc := range []struct {
		serverLines string
		want        time.Duration
	}{{"", 330 * time.Second}, {"requestTimeoutSeconds = 600", 630 * time.Second}} {
		srv, err := New(serverConfig(t, tc.serverLines, testChecksTOML, deadCKAN))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if got := srv.httpServer.WriteTimeout; got != tc.want {
			t.Errorf("%q: WriteTimeout = %s, want %s", tc.serverLines, got, tc.want)
		}
		if got := srv.DrainTimeout(); got != tc.want {
			t.Errorf("%q: DrainTimeout = %s, want %s", tc.serverLines, got, tc.want)
		}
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

func TestNewWiresTheMiddlewareChain(t *testing.T) {
	const analyze = "/api/v1/analyze"
	const origin = "https://portal.example.org"

	t.Run("gates", func(t *testing.T) {
		started, release := make(chan struct{}, 1), make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		// Before the cleanups: a held package_show would keep the fake CKAN open.
		defer unblock()
		srv, ts := chainServer(t, `allowedOrigins = ["`+origin+`"]`, started, release)
		srv.handler.analysisBusyWait = 10 * time.Millisecond
		var logged func() string
		srv.handler.logger, logged = captureLogger()

		status, _, h := send(t, "GET", ts.URL+"/health", http.Header{"Origin": {origin}}, "")
		if status != http.StatusOK || h.Get("X-Request-Id") == "" || h.Get("Access-Control-Allow-Origin") != origin || h.Get("Vary") != "Origin" {
			t.Errorf("/health: status %d, headers %v; want 200 with a request id and the CORS headers", status, h)
		}
		if status, _, _ := send(t, "OPTIONS", ts.URL+analyze, http.Header{"Origin": {origin}}, ""); status != http.StatusNoContent {
			t.Errorf("preflight: status %d, want 204", status)
		}
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, httptest.NewRequest("GET", "/nope", nil))
		id, env := rr.Header().Get("X-Request-Id"), decodeEnvelope(t, rr).Error
		if rr.Code != http.StatusNotFound || env.Code != codeNotFound || env.RequestID != id || len(id) != 26 || env.Contact != config.DefaultServerContactMessage {
			t.Errorf("unknown route: %d %+v, X-Request-Id %q; want 404 %q with the 26-character request id and the contact line", rr.Code, env, id, codeNotFound)
		}
		if want := `"msg":"access","request_id":"` + id + `","method":"GET","path":"/nope"`; !strings.Contains(logged(), want) {
			t.Errorf("access log %q lacks %q", logged(), want)
		}
		rr = httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, httptest.NewRequest("GET", analyze, nil))
		if code := decodeEnvelope(t, rr).Error.Code; rr.Code != http.StatusMethodNotAllowed || code != codeMethodNotAllowed || rr.Header().Get("Allow") != "POST" {
			t.Errorf("GET %s: %d %q, Allow %q; want 405 %q, Allow POST", analyze, rr.Code, code, rr.Header().Get("Allow"), codeMethodNotAllowed)
		}
		if status, code, _ := send(t, "POST", ts.URL+analyze, http.Header{"Authorization": {"Basic abc"}}, `{"package_id":"fast"}`); status != http.StatusBadRequest || code != codeInvalidRequest {
			t.Errorf("malformed Authorization: %d %q, want 400 %q", status, code, codeInvalidRequest)
		}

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
		if status, code, h := send(t, "POST", ts.URL+analyze, nil, `{"package_id":"fast"}`); status != http.StatusServiceUnavailable || code != codeServiceBusy || h.Get("Retry-After") == "" {
			t.Errorf("second analysis: %d %q, Retry-After %q; want 503 %q with Retry-After", status, code, h.Get("Retry-After"), codeServiceBusy)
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
