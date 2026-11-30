package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/internal/testkit"
)

// chainServer is the handler New builds for a pc.toml whose [server] section
// holds serverLines, against a fake CKAN that holds package_show for the
// package "slow" until release is closed and answers every other package at
// once with one external link (nothing to download).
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
	storage := t.TempDir()
	path := testkit.WriteFile(t, t.TempDir()+"/pc.toml", []byte("[server]\n"+serverLines+"\n"+testChecksTOML+
		"[collector.CkanCollector]\n"+
		"attrs = {url = \""+ckan.URL+"\", token = \"\", verify = false, ckan_storage_path = \""+storage+"\"}\n"))
	srv, err := New(Config{Address: "127.0.0.1:0", ConfigPath: path})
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
	var env ErrorResponse
	raw, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(raw, &env)
	return resp.StatusCode, env.Error.Code, resp.Header
}

// TestNewWiresTheMiddlewareChain drives the handler New builds, not a chain a
// test assembles, so the middlewares are pinned where production puts them:
// request ids and CORS on every response, the access log, catalogue envelopes
// for unknown routes, the token parser, the single analysis slot, draining,
// and the rate limiter (per client, global, proxy-aware) on the analyze route
// only. Recover is the one link not pinned here: no handler behind it can
// panic, so removing it from New passes this test.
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
		if status != http.StatusNotFound || code != CodeNotFound {
			t.Errorf("unknown route: %d %q, want 404 %q", status, code, CodeNotFound)
		}
		logMu.Lock()
		logged := logBuf.String()
		logMu.Unlock()
		if want := `"msg":"access","request_id":"` + h.Get("X-Request-Id") + `","method":"GET","path":"/nope"`; !strings.Contains(logged, want) {
			t.Errorf("access log %q lacks %q", logged, want)
		}
		if status, code, _ := send(t, "POST", ts.URL+analyze, http.Header{"Authorization": {"Basic abc"}}, `{"package_id":"fast"}`); status != http.StatusBadRequest || code != CodeInvalidRequest {
			t.Errorf("malformed Authorization: %d %q, want 400 %q", status, code, CodeInvalidRequest)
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
		if status, code, _ := send(t, "POST", ts.URL+analyze, nil, `{"package_id":"fast"}`); status != http.StatusServiceUnavailable || code != CodeServiceBusy {
			t.Errorf("second analysis: %d %q, want 503 %q", status, code, CodeServiceBusy)
		}

		// Draining refuses new analyses, keeps answering health checks and
		// lets the one in flight finish.
		srv.handler.BeginDraining()
		if status, code, _ := send(t, "POST", ts.URL+analyze, nil, `{"package_id":"fast"}`); status != http.StatusServiceUnavailable || code != CodeServerRestarting {
			t.Errorf("analysis while draining: %d %q, want 503 %q", status, code, CodeServerRestarting)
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
			{"192.0.2.1", "first client again: its own budget is spent", http.StatusTooManyRequests, CodeRateLimited},
			{"192.0.2.2", "second client: the refusal above took nothing from the global budget", http.StatusOK, ""},
			{"192.0.2.3", "third client: the global budget is spent", http.StatusTooManyRequests, CodeRateLimited},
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
