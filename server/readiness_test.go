package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/testkit"
)

// readyPCConfig builds a PC config pointing the CkanCollector at ckanURL and the
// given storage root.
func readyPCConfig(ckanURL, storagePath string) *config.Config {
	return &config.Config{
		Server: &config.ServerConfig{ContactMessage: config.DefaultServerContactMessage},
		CKAN:   &config.CKANConfig{URL: ckanURL, StoragePath: storagePath},
	}
}

// TestReady_Healthy asserts /ready returns 200 when CKAN answers and the storage
// mount is readable.
func TestReady_Healthy(t *testing.T) {
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"success":true,"result":{}}`))
	}))
	defer ckan.Close()

	storage := t.TempDir()
	handler := testHandler(readyPCConfig(ckan.URL, storage), discardLogger())

	req := httptest.NewRequest("GET", "/ready", nil)
	req = withRequestContext(req, "REQ-READY", config.DefaultServerContactMessage)
	rr := httptest.NewRecorder()
	handler.ready(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 ready, got %d (body: %s)", rr.Code, rr.Body.String())
	}
}

// TestReadyAndAnalyzeShareVerify pins that the readiness probe and the analyze path's CKAN call
// take TLS verification from the same collector "verify" attribute.
func TestReadyAndAnalyzeShareVerify(t *testing.T) {
	ckan := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"success":true,"result":{"resources":[]}}`))
	}))
	defer ckan.Close()

	for _, verify := range []bool{false, true} {
		pc := readyPCConfig(ckan.URL, t.TempDir())
		pc.CKAN.Verify = verify
		h := testHandler(pc, discardLogger())

		ready := probeCKAN(context.Background(), h.ckan)
		_, err := h.ckan.PackageShow(context.Background(), "pkg", "")
		analyzed := err == nil
		if ready != !verify || analyzed != !verify {
			t.Errorf("verify = %v: readiness reached CKAN = %v, analyze reached CKAN = %v (err %v); want both %v",
				verify, ready, analyzed, err, !verify)
		}
	}
}

// TestReady_CKANDown asserts /ready returns service_not_ready (503) when CKAN is
// unreachable, even though the storage mount is fine.
func TestReady_CKANDown(t *testing.T) {
	// A server we immediately close: connections are refused.
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := ckan.URL
	ckan.Close()

	storage := t.TempDir()
	handler := testHandler(readyPCConfig(url, storage), discardLogger())

	req := httptest.NewRequest("GET", "/ready", nil)
	req = withRequestContext(req, "REQ-NOTREADY", config.DefaultServerContactMessage)
	rr := httptest.NewRecorder()
	handler.ready(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeServiceNotReady {
		t.Errorf("expected %q, got %q", codeServiceNotReady, resp.Error.Code)
	}
}

// TestReady_MountMissing asserts /ready returns service_not_ready (503) when the
// storage mount is missing/unreadable, even though CKAN answers.
func TestReady_MountMissing(t *testing.T) {
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ckan.Close()

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	handler := testHandler(readyPCConfig(ckan.URL, missing), discardLogger())

	req := httptest.NewRequest("GET", "/ready", nil)
	req = withRequestContext(req, "REQ-NOMOUNT", config.DefaultServerContactMessage)
	rr := httptest.NewRecorder()
	handler.ready(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rr.Code)
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeServiceNotReady {
		t.Errorf("expected %q, got %q", codeServiceNotReady, resp.Error.Code)
	}
}

// TestReady_CancelledRequestContextDoesNotPoisonCache guards a regression: a /ready call with an
// already cancelled request context must still report ready when CKAN and mount are up, and must
// not cache a not-ready verdict.
func TestReady_CancelledRequestContextDoesNotPoisonCache(t *testing.T) {
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"success":true,"result":{}}`))
	}))
	defer ckan.Close()

	storage := t.TempDir()
	handler := testHandler(readyPCConfig(ckan.URL, storage), discardLogger())

	// A request whose context is already cancelled, mirroring an http.Server that
	// cancelled r.Context() after the poller disconnected.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest("GET", "/ready", nil).WithContext(ctx)
	req = withRequestContext(req, "REQ-CANCELLED", config.DefaultServerContactMessage)
	rr := httptest.NewRecorder()
	handler.ready(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("cancelled request context must not affect the readiness verdict: expected 200, got %d (body: %s)", rr.Code, rr.Body.String())
	}

	// The next poller (with a live context) must also see ready - i.e. the
	// cancelled call must not have poisoned the cache with ready=false.
	req2 := httptest.NewRequest("GET", "/ready", nil)
	req2 = withRequestContext(req2, "REQ-NEXT", config.DefaultServerContactMessage)
	rr2 := httptest.NewRecorder()
	handler.ready(rr2, req2)

	if rr2.Code != http.StatusOK {
		t.Fatalf("cache poisoned by cancelled caller: next poll expected 200, got %d (body: %s)", rr2.Code, rr2.Body.String())
	}
}

// TestReady_Caches asserts the readiness verdict is cached for ~config.ReadinessTTL: a
// second call within the TTL does not re-run the probe. We use an injectable
// probe counter and a controllable clock.
func TestReady_Caches(t *testing.T) {
	var probes int32
	clock := time.Now()
	rc := &readinessChecker{
		ttl: config.ReadinessTTL,
		now: func() time.Time { return clock },
		probe: func(ctx context.Context) bool {
			atomic.AddInt32(&probes, 1)
			return true
		},
	}

	// First call probes.
	if !rc.isReady() {
		t.Fatal("expected ready")
	}
	// Second call within TTL must NOT probe again.
	if !rc.isReady() {
		t.Fatal("expected ready (cached)")
	}
	if got := atomic.LoadInt32(&probes); got != 1 {
		t.Fatalf("expected exactly 1 probe within TTL, got %d", got)
	}

	// Advance the clock beyond the TTL: the next call re-probes.
	clock = clock.Add(config.ReadinessTTL + time.Second)
	if !rc.isReady() {
		t.Fatal("expected ready after TTL")
	}
	if got := atomic.LoadInt32(&probes); got != 2 {
		t.Fatalf("expected a re-probe after TTL, got %d probes", got)
	}
}

// TestProbeStorage covers the directory-readability check directly.
func TestProbeStorage(t *testing.T) {
	if probeStorage("") {
		t.Error("empty path must be not-ready")
	}
	if probeStorage(filepath.Join(t.TempDir(), "nope")) {
		t.Error("missing path must be not-ready")
	}
	// A real, readable, empty directory is ready.
	dir := t.TempDir()
	if !probeStorage(dir) {
		t.Error("readable empty dir must be ready")
	}
	// A file (not a directory) is not-ready.
	f := filepath.Join(dir, "afile")
	testkit.WriteFile(t, f, []byte("x"))
	if probeStorage(f) {
		t.Error("a file is not a storage mount; must be not-ready")
	}
}
