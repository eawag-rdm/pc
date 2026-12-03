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

func TestReady(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":true,"result":{}}`))
	}))
	defer up.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	down.Close()
	storage := t.TempDir()
	file := testkit.WriteFile(t, filepath.Join(t.TempDir(), "afile"), []byte("x"))
	gone, cancel := context.WithCancel(context.Background())
	cancel()

	for _, tc := range []struct {
		name, ckanURL, storage string
		ctx                    context.Context
		want                   int
	}{
		{"healthy", up.URL, storage, context.Background(), http.StatusOK},
		{"poller already gone", up.URL, storage, gone, http.StatusOK},
		{"CKAN down", down.URL, storage, context.Background(), http.StatusServiceUnavailable},
		{"mount missing", up.URL, filepath.Join(storage, "does-not-exist"), context.Background(), http.StatusServiceUnavailable},
		{"mount is a file", up.URL, file, context.Background(), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := testHandler(readyPCConfig(tc.ckanURL, tc.storage), discardLogger())
			req := httptest.NewRequest("GET", "/ready", nil).WithContext(tc.ctx)
			rr := httptest.NewRecorder()
			handler.ready(rr, withRequestContext(req, "REQ-READY", config.DefaultServerContactMessage))

			if rr.Code != tc.want {
				t.Fatalf("status %d, want %d (body: %s)", rr.Code, tc.want, rr.Body.String())
			}
			if tc.want != http.StatusOK {
				if code := decodeEnvelope(t, rr).Error.Code; code != codeServiceNotReady {
					t.Errorf("code %q, want %q", code, codeServiceNotReady)
				}
			}
		})
	}
}

func TestReady_HonoursVerify(t *testing.T) {
	ckan := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ckan.Close()

	for _, verify := range []bool{false, true} {
		pc := readyPCConfig(ckan.URL, t.TempDir())
		pc.CKAN.Verify = verify
		if ready := probeCKAN(context.Background(), testHandler(pc, discardLogger()).ckan); ready != !verify {
			t.Errorf("verify = %v against a self-signed certificate: reached CKAN = %v, want %v", verify, ready, !verify)
		}
	}
}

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

	for range 2 {
		if !rc.isReady() {
			t.Fatal("expected ready")
		}
	}
	if got := atomic.LoadInt32(&probes); got != 1 {
		t.Fatalf("expected exactly 1 probe within TTL, got %d", got)
	}

	clock = clock.Add(config.ReadinessTTL + time.Second)
	if !rc.isReady() {
		t.Fatal("expected ready after TTL")
	}
	if got := atomic.LoadInt32(&probes); got != 2 {
		t.Fatalf("expected a re-probe after TTL, got %d probes", got)
	}
}
