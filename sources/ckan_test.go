package sources

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
)

func newClient(t *testing.T, url string, verify bool) *CKANClient {
	t.Helper()
	c, err := NewCKANClient(&config.CKANConfig{URL: url, Verify: verify, StoragePath: "/srv"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestModifiedAtQuery(t *testing.T) {
	var gotQuery neturl.Values
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query()
		gotAuth = r.Header.Get("Authorization")
		io.WriteString(w, `{"success":true,"result":{"count":1,"results":[`+
			`{"id":"pkg","metadata_modified":"2026-08-26T09:00:00.000000"}]}}`)
	}))
	defer srv.Close()

	modified, ok, err := newClient(t, srv.URL, false).ModifiedAt(context.Background(), "pkg", "probe-token")
	if err != nil || !ok || modified != "2026-08-26T09:00:00.000000" {
		t.Fatalf("ModifiedAt = %q, %v, %v; want the package's value", modified, ok, err)
	}
	if gotAuth != "probe-token" {
		t.Errorf("Authorization = %q, want the configured token - CKAN decides visibility by it", gotAuth)
	}
	if want := `(name:"pkg" OR id:"pkg")`; gotQuery.Get("fq") != want {
		t.Errorf("fq = %q, want %q", gotQuery.Get("fq"), want)
	}
	if got := gotQuery.Get("rows"); got != "1" {
		t.Errorf("rows = %q, want 1", got)
	}
	// Without it, stock CKAN answers no private dataset at all.
	if got := gotQuery.Get("include_private"); got != "true" {
		t.Errorf("include_private = %q, want true", got)
	}
	// fl hands back raw Solr documents, whose metadata_modified differs from package_show's.
	if gotQuery.Has("fl") {
		t.Errorf("fl must not be sent, got %q", gotQuery.Get("fl"))
	}
}

func TestModifiedAtUnusableResults(t *testing.T) {
	for name, body := range map[string]string{
		"no match":        `{"success":true,"result":{"count":0,"results":[]}}`,
		"several matches": `{"success":true,"result":{"count":2,"results":[{"id":"pkg","metadata_modified":"2026-08-26T09:00:00.000000"}]}}`,
		"missing field":   `{"success":true,"result":{"count":1,"results":[{"id":"pkg"}]}}`,
		"another package": `{"success":true,"result":{"count":1,"results":[{"id":"other","name":"other","metadata_modified":"2026-08-26T09:00:00.000000"}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, body)
			}))
			defer srv.Close()

			modified, ok, err := newClient(t, srv.URL, false).ModifiedAt(context.Background(), "pkg", "")
			if err != nil || ok || modified != "" {
				t.Errorf("ModifiedAt = %q, %v, %v; want an unusable answer, not an error", modified, ok, err)
			}
		})
	}
}

func TestModifiedAtFailures(t *testing.T) {
	for body, want := range map[string]string{
		"<html>oops</html>": unusableDetailSearchMalformedJSON,
		`{"success":true}`:  unusableDetailSearchNoResult,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, body)
		}))
		_, ok, err := newClient(t, srv.URL, false).ModifiedAt(context.Background(), "pkg", "")
		srv.Close()
		var ckanErr *CKANError
		if ok || !errors.As(err, &ckanErr) || *ckanErr != (CKANError{Unusable: true, Detail: want}) {
			t.Errorf("%s: ok %v, err %v; want an unusable answer with %q", body, ok, err, want)
		}
	}
}

func TestCallReturnsError(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body       string
		wantStatus int
		wantBody   bool // status derived from a success:false body
	}{
		{"http 403", http.StatusForbidden, ``, http.StatusForbidden, false},
		{"authorization error", http.StatusOK, `{"success":false,"error":{"__type":"Authorization Error","message":"Access denied"}}`, http.StatusNotFound, true},
		{"not found error", http.StatusOK, `{"success":false,"error":{"__type":"Not Found Error"}}`, http.StatusNotFound, true},
		{"unknown error type", http.StatusOK, `{"success":false,"error":{"__type":"Validation Error","message":"secret-detail"}}`, http.StatusInternalServerError, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				io.WriteString(w, tt.body)
			}))
			defer srv.Close()

			_, err := newClient(t, srv.URL, false).PackageShow(context.Background(), "secret-pkg", "secret-token")
			var ckanErr *CKANError
			if !errors.As(err, &ckanErr) {
				t.Fatalf("expected *CKANError, got %T (%v)", err, err)
			}
			if ckanErr.StatusCode != tt.wantStatus || ckanErr.StatusFromBody != tt.wantBody {
				t.Errorf("StatusCode, StatusFromBody = %d, %v; want %d, %v", ckanErr.StatusCode, ckanErr.StatusFromBody, tt.wantStatus, tt.wantBody)
			}
			if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "secret-pkg") {
				t.Errorf("Error message leaked a secret/URL: %q", err.Error())
			}
		})
	}
}

func TestCallTransportError(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	down.Close()
	block := make(chan struct{})
	hanging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block
	}))
	// Defers run LIFO: close(block) releases the handler before Close waits on it.
	defer hanging.Close()
	defer close(block)

	for name, url := range map[string]string{"CKAN down": down.URL, "CKAN hangs": hanging.URL} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		start := time.Now()
		_, err := newClient(t, url, false).PackageShow(ctx, "secret-pkg", "secret-token")
		cancel()
		var ckanErr *CKANError
		if !errors.As(err, &ckanErr) || !ckanErr.Transport {
			t.Errorf("%s: want a transport *CKANError, got %T (%v)", name, err, err)
			continue
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("%s: the call did not honor the context deadline: took %v", name, elapsed)
		}
		if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "secret-pkg") {
			t.Errorf("%s: error leaked a secret/URL: %q", name, err.Error())
		}
	}
}

func TestPackageShowUnusableBody(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantDetail string
	}{
		{"malformed JSON", `{"success":true,"result":{`, "malformed JSON in package_show response"},
		{"no result object", `{"success":true}`, "package_show response has no 'result' object"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, tt.body)
			}))
			defer srv.Close()

			_, err := newClient(t, srv.URL, false).PackageShow(context.Background(), "secret-pkg", "secret-token")
			var ckanErr *CKANError
			if !errors.As(err, &ckanErr) {
				t.Fatalf("expected *CKANError, got %T (%v)", err, err)
			}
			if *ckanErr != (CKANError{Unusable: true, Detail: tt.wantDetail}) {
				t.Errorf("got %+v, want an unusable body with Detail %q", *ckanErr, tt.wantDetail)
			}
			if !strings.Contains(err.Error(), tt.wantDetail) {
				t.Errorf("Error() = %q, want it to carry the detail %q", err.Error(), tt.wantDetail)
			}
			if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "secret-pkg") ||
				strings.Contains(err.Error(), srv.URL) {
				t.Errorf("unusable Error leaked a secret/URL: %q", err.Error())
			}
		})
	}
}

func TestCallVerifyTLSSelectsVerifyingClient(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"result":{"resources":[]}}`)
	}))
	defer srv.Close()

	_, err := newClient(t, srv.URL, true).PackageShow(context.Background(), "pkg", "")
	var ckanErr *CKANError
	if !errors.As(err, &ckanErr) || !ckanErr.Transport {
		t.Fatalf("verifyTLS=true against a self-signed cert: want transport Error, got %v", err)
	}

	if _, err := newClient(t, srv.URL, false).PackageShow(context.Background(), "pkg", ""); err != nil {
		t.Fatalf("verifyTLS=false against a self-signed cert: want success, got %v", err)
	}
}
