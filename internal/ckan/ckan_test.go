package ckan

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	neturl "net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/pkg/output"
)

// TestPackageShow_SuccessAndEscaping asserts the happy path returns the
// result object and query-escapes the package id.
func TestPackageShow_SuccessAndEscaping(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		io.WriteString(w, `{"result":{"name":"my-pkg"}}`)
	}))
	defer srv.Close()

	pkg, err := New(srv.URL, false).PackageShow(context.Background(), "a&evil=1", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name, _ := pkg.Name.Str(); name != "my-pkg" {
		t.Errorf("result not returned, got %+v", pkg)
	}
	if gotQuery != "id=a%26evil%3D1" {
		t.Errorf("package id not escaped: got query %q", gotQuery)
	}
}

// TestModifiedAt_SuccessAndEscaping asserts the probe returns the
// searched package's metadata_modified and builds the query CKAN needs: both id
// spellings quoted inside fq, one row, private packages included - with the
// package id escaped, so an id carrying query syntax cannot restructure the
// request. The request carries the caller's token, which is what makes a
// private package visible to its owner and invisible to everybody else.
func TestModifiedAt_SuccessAndEscaping(t *testing.T) {
	var gotQuery neturl.Values
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query()
		gotAuth = r.Header.Get("Authorization")
		io.WriteString(w, `{"success":true,"result":{"count":1,"results":[`+
			`{"id":"a&evil=1","metadata_modified":"2026-08-26T09:00:00.000000"}]}}`)
	}))
	defer srv.Close()

	modified, ok, err := New(srv.URL, false).ModifiedAt(context.Background(), "a&evil=1", "probe-token")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("a single exact match must be usable")
	}
	if modified != "2026-08-26T09:00:00.000000" {
		t.Errorf("metadata_modified = %q, want the searched package's value", modified)
	}
	if gotAuth != "probe-token" {
		t.Errorf("Authorization = %q, want the configured token - CKAN decides visibility by it", gotAuth)
	}
	// Decoded: an unescaped id would have split fq at its '&' and lost the
	// second half into a parameter of its own.
	if want := `(name:"a&evil=1" OR id:"a&evil=1")`; gotQuery.Get("fq") != want {
		t.Errorf("fq = %q, want %q", gotQuery.Get("fq"), want)
	}
	if got := gotQuery.Get("rows"); got != "1" {
		t.Errorf("rows = %q, want 1", got)
	}
	// Without it, stock CKAN answers no private dataset at all and the cache is
	// inert for every token-gated package.
	if got := gotQuery.Get("include_private"); got != "true" {
		t.Errorf("include_private = %q, want true", got)
	}
	// fl would hand back raw Solr documents, whose metadata_modified is
	// serialized differently from package_show's - no cached entry would ever
	// match again.
	if gotQuery.Has("fl") {
		t.Errorf("fl must not be sent, got %q", gotQuery.Get("fl"))
	}
	if got := gotQuery.Get("evil"); got != "" {
		t.Errorf("the package id leaked into its own parameter: evil=%q", got)
	}
}

// TestModifiedAt_SolrTermEscaping asserts the quoted Solr terms
// survive an id carrying the two characters that would otherwise end or reshape
// the phrase. URL escaping does not cover this: CKAN decodes the parameter
// before Solr parses it, so an embedded quote would close the term and turn the
// rest of the id into query syntax.
func TestModifiedAt_SolrTermEscaping(t *testing.T) {
	var gotFq string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotFq = r.URL.Query().Get("fq")
		io.WriteString(w, `{"success":true,"result":{"count":0,"results":[]}}`)
	}))
	defer srv.Close()

	if _, _, err := New(srv.URL, false).ModifiedAt(context.Background(), `a" OR name:*`, ""); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if want := `(name:"a\" OR name:*" OR id:"a\" OR name:*")`; gotFq != want {
		t.Errorf("fq = %q, want %q", gotFq, want)
	}
}

// TestModifiedAt_UnusableResults asserts every ambiguous answer is a
// plain "cannot say" - no error, no value - so the caller falls back to
// package_show instead of acting on it. A count of 0 in particular must not be
// read as "absent": an unauthorized package looks exactly the same.
func TestModifiedAt_UnusableResults(t *testing.T) {
	for name, body := range map[string]string{
		"no match":               `{"success":true,"result":{"count":0,"results":[]}}`,
		"several matches":        `{"success":true,"result":{"count":2,"results":[{"id":"pkg","metadata_modified":"2026-08-26T09:00:00.000000"}]}}`,
		"missing field":          `{"success":true,"result":{"count":1,"results":[{"id":"pkg"}]}}`,
		"empty field":            `{"success":true,"result":{"count":1,"results":[{"id":"pkg","metadata_modified":""}]}}`,
		"count without a result": `{"success":true,"result":{"count":1,"results":[]}}`,
		"result is not a dict":   `{"success":true,"result":{"count":1,"results":["x"]}}`,
		// A hit on a neighbouring package would be cached as this one's
		// freshness: the filter query is trusted for nothing.
		"another package": `{"success":true,"result":{"count":1,"results":[{"id":"other","name":"other","metadata_modified":"2026-08-26T09:00:00.000000"}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, body)
			}))
			defer srv.Close()

			modified, ok, err := New(srv.URL, false).ModifiedAt(context.Background(), "pkg", "")
			if err != nil {
				t.Errorf("an ambiguous search is not an error, got %v", err)
			}
			if ok {
				t.Errorf("ok = true for %q, want false", body)
			}
			if modified != "" {
				t.Errorf("modified = %q, want empty when unusable", modified)
			}
		})
	}
}

// TestModifiedAt_Failures asserts a probe that could not be made
// returns the typed error for logging - never a usable value.
func TestModifiedAt_Failures(t *testing.T) {
	t.Run("http error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		_, ok, err := New(srv.URL, false).ModifiedAt(context.Background(), "pkg", "")
		if ok {
			t.Error("a failed probe must not be usable")
		}
		var ckanErr *Error
		if !errors.As(err, &ckanErr) {
			t.Fatalf("expected *Error, got %T (%v)", err, err)
		}
		if ckanErr.StatusCode != http.StatusInternalServerError {
			t.Errorf("StatusCode = %d, want 500", ckanErr.StatusCode)
		}
	})

	t.Run("action failure in a 200 body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"success":false,"error":{"__type":"Validation Error"}}`)
		}))
		defer srv.Close()

		_, ok, err := New(srv.URL, false).ModifiedAt(context.Background(), "pkg", "")
		if ok {
			t.Error("a failed probe must not be usable")
		}
		if err == nil {
			t.Fatal("expected an error for success:false")
		}
	})

	// The Detail is what the server logs, so it must name the call that
	// actually failed - not package_show, which was never made.
	t.Run("unparseable body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "<html>oops</html>")
		}))
		defer srv.Close()

		_, ok, err := New(srv.URL, false).ModifiedAt(context.Background(), "pkg", "")
		if ok {
			t.Error("a failed probe must not be usable")
		}
		var ckanErr *Error
		if !errors.As(err, &ckanErr) {
			t.Fatalf("expected *Error, got %T (%v)", err, err)
		}
		if ckanErr.Detail != unusableDetailSearchMalformedJSON {
			t.Errorf("Detail = %q, want %q", ckanErr.Detail, unusableDetailSearchMalformedJSON)
		}
	})

	t.Run("body without a result object", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"success":true}`)
		}))
		defer srv.Close()

		_, ok, err := New(srv.URL, false).ModifiedAt(context.Background(), "pkg", "")
		if ok {
			t.Error("a failed probe must not be usable")
		}
		var ckanErr *Error
		if !errors.As(err, &ckanErr) {
			t.Fatalf("expected *Error, got %T (%v)", err, err)
		}
		if ckanErr.Detail != unusableDetailSearchNoResult {
			t.Errorf("Detail = %q, want %q", ckanErr.Detail, unusableDetailSearchNoResult)
		}
	})
}

// TestCallNeverLeaksToken is a regression test for a token print once
// deleted from the request code. On a non-200 response the collector must not emit the
// token (or the query-carrying URL) to any output stream.
func TestCallNeverLeaksToken(t *testing.T) {
	const secretToken = "super-secret-ckan-token-DO-NOT-LEAK"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulate a private package: CKAN denies access.
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	client := New(srv.URL, true)

	// Capture both stdout (non-JSON GlobalLogger path) and the JSON message
	// buffer to be sure the token cannot leak through either channel.
	output.GlobalLogger.SetJSONMode(false)
	defer output.GlobalLogger.SetJSONMode(false)

	origStdout := os.Stdout
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("failed to create pipe: %v", err)
	}
	os.Stdout = wPipe

	_, reqErr := client.PackageShow(context.Background(), "secret-package", secretToken)

	wPipe.Close()
	os.Stdout = origStdout

	captured, _ := io.ReadAll(rPipe)
	stdout := string(captured)

	if reqErr == nil {
		t.Fatalf("expected an error from non-200 response, got nil")
	}
	if strings.Contains(stdout, secretToken) {
		t.Errorf("stdout leaked the token: %q", stdout)
	}
	if strings.Contains(reqErr.Error(), secretToken) {
		t.Errorf("error message leaked the token: %q", reqErr.Error())
	}
	if strings.Contains(stdout, "secret-package") || strings.Contains(reqErr.Error(), "secret-package") {
		t.Errorf("output leaked the query-carrying URL: stdout=%q err=%q", stdout, reqErr.Error())
	}

	// Repeat with the JSON-mode buffer to cover the structured-message path.
	output.GlobalLogger.SetJSONMode(true)
	output.GlobalLogger.ClearMessages()
	_, _ = client.PackageShow(context.Background(), "secret-package", secretToken)
	for _, m := range output.GlobalLogger.Drain() {
		if strings.Contains(m.Message, secretToken) || strings.Contains(m.Message, "secret-package") {
			t.Errorf("JSON log message leaked a secret/URL: %q", m.Message)
		}
	}
}

// TestCallReturnsError asserts the single package_show call surfaces a
// structured *Error carrying the effective HTTP status, including the
// HTTP-200-with-success:false case which CKAN uses for authorization/not-found
// (spec §3, §5). The error message never leaks the token or the URL.
func TestCallReturnsError(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body       string
		wantStatus int
		wantBody   bool // status derived from a success:false body
	}{
		{"http 401", http.StatusUnauthorized, ``, http.StatusUnauthorized, false},
		{"http 403", http.StatusForbidden, ``, http.StatusForbidden, false},
		{"http 404", http.StatusNotFound, ``, http.StatusNotFound, false},
		{"http 500", http.StatusInternalServerError, ``, http.StatusInternalServerError, false},
		{
			name:       "200 with success:false authorization error -> 404",
			status:     http.StatusOK,
			body:       `{"success":false,"error":{"__type":"Authorization Error","message":"Access denied"}}`,
			wantStatus: http.StatusNotFound,
			wantBody:   true,
		},
		{
			name:       "200 with success:false not found error -> 404",
			status:     http.StatusOK,
			body:       `{"success":false,"error":{"__type":"Not Found Error"}}`,
			wantStatus: http.StatusNotFound,
			wantBody:   true,
		},
		{
			// An unrecognised __type on a 200+success:false body resolves to 500
			// with StatusFromBody set; the server maps this StatusFromBody-500 to
			// internal_error (CKAN was reachable), distinct from a transport 5xx.
			name:       "200 with success:false unknown type -> 500 from body",
			status:     http.StatusOK,
			body:       `{"success":false,"error":{"__type":"Validation Error","message":"secret-detail"}}`,
			wantStatus: http.StatusInternalServerError,
			wantBody:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				if tt.body != "" {
					io.WriteString(w, tt.body)
				}
			}))
			defer srv.Close()

			_, err := New(srv.URL, false).PackageShow(context.Background(), "secret-pkg", "secret-token")
			if err == nil {
				t.Fatalf("expected an error, got nil")
			}
			var ckanErr *Error
			if !errors.As(err, &ckanErr) {
				t.Fatalf("expected *Error, got %T (%v)", err, err)
			}
			if ckanErr.StatusCode != tt.wantStatus {
				t.Errorf("StatusCode = %d, want %d", ckanErr.StatusCode, tt.wantStatus)
			}
			if ckanErr.StatusFromBody != tt.wantBody {
				t.Errorf("StatusFromBody = %v, want %v", ckanErr.StatusFromBody, tt.wantBody)
			}
			if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "secret-pkg") {
				t.Errorf("Error message leaked a secret/URL: %q", err.Error())
			}
		})
	}
}

// TestCallTransportError asserts a connection failure surfaces a transport
// *Error (mapped to ckan_unavailable by the server), with no secret leak.
func TestCallTransportError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	client := New(srv.URL, false)
	srv.Close() // close so the connection is refused

	_, err := client.PackageShow(context.Background(), "secret-pkg", "secret-token")
	if err == nil {
		t.Fatalf("expected a transport error, got nil")
	}
	var ckanErr *Error
	if !errors.As(err, &ckanErr) {
		t.Fatalf("expected *Error, got %T (%v)", err, err)
	}
	if !ckanErr.Transport {
		t.Errorf("expected Transport=true, got %+v", ckanErr)
	}
	if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "secret-pkg") {
		t.Errorf("transport Error leaked a secret/URL: %q", err.Error())
	}
}

// TestCallBodyReadFailure asserts that a connection dying mid-body (HTTP 200
// received, but the response body cut short) surfaces a transport *Error -
// the same class as a failed dial - rather than a raw read error the server
// would map to internal_error.
func TestCallBodyReadFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Declare more bytes than are written; the handler returning early makes
		// the server abort the connection so the client read fails mid-body.
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, `{"succ`)
	}))
	defer srv.Close()

	_, err := New(srv.URL, false).PackageShow(context.Background(), "secret-pkg", "secret-token")
	if err == nil {
		t.Fatalf("expected a transport error, got nil")
	}
	var ckanErr *Error
	if !errors.As(err, &ckanErr) {
		t.Fatalf("expected *Error, got %T (%v)", err, err)
	}
	if !ckanErr.Transport {
		t.Errorf("expected Transport=true, got %+v", ckanErr)
	}
	if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "secret-pkg") {
		t.Errorf("transport Error leaked a secret/URL: %q", err.Error())
	}
}

// TestCallOversizedBody asserts that a response body exceeding
// maxResponseBytes is rejected as an UNUSABLE *Error instead of being
// read into memory unbounded. It is deliberately not a transport error: a
// response did arrive (nothing failed at the socket level), it is simply
// unusable - the server maps both to ckan_unavailable but logs them apart.
func TestCallOversizedBody(t *testing.T) {
	saved := maxResponseBytes
	maxResponseBytes = 1024
	defer func() { maxResponseBytes = saved }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write(make([]byte, 2048))
	}))
	defer srv.Close()

	_, err := New(srv.URL, false).PackageShow(context.Background(), "secret-pkg", "secret-token")
	if err == nil {
		t.Fatalf("expected an error, got nil")
	}
	var ckanErr *Error
	if !errors.As(err, &ckanErr) {
		t.Fatalf("expected *Error, got %T (%v)", err, err)
	}
	if !ckanErr.Unusable {
		t.Errorf("expected Unusable=true, got %+v", ckanErr)
	}
	if ckanErr.Transport {
		t.Errorf("an oversized body is not a transport failure, got %+v", ckanErr)
	}
	if ckanErr.Detail == "" {
		t.Error("expected a Detail diagnostic for the CLI, got none")
	}
	if !strings.Contains(err.Error(), ckanErr.Detail) {
		t.Errorf("Error() must carry the Detail; got %q, want it to contain %q", err.Error(), ckanErr.Detail)
	}
	if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "secret-pkg") {
		t.Errorf("unusable Error leaked a secret/URL: %q", err.Error())
	}
}

// TestPackageShowUnusableBody asserts a CKAN 200 whose body cannot be used -
// malformed JSON, or valid JSON with no "result" object - surfaces a structured
// *Error{Unusable:true} rather than a bare fmt.Errorf. This is what lets the
// server classify it as an upstream condition (ckan_unavailable, no admin
// alert). Error() must carry the safe Detail (the CLI prints it and has no
// server log to fall back on) and must leak neither the token nor the URL.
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

			_, err := New(srv.URL, false).PackageShow(context.Background(), "secret-pkg", "secret-token")
			if err == nil {
				t.Fatalf("expected an error for an unusable body, got nil")
			}
			var ckanErr *Error
			if !errors.As(err, &ckanErr) {
				t.Fatalf("expected *Error, got %T (%v)", err, err)
			}
			if !ckanErr.Unusable {
				t.Errorf("expected Unusable=true, got %+v", ckanErr)
			}
			if ckanErr.Transport {
				t.Errorf("an unusable body is not a transport failure, got %+v", ckanErr)
			}
			if ckanErr.StatusCode != 0 {
				t.Errorf("expected no status code on an unusable body, got %d", ckanErr.StatusCode)
			}
			if ckanErr.Detail != tt.wantDetail {
				t.Errorf("Detail = %q, want %q", ckanErr.Detail, tt.wantDetail)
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

// TestCallContextDeadlineAborts asserts that an expired/cancelled context
// aborts the in-flight CKAN call instead of blocking on a hung socket: against a
// server that never responds, Request returns promptly (well before any
// server-side WriteTimeout) with a transport *Error (spec §2). Without
// http.NewRequestWithContext this test would hang.
func TestCallContextDeadlineAborts(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block // never respond until released
	}))
	// Defers run LIFO: close(block) must release the parked handler BEFORE
	// srv.Close() waits on it, or Close() blocks forever.
	defer srv.Close()
	defer close(block)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := New(srv.URL, false).PackageShow(ctx, "hang-pkg", "secret-token")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("expected a transport error from the cancelled context, got nil")
	}
	var ckanErr *Error
	if !errors.As(err, &ckanErr) || !ckanErr.Transport {
		t.Fatalf("expected a transport *Error, got %T (%v)", err, err)
	}
	// The deadline is 100ms; allow generous slack but prove it did not hang.
	if elapsed > 5*time.Second {
		t.Errorf("Request did not honor the context deadline: took %v", elapsed)
	}
	if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "hang-pkg") {
		t.Errorf("error leaked a secret/URL: %q", err.Error())
	}
}

// TestCallReusesConnection asserts consecutive CKAN calls, even from two
// clients of one verify mode, share one http.Client and
// therefore reuse the pooled connection instead of dialing (and handshaking)
// again per request.
func TestCallReusesConnection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"result":{"resources":[]}}`)
	}))
	defer srv.Close()

	doRequest := func() bool {
		var reused bool
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
		})
		if _, err := New(srv.URL, false).PackageShow(ctx, "pkg", ""); err != nil {
			t.Fatalf("PackageShow failed: %v", err)
		}
		return reused
	}

	if doRequest() {
		t.Errorf("first request unexpectedly reused a connection")
	}
	if !doRequest() {
		t.Errorf("second request dialed a new connection; the transport is not shared")
	}
}

// TestCallVerifyTLSSelectsVerifyingClient pins the client selection in
// New: against a self-signed server, verifyTLS=true must fail certificate
// verification while verifyTLS=false must succeed. An inverted selection would
// silently disable verification in production.
func TestCallVerifyTLSSelectsVerifyingClient(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"result":{"resources":[]}}`)
	}))
	defer srv.Close()

	_, err := New(srv.URL, true).PackageShow(context.Background(), "pkg", "")
	var ckanErr *Error
	if !errors.As(err, &ckanErr) || !ckanErr.Transport {
		t.Fatalf("verifyTLS=true against a self-signed cert: want transport Error, got %v", err)
	}

	if _, err := New(srv.URL, false).PackageShow(context.Background(), "pkg", ""); err != nil {
		t.Fatalf("verifyTLS=false against a self-signed cert: want success, got %v", err)
	}
}

// TestPackageShowDecodesLeniently pins that a field of an unexpected type never
// makes the document unusable: it reads as the metadata checks read it, a
// non-array list is empty, and a list element that is not an object is nil.
func TestPackageShowDecodesLeniently(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"success":true,"result":{"title":true,"private":false,"review_level":3.5,`+
			`"status":null,"embargo":{},"author":["a",5,"b"],`+
			`"resources":["x",{"name":7,"url_type":"upload","size":"12"},null]}}`)
	}))
	defer srv.Close()

	pkg, err := New(srv.URL, false).PackageShow(context.Background(), "pkg", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for field, tc := range map[string]struct{ got, want string }{
		"title":        {pkg.Title.Text(), "true"},
		"private":      {pkg.Private.Text(), "false"},
		"review_level": {pkg.ReviewLevel.Text(), "3.5"},
		"status":       {pkg.Status.Text(), ""},
		"embargo":      {pkg.Embargo.Text(), ""},
		"name":         {pkg.Name.Text(), ""},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", field, tc.got, tc.want)
		}
	}
	if !pkg.Status.Empty() || !pkg.Name.Empty() || pkg.Embargo.Empty() {
		t.Errorf("Empty: null and absent are empty, an object is not")
	}
	if len(pkg.Author) != 2 || pkg.Author[0] != "a" || pkg.Author[1] != "b" {
		t.Errorf("author = %v, want [a b]", pkg.Author)
	}
	if len(pkg.Resources) != 3 || pkg.Resources[0] != nil || pkg.Resources[2] != nil || pkg.Resources[1] == nil {
		t.Fatalf("resources = %v, want [nil, resource, nil]", pkg.Resources)
	}
	res := pkg.Resources[1]
	if _, ok := res.Name.Str(); ok || res.Name.Text() != "7" {
		t.Errorf("name 7 must read as text %q but not as a string", res.Name.Text())
	}
	if _, ok := res.Size.Num(); ok {
		t.Error("size \"12\" is not a number")
	}
}

// TestPackageShowExactKeys pins that keys match exactly, as CKAN spells them: a
// case variant (an extra a package editor can add) is ignored, and of two equal
// keys the last one wins whole, without merging.
func TestPackageShowExactKeys(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"success":true,"Success":false,"result":{"name":"x","title":"first"},`+
			`"result":{"name":"a","NAME":"evil","Name":"evil","private":false,"Private":"true",`+
			`"resources":[{"url_type":"upload","url":"u","URL":"evil","size":1,"Size":"x","name":"n","name":"m"}]}}`)
	}))
	defer srv.Close()

	pkg, err := New(srv.URL, false).PackageShow(context.Background(), "pkg", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := pkg.Name.Text(); got != "a" {
		t.Errorf("name = %q, want %q", got, "a")
	}
	if got := pkg.Title.Text(); got != "" {
		t.Errorf("title = %q, want empty: the last result wins whole", got)
	}
	if got := pkg.Private.Text(); got != "false" {
		t.Errorf("private = %q, want %q", got, "false")
	}
	if len(pkg.Resources) != 1 || pkg.Resources[0] == nil {
		t.Fatalf("resources = %v, want one", pkg.Resources)
	}
	res := pkg.Resources[0]
	if got := res.URL.Text(); got != "u" {
		t.Errorf("url = %q, want %q", got, "u")
	}
	if n, ok := res.Size.Num(); !ok || n != 1 {
		t.Errorf("size = %v, %v, want 1", n, ok)
	}
	if got := res.Name.Text(); got != "m" {
		t.Errorf("name = %q, want the last one, %q", got, "m")
	}
}

// TestPackageShowEnvelope pins how the response wrapper is read: a body that is
// not a JSON object is malformed, a result that is not an object is missing,
// and success:false wins whatever error holds.
func TestPackageShowEnvelope(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want Error // zero: a usable package without resources
	}{
		"array body":         {`[1]`, Error{Unusable: true, Detail: unusableDetailMalformedJSON}},
		"null body":          {`null`, Error{Unusable: true, Detail: unusableDetailNoResult}},
		"string result":      {`{"success":true,"result":"x"}`, Error{Unusable: true, Detail: unusableDetailNoResult}},
		"null result":        {`{"success":true,"result":null}`, Error{Unusable: true, Detail: unusableDetailNoResult}},
		"error not a table":  {`{"success":false,"error":"x","result":{}}`, Error{StatusCode: http.StatusInternalServerError, StatusFromBody: true}},
		"resources a string": {`{"success":true,"result":{"resources":"none"}}`, Error{}},
		"huge unread number": {`{"success":true,"result":{"extra":1e400}}`, Error{}},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			pkg, err := New(srv.URL, false).PackageShow(context.Background(), "pkg", "")
			if tc.want == (Error{}) {
				if err != nil || pkg == nil || pkg.Resources != nil {
					t.Fatalf("want a package without resources, got %+v, %v", pkg, err)
				}
				return
			}
			var ckanErr *Error
			if !errors.As(err, &ckanErr) || *ckanErr != tc.want {
				t.Fatalf("err = %v, want %+v", err, tc.want)
			}
		})
	}
}
