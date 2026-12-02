package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/sources"
	"github.com/eawag-rdm/pc/testkit"
)

// TestMain hands over to the PDF worker loop when the binary was re-executed as a worker.
// Without the handover the pool refuses to start workers, so a PDF added later would be
// acknowledged as an unavailable engine while the suite stayed green.
func TestMain(m *testing.M) {
	parsers.HandlePDFWorkerSentinel()
	os.Exit(m.Run())
}

// testPlan compiles the rule plan newHandler requires, the way server.New
// does at boot. A handler test that never analyses still needs one: a nil
// plan would dispatch nothing and report every package clean.
func testPlan(pcConfig *config.Config) *checks.Plan {
	cfg := config.Config{}
	if pcConfig != nil {
		cfg = *pcConfig
	}
	if cfg.General == nil {
		cfg.General = &config.GeneralConfig{}
	}
	// Compile refuses a config silent about the anchored checks; declare a rule
	// for the missing ones, without touching a caller's own rules.
	declared := func(name string) bool {
		for _, rule := range cfg.Rules {
			if rule.Check == name {
				return true
			}
		}
		return false
	}
	rules := append([]config.RuleSpec(nil), cfg.Rules...)
	for _, name := range checks.AnchoredChecks() {
		if !declared(name) {
			rules = append(rules, config.RuleSpec{Name: name, Check: name, Enabled: true})
		}
	}
	cfg.Rules = rules
	plan, err := checks.Compile(&cfg, checks.NewRegistry())
	if err != nil {
		panic("server test plan: " + err.Error())
	}
	return plan
}

// testHandler builds the handler for pcConfig with testPlan(pcConfig).
func testHandler(pcConfig *config.Config, logger *slog.Logger) *handler {
	return testHandlerWithPlan(pcConfig, logger, testPlan(pcConfig))
}

// testHandlerWithPlan builds the handler for pcConfig and plan, with the CKAN client server.New
// builds for a CKAN config. Missing [server] settings get unlimited rate budgets and client IP
// logging, and zero timeouts get the parser's defaults.
func testHandlerWithPlan(pcConfig *config.Config, logger *slog.Logger, plan *checks.Plan) *handler {
	if pcConfig.Server == nil {
		pcConfig.Server = &config.ServerConfig{LogClientIP: true, MaxTrackedRateKeys: 10000}
	}
	s := pcConfig.Server
	if s.AnalysisBusyWaitSeconds == 0 {
		s.AnalysisBusyWaitSeconds = 2
	}
	if s.RequestTimeoutSeconds == 0 {
		s.RequestTimeoutSeconds = 300
	}
	if s.CKANRequestTimeoutSeconds == 0 {
		s.CKANRequestTimeoutSeconds = 10
	}
	var ckan *sources.CKANClient
	if pcConfig.CKAN != nil && pcConfig.CKAN.URL != "" {
		var err error
		if ckan, err = sources.NewCKANClient(pcConfig.CKAN); err != nil {
			panic("server test client: " + err.Error())
		}
	}
	h, err := newHandler(pcConfig, logger, plan, ckan)
	if err != nil {
		panic("server test handler: " + err.Error())
	}
	return h
}

// discardLogger returns a slog logger that throws away output, for tests that
// don't inspect the access log.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

// withRequestContext wires the request_id and contact suffix into the request
// context the way requestContext middleware does, so handler-level tests see a
// populated request_id and contact.
func withRequestContext(req *http.Request, requestID, contact string) *http.Request {
	ctx := context.WithValue(req.Context(), requestIDKey, requestID)
	ctx = context.WithValue(ctx, contactKey, contact)
	return req.WithContext(ctx)
}

func TestHandler_Health(t *testing.T) {
	handler := testHandler(&config.Config{}, discardLogger())

	req := httptest.NewRequest("GET", "/health", nil)
	rr := httptest.NewRecorder()

	handler.health(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}

	var response healthResponse
	if err := json.NewDecoder(rr.Body).Decode(&response); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if response.Status != "ok" {
		t.Errorf("Expected status 'ok', got '%s'", response.Status)
	}
	if response.Timestamp == "" {
		t.Error("Expected non-empty timestamp")
	}
}

// decodeEnvelope decodes the standard error envelope.
func decodeEnvelope(t *testing.T, rr *httptest.ResponseRecorder) errorResponse {
	t.Helper()
	var resp errorResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode envelope: %v", err)
	}
	return resp
}

func TestHandler_Analyze_MissingPackageID(t *testing.T) {
	handler := testHandler(&config.Config{}, discardLogger())

	body := bytes.NewBufferString(`{}`)
	req := httptest.NewRequest("POST", "/api/v1/analyze", body)
	req = withRequestContext(req, "REQ-MISSING", config.DefaultServerContactMessage)

	rr := httptest.NewRecorder()
	handler.analyze(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status 400, got %d", rr.Code)
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeMissingPackage {
		t.Errorf("Expected code %q, got %q", codeMissingPackage, resp.Error.Code)
	}
}

func TestHandler_Analyze_InvalidJSON(t *testing.T) {
	handler := testHandler(&config.Config{}, discardLogger())

	body := bytes.NewBufferString(`{invalid json}`)
	req := httptest.NewRequest("POST", "/api/v1/analyze", body)
	req = withRequestContext(req, "REQ-BADJSON", config.DefaultServerContactMessage)

	rr := httptest.NewRecorder()
	handler.analyze(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Expected status 400, got %d", rr.Code)
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeInvalidRequest {
		t.Errorf("Expected code %q, got %q", codeInvalidRequest, resp.Error.Code)
	}
}

// TestHandler_Analyze_NoCKANURL: with no collector URL configured, the handler
// fails internally (the URL is server-side only) and returns internal_error.
func TestHandler_Analyze_NoCKANURL(t *testing.T) {
	handler := testHandler(&config.Config{}, discardLogger())

	body := bytes.NewBufferString(`{"package_id": "test-package"}`)
	req := httptest.NewRequest("POST", "/api/v1/analyze", body)
	req = withRequestContext(req, "REQ-NOURL", config.DefaultServerContactMessage)

	rr := httptest.NewRecorder()
	handler.analyze(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("Expected status 500, got %d", rr.Code)
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeInternalError {
		t.Errorf("Expected code %q, got %q", codeInternalError, resp.Error.Code)
	}
}

// errorContract is the documented API contract (docs/content/docs/server.md,
// "Error responses"): every code the server emits and its HTTP status, written
// as literals so a renamed code or a changed status fails here.
var errorContract = []struct {
	code   string
	status int
}{
	{"missing_package", 400}, {"invalid_package_name", 400}, {"invalid_request", 400},
	{"invalid_token", 401}, {"token_required", 401},
	{"access_denied", 403}, {"client_not_allowed", 403},
	{"package_not_found", 404}, {"not_found", 404},
	{"method_not_allowed", 405},
	{"malformed_resource", 422},
	{"rate_limited", 429},
	{"resource_unreadable", 500}, {"internal_error", 500},
	{"ckan_unavailable", 502},
	{"service_busy", 503}, {"service_not_ready", 503}, {"server_restarting", 503},
	{"analysis_timeout", 504},
}

// TestErrorCatalogue_StatusAndMessage pins that every documented code renders its documented
// status and message, that the catalogue has no undocumented code, and that body request_id equals the header.
func TestErrorCatalogue_StatusAndMessage(t *testing.T) {
	const contact = "Custom contact suffix."

	if len(errorCatalogue) != len(errorContract) {
		t.Errorf("errorCatalogue has %d codes, the documented contract %d", len(errorCatalogue), len(errorContract))
	}
	for _, c := range errorContract {
		code := c.code
		t.Run(code, func(t *testing.T) {
			entry, ok := errorCatalogue[code]
			if !ok {
				t.Fatalf("documented code %q has no catalogue entry", code)
			}
			req := httptest.NewRequest("GET", "/", nil)
			req = withRequestContext(req, "REQ-"+code, contact)
			rr := httptest.NewRecorder()

			writeError(rr, req, code)

			if rr.Code != c.status {
				t.Errorf("code %q: expected status %d, got %d", code, c.status, rr.Code)
			}

			resp := decodeEnvelope(t, rr)
			if resp.Error.Code != code {
				t.Errorf("expected code %q, got %q", code, resp.Error.Code)
			}

			if code == codeInternalError {
				if resp.Error.Contact != "" {
					t.Errorf("internal_error must omit contact, got %q", resp.Error.Contact)
				}
				if !strings.Contains(resp.Error.Message, "REQ-"+code) {
					t.Errorf("internal_error message must cite request_id, got %q", resp.Error.Message)
				}
			} else {
				if resp.Error.Message != entry.Message {
					t.Errorf("code %q: expected message %q, got %q", code, entry.Message, resp.Error.Message)
				}
				if resp.Error.Contact != contact {
					t.Errorf("code %q: expected contact %q, got %q", code, contact, resp.Error.Contact)
				}
			}

			// Body request_id must equal the X-Request-Id header.
			header := rr.Header().Get("X-Request-Id")
			if header != "REQ-"+code {
				t.Errorf("X-Request-Id header = %q, want %q", header, "REQ-"+code)
			}
			if resp.Error.RequestID != header {
				t.Errorf("body request_id %q != X-Request-Id %q", resp.Error.RequestID, header)
			}
		})
	}
}

// ckanCalls counts CKAN Action API requests per action, so a test can pin which
// upstream calls a request really made - the freshness probe exists precisely to
// stop cache hits from calling package_show.
type ckanCalls struct {
	mu     sync.Mutex
	counts map[string]int
}

func newCKANCalls() *ckanCalls {
	return &ckanCalls{counts: map[string]int{}}
}

// record tallies one call to the action named by the request path.
func (c *ckanCalls) record(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.counts[path[strings.LastIndex(path, "/")+1:]]++
}

func (c *ckanCalls) count(action string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.counts[action]
}

// isPackageSearch reports whether r asks for the freshness probe's action.
func isPackageSearch(r *http.Request) bool {
	return strings.HasSuffix(r.URL.Path, "/package_search")
}

// fakeCKAN returns an httptest server that answers package_show with a
// package containing only external-link resources (no uploads).
func fakeCKAN(t *testing.T, mu *sync.Mutex, seen map[string]string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if mu != nil && seen != nil {
			mu.Lock()
			seen[id] = r.Header.Get("Authorization")
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		// success:true with one external-link resource (url_type != "upload"),
		// so no local files are collected.
		io.WriteString(w, `{"success":true,"result":{"resources":[`+
			`{"url_type":"link","url":"https://example.org/external.csv","name":"external.csv","size":10}`+
			`]}}`)
	}))
}

func ckanPCConfig(ckanURL string) *config.Config {
	return &config.Config{
		General: &config.GeneralConfig{
			MaxFileSize:     20 * 1024 * 1024,
			MaxUnpackedSize: 100 * 1024 * 1024,
		},
		Server: &config.ServerConfig{ContactMessage: config.DefaultServerContactMessage, LogClientIP: true},
		Rules: []config.RuleSpec{{
			Name: "HasReadme", Check: "HasReadme", Enabled: true,
			Params: []map[string]interface{}{
				{"readme_names": []string{"readme.md", "readme.txt"}},
			},
		}},
		CKAN: &config.CKANConfig{URL: ckanURL, StoragePath: "/tmp/ckan-test-storage"},
	}
}

// TestHandler_Analyze_NoUploadResources_OK asserts that a package which
// EXISTS (package_show 200) but has zero analyzable upload resources - here
// the fixture serves only an external-link resource - is NOT an error.
func TestHandler_Analyze_NoUploadResources_OK(t *testing.T) {
	ckan := fakeCKAN(t, nil, nil)
	defer ckan.Close()

	handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())

	body := bytes.NewBufferString(`{"package_id": "empty-pkg"}`)
	req := httptest.NewRequest("POST", "/api/v1/analyze", body)
	req = withRequestContext(req, "REQ-NOFILES", config.DefaultServerContactMessage)
	ctx := context.WithValue(req.Context(), ckanTokenKey, "tok-abc")
	req = req.WithContext(ctx)

	rr := httptest.NewRecorder()
	handler.analyze(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for a package with no upload resources, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	// The success body is the scan result (the report document) with
	// request_id injected. Assert the stable top-level keys are present so the
	// success response model is pinned, not just that it's some JSON object.
	var obj map[string]json.RawMessage
	if err := json.NewDecoder(rr.Body).Decode(&obj); err != nil {
		t.Fatalf("failed to decode success body: %v", err)
	}
	for _, key := range []string{"request_id", "timestamp", "summary", "files", "repository"} {
		if _, ok := obj[key]; !ok {
			t.Errorf("success body missing expected key %q; got keys %v", key, mapKeys(obj))
		}
	}
	// Server responses never carry raw scan diagnostics: warnings[]/errors[]
	// must be present AND empty (raw detail goes to the server log instead).
	for _, key := range []string{"warnings", "errors"} {
		var arr []json.RawMessage
		if err := json.Unmarshal(obj[key], &arr); err != nil {
			t.Fatalf("%s not decodable: %v", key, err)
		}
		if len(arr) != 0 {
			t.Errorf("server response %s must be empty, got %d entries", key, len(arr))
		}
	}
	var gotID string
	if err := json.Unmarshal(obj["request_id"], &gotID); err != nil {
		t.Fatalf("request_id missing/invalid in success body: %v", err)
	}
	if gotID != "REQ-NOFILES" {
		t.Errorf("expected request_id REQ-NOFILES, got %q", gotID)
	}

	// The result must clearly state there were no files to analyse, surfaced as a
	// skip-style notice of the repository (same treatment the CLI gives an
	// empty location).
	var repository struct {
		Skipped []struct {
			Reason string `json:"reason"`
		} `json:"skipped"`
	}
	if err := json.Unmarshal(obj["repository"], &repository); err != nil {
		t.Fatalf("repository not decodable: %v", err)
	}
	skipped := repository.Skipped
	found := false
	for _, s := range skipped {
		if strings.Contains(s.Reason, "No files were found to analyse") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a 'no files to analyse' skip notice in the result, got skipped=%v", skipped)
	}
}

// mapKeys returns the keys of a decoded JSON object, for test diagnostics.
func mapKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// TestHandler_Analyze_NoTokenBleed proves concurrent requests with different
// tokens never cross: each request's token must reach CKAN as-is.
func TestHandler_Analyze_NoTokenBleed(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	ckan := fakeCKAN(t, &mu, seen)
	defer ckan.Close()

	pcConfig := ckanPCConfig(ckan.URL)
	handler := testHandler(pcConfig, discardLogger())

	const n = 25
	// pkgs[i] is the unique package id for request i; tokens[i] its expected
	// token. Indexing by i (not by name) guarantees no two requests collide.
	pkgs := make([]string, n)
	tokens := make([]string, n)
	for i := range pkgs {
		pkgs[i] = fmt.Sprintf("pkg-%d", i)
		tokens[i] = fmt.Sprintf("token-for-%d", i)
	}

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := bytes.NewBufferString(`{"package_id":"` + pkgs[i] + `"}`)
			req := httptest.NewRequest("POST", "/api/v1/analyze", body)
			req = withRequestContext(req, "REQ-"+pkgs[i], config.DefaultServerContactMessage)
			req = req.WithContext(context.WithValue(req.Context(), ckanTokenKey, tokens[i]))
			rr := httptest.NewRecorder()
			handler.analyze(rr, req)
		}(i)
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	// Every request index must have been observed exactly once, carrying ITS OWN
	// token. Verifying per-index (rather than ranging an aliasing map) catches a
	// regression where one request's token bleeds into another's CKAN call.
	if len(seen) != n {
		t.Fatalf("expected %d distinct package_show calls, observed %d: %v", n, len(seen), seen)
	}
	for i := 0; i < n; i++ {
		gotToken, ok := seen[pkgs[i]]
		if !ok {
			t.Errorf("request %d (%q) was never observed at CKAN", i, pkgs[i])
			continue
		}
		if gotToken != tokens[i] {
			t.Errorf("request %d (%q) saw token %q, want %q (token bleed)", i, pkgs[i], gotToken, tokens[i])
		}
	}
}

// TestHandler_Analyze_NoToken_PublicPath drives analyze end-to-end with NO
// token (no Authorization header / empty token in context).
func TestHandler_Analyze_NoToken_PublicPath(t *testing.T) {
	var mu sync.Mutex
	seen := make(map[string]string)
	ckan := fakeCKAN(t, &mu, seen)
	defer ckan.Close()

	handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())

	body := bytes.NewBufferString(`{"package_id": "public-pkg"}`)
	req := httptest.NewRequest("POST", "/api/v1/analyze", body)
	// No ckanTokenKey in the context: this is the anonymous / public path.
	req = withRequestContext(req, "REQ-PUBLIC", config.DefaultServerContactMessage)

	rr := httptest.NewRecorder()
	handler.analyze(rr, req)

	if rr.Code == http.StatusUnauthorized {
		t.Fatalf("public path must not 401; got 401 (body: %s)", rr.Body.String())
	}
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on the no-files public path, got %d (body: %s)", rr.Code, rr.Body.String())
	}

	// CKAN must have been called with an empty Authorization header.
	mu.Lock()
	defer mu.Unlock()
	if got, ok := seen["public-pkg"]; !ok || got != "" {
		t.Errorf("expected empty Authorization forwarded to CKAN, ok=%v got=%q", ok, got)
	}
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

// TestHandler_Analyze_ResultCache pins the cache contract against a fake CKAN: an unchanged
// metadata_modified serves the cached body after only the freshness probe, and a bumped one forces
// a full re-analysis. A token the search index answers for is served without package_show.
func TestHandler_Analyze_ResultCache(t *testing.T) {
	const (
		token          = "tok"
		foreignToken   = "other-tok"
		probeOnlyToken = "probe-only-tok"
	)
	var mu sync.Mutex
	metadataModified := "2026-07-28T10:00:00.000000"
	calls := newCKANCalls()
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.record(r.URL.Path)
		mu.Lock()
		mm := metadataModified
		mu.Unlock()
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		if isPackageSearch(r) {
			// The probe must carry the requesting client's own token: CKAN
			// searches under that token's permissions, so a probe that dropped or
			// reused one would revalidate the entry as somebody else.
			if auth != token && auth != foreignToken && auth != probeOnlyToken {
				t.Errorf("probe Authorization = %q, want the requesting client's token", auth)
			}
			if auth == foreignToken {
				// A package the caller may not read matches nothing at all.
				io.WriteString(w, `{"success":true,"result":{"count":0,"results":[]}}`)
				return
			}
			io.WriteString(w, `{"success":true,"result":{"count":1,"results":[`+
				`{"id":"cache-pkg","metadata_modified":"`+mm+`"}]}}`)
			return
		}
		// Only the owning token gets the document; probeOnlyToken is answered by
		// the search index but not by package_show, which is the shape the probe's
		// accepted property is about.
		if auth != token {
			// What CKAN answers a caller who may not read the package.
			w.WriteHeader(http.StatusNotFound)
			return
		}
		io.WriteString(w, `{"success":true,"result":{"name":"cache-pkg","metadata_modified":"`+mm+`","resources":[]}}`)
	}))
	defer ckan.Close()

	handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatalf("newResultCache: %v", err)
	}
	handler.cache = cache

	// 1st request: miss, full analysis, result stored.
	rr1 := analyzeWithToken(handler, "cache-pkg", token)
	if rr1.Code != http.StatusOK {
		t.Fatalf("first: expected 200, got %d (body: %s)", rr1.Code, rr1.Body.String())
	}
	if got := rr1.Header().Get("X-PC-Cache"); got != "miss" {
		t.Errorf("first: X-PC-Cache = %q, want miss", got)
	}
	// A cold request only fetches: with no entry to revalidate, a probe could
	// not have answered it.
	if got := calls.count("package_search"); got != 0 {
		t.Errorf("first: package_search called %d times, want 0", got)
	}
	if got := calls.count("package_show"); got != 1 {
		t.Errorf("first: package_show called %d times, want 1", got)
	}

	// 2nd request, unchanged package: hit - same body except request_id. Use a
	// distinct request id (analyzeWithToken derives it from the package id) so
	// the id-injection assertion below is meaningful.
	body2 := bytes.NewBufferString(`{"package_id":"cache-pkg"}`)
	req2 := httptest.NewRequest("POST", "/api/v1/analyze", body2)
	req2 = withRequestContext(req2, "REQ-SECOND", config.DefaultServerContactMessage)
	req2 = req2.WithContext(context.WithValue(req2.Context(), ckanTokenKey, token))
	rr2 := httptest.NewRecorder()
	handler.analyze(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("second: expected 200, got %d (body: %s)", rr2.Code, rr2.Body.String())
	}
	if got := rr2.Header().Get("X-PC-Cache"); got != "hit" {
		t.Errorf("second: X-PC-Cache = %q, want hit", got)
	}
	// Both bodies go on the wire compact: the server renders with
	// RenderCompact, and a hit republishes those very bytes. Indentation
	// here would be pure payload for every client of every response.
	var b1, b2 map[string]json.RawMessage
	for i, raw := range []struct {
		rr  *httptest.ResponseRecorder
		out *map[string]json.RawMessage
	}{{rr1, &b1}, {rr2, &b2}} {
		if bytes.Contains(raw.rr.Body.Bytes(), []byte("\n")) {
			t.Errorf("response %d body is indented, not compact", i+1)
		}
		if err := json.Unmarshal(raw.rr.Body.Bytes(), raw.out); err != nil {
			t.Fatal(err)
		}
	}
	if string(b1["request_id"]) == string(b2["request_id"]) {
		t.Error("cached response must carry the SECOND request's id, not the stored one")
	}
	// Compares the sections whose content a cache regression would silently change.
	for _, key := range []string{"summary", "files", "metadata", "rules"} {
		if len(b1[key]) == 0 {
			t.Errorf("first response has no %q", key)
		}
		if string(b1[key]) != string(b2[key]) {
			t.Errorf("cached %q must equal the original analysis", key)
		}
	}

	// THE feature: the hit was served off the probe alone. package_show is the
	// expensive call and must not have run a second time.
	if got := calls.count("package_search"); got != 1 {
		t.Errorf("second: package_search called %d times in total, want 1", got)
	}
	if got := calls.count("package_show"); got != 1 {
		t.Errorf("second: package_show called %d times in total, want 1 - a cache hit must not fetch the document", got)
	}

	mu.Lock()
	metadataModified = "2026-07-28T11:11:11.000000" // package changed upstream
	mu.Unlock()

	// 3rd request: the probe reports the new freshness, so the entry is stale ->
	// full re-analysis, which fetches the document again.
	rr3 := analyzeWithToken(handler, "cache-pkg", token)
	if rr3.Code != http.StatusOK {
		t.Fatalf("third: expected 200, got %d", rr3.Code)
	}
	if got := rr3.Header().Get("X-PC-Cache"); got != "miss" {
		t.Errorf("third: X-PC-Cache = %q, want miss after metadata_modified bump", got)
	}
	if got := calls.count("package_show"); got != 2 {
		t.Errorf("third: package_show called %d times in total, want 2 - a changed package must be re-fetched", got)
	}

	// 4th request, a foreign token on the now-cached package.
	showsBefore := calls.count("package_show")
	rr4 := analyzeWithToken(handler, "cache-pkg", foreignToken)
	if rr4.Code != http.StatusNotFound {
		t.Fatalf("foreign token: expected 404, got %d (body: %s)", rr4.Code, rr4.Body.String())
	}
	if resp := decodeEnvelope(t, rr4); resp.Error.Code != codePackageNotFound {
		t.Errorf("foreign token: error code = %q, want %q", resp.Error.Code, codePackageNotFound)
	}
	if got := calls.count("package_show"); got != showsBefore+1 {
		t.Errorf("foreign token: package_show called %d times in total, want %d - the probe must not answer for a caller it found nothing for", got, showsBefore+1)
	}

	// 5th request, a token the search index DOES answer for while package_show
	// would 404 it: the entry is served on the probe's word alone.
	showsBefore = calls.count("package_show")
	rr5 := analyzeWithToken(handler, "cache-pkg", probeOnlyToken)
	if rr5.Code != http.StatusOK {
		t.Fatalf("probe-only token: expected 200, got %d (body: %s)", rr5.Code, rr5.Body.String())
	}
	if got := rr5.Header().Get("X-PC-Cache"); got != "hit" {
		t.Errorf("probe-only token: X-PC-Cache = %q, want hit - a matching probe serves the entry", got)
	}
	if got := calls.count("package_show"); got != showsBefore {
		t.Errorf("probe-only token: package_show called %d times in total, want %d - a probe match is not re-checked against the document", got, showsBefore)
	}
}

// TestHandler_Analyze_TransientNotCached drives the cache gate through the
// handler: a result holding a Transient message is never stored, so the same
// request analyses again, while a deterministic skip is cached like any result.
func TestHandler_Analyze_TransientNotCached(t *testing.T) {
	tests := []struct {
		name      string
		transient bool
		wantRuns  int
		wantCache string
	}{
		{"transient skip is re-analysed", true, 2, "miss"},
		{"deterministic skip is cached", false, 1, "hit"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			const mm = "2026-07-28T10:00:00.000000"
			ckan := testkit.FakeCKAN(t, "", "transient-pkg", `"metadata_modified":"`+mm+`"`,
				`{"success":true,"result":{"count":1,"results":[{"id":"transient-pkg","metadata_modified":"`+mm+`"}]}}`)

			var mu sync.Mutex
			runs := 0
			ct := checks.CheckType{
				Name:   "skipRepo",
				Scopes: checks.ScopesOf(checks.ScopeRepository),
				RunRepository: func(_ context.Context, repo model.Repository, _ *checks.Batch, _ []*checks.BoundRule) []model.Message {
					mu.Lock()
					runs++
					mu.Unlock()
					return []model.Message{{Content: "skipped", Source: repo, Skipped: true, Transient: tt.transient}}
				},
			}
			plan := checks.NewPlan(map[checks.Scope][]checks.PlanEntry{checks.ScopeRepository: {{
				Def:   &ct,
				Batch: &checks.Batch{},
				Rules: []*checks.BoundRule{{Rule: "skipRepo"}},
			}}})
			handler := testHandlerWithPlan(ckanPCConfig(ckan.URL), discardLogger(), plan)
			cache, err := newResultCache(t.TempDir(), 10, 0)
			if err != nil {
				t.Fatalf("newResultCache: %v", err)
			}
			handler.cache = cache

			if rr := analyzeWithToken(handler, "transient-pkg", "tok"); rr.Code != http.StatusOK {
				t.Fatalf("first: expected 200, got %d (body: %s)", rr.Code, rr.Body.String())
			}
			rr := analyzeWithToken(handler, "transient-pkg", "tok")
			if rr.Code != http.StatusOK {
				t.Fatalf("second: expected 200, got %d (body: %s)", rr.Code, rr.Body.String())
			}
			if got := rr.Header().Get("X-PC-Cache"); got != tt.wantCache {
				t.Errorf("second: X-PC-Cache = %q, want %q", got, tt.wantCache)
			}
			mu.Lock()
			defer mu.Unlock()
			if runs != tt.wantRuns {
				t.Errorf("check ran %d times, want %d", runs, tt.wantRuns)
			}
		})
	}
}

// TestHandler_Analyze_ProbeFailure_FallsThrough pins that a broken search endpoint still lets the
// request succeed off package_show, is reported to the operator as ckan_probe_failed, and that the
// cache still works. The probe's own warning stays out of the request's scan diagnostics.
func TestHandler_Analyze_ProbeFailure_FallsThrough(t *testing.T) {
	var mu sync.Mutex
	calls := newCKANCalls()
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.record(r.URL.Path)
		if isPackageSearch(r) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"result":{"name":"probe-pkg","metadata_modified":"2026-07-28T10:00:00.000000","resources":[]}}`)
	}))
	defer ckan.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&syncWriter{w: &logBuf, mu: &mu}, nil))
	handler := testHandler(ckanPCConfig(ckan.URL), logger)
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatalf("newResultCache: %v", err)
	}
	handler.cache = cache
	// A package analysed before it changed upstream: the entry exists, so the
	// first request probes for it (and re-analyses, because the timestamp no
	// longer matches).
	if err := cache.put("probe-pkg", "2026-07-27T09:00:00.000000", []byte(`{"stale":"entry"}`)); err != nil {
		t.Fatalf("seeding the stale entry: %v", err)
	}
	logged := func() string {
		mu.Lock()
		defer mu.Unlock()
		return logBuf.String()
	}

	rr1 := analyzeWithToken(handler, "probe-pkg", "tok")
	if rr1.Code != http.StatusOK {
		t.Fatalf("first: a broken probe must not fail the request, got %d (body: %s)", rr1.Code, rr1.Body.String())
	}
	if got := rr1.Header().Get("X-PC-Cache"); got != "miss" {
		t.Errorf("first: X-PC-Cache = %q, want miss", got)
	}
	if got := calls.count("package_show"); got != 1 {
		t.Errorf("first: package_show called %d times, want 1 - a failed probe must fall through", got)
	}
	// A search endpoint that stops working costs every hit a full fetch, and no
	// other event says so: the operator sees this line or nothing.
	if !strings.Contains(logged(), "ckan_probe_failed") {
		t.Error("a failed probe must be logged, got: " + logged())
	}
	// Both CKAN records name the call they are about, or a probe outcome and a
	// package_show outcome cannot be told apart in a dashboard; the probe record
	// also names which of the four outcomes it was.
	for _, want := range []string{`"ckan_action":"package_search"`, `"ckan_action":"package_show"`, `"probe_result":"failed"`} {
		if !strings.Contains(logged(), want) {
			t.Errorf("expected %s in the CKAN records, got: %s", want, logged())
		}
	}

	// The probe's warning goes to the process-global log, which checks.Run would drain into this
	// request's diagnostics unless the per-request reset wipes it first.
	if strings.Contains(logged(), "scan_diagnostic") {
		t.Errorf("a probe failure must not surface as a scan diagnostic, got: %s", logged())
	}

	// The entry is fresh, but only the fetched document can say so: the
	// post-fetch cache read is what still turns this into a hit.
	rr2 := analyzeWithToken(handler, "probe-pkg", "tok")
	if rr2.Code != http.StatusOK {
		t.Fatalf("second: expected 200, got %d (body: %s)", rr2.Code, rr2.Body.String())
	}
	if got := rr2.Header().Get("X-PC-Cache"); got != "hit" {
		t.Errorf("second: X-PC-Cache = %q, want hit - the fetched document revalidates the entry", got)
	}
	if got := calls.count("package_show"); got != 2 {
		t.Errorf("second: package_show called %d times, want 2 - without a usable probe the document is fetched every time", got)
	}
}

// countProbeRecords returns how many JSON records in logOutput report the given probe_result,
// failing the test for any that does not name the request and the package.
func countProbeRecords(t *testing.T, logOutput []byte, probeResult, packageID string) int {
	t.Helper()
	var n int
	for _, line := range bytes.Split(bytes.TrimSpace(logOutput), []byte("\n")) {
		var rec map[string]any
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("log line is not JSON: %v (%s)", err, line)
		}
		if rec["probe_result"] != probeResult {
			continue
		}
		n++
		if rec["package_id"] != packageID || rec["request_id"] != "REQ-"+packageID {
			t.Errorf("%s probe record must name request and package, got %v", probeResult, rec)
		}
	}
	return n
}

// TestHandler_Analyze_ProbeDrift_LogsStale pins the alarm for the one probe
// failure that looks healthy: package_search reporting a metadata_modified
// package_show never writes.
func TestHandler_Analyze_ProbeDrift_LogsStale(t *testing.T) {
	var mu sync.Mutex
	calls := newCKANCalls()
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.record(r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if isPackageSearch(r) {
			// The right package, but the index reports an instant the document
			// never carries - a search index out of step with the database.
			io.WriteString(w, `{"success":true,"result":{"count":1,"results":[`+
				`{"id":"drift-pkg","metadata_modified":"2026-07-28T09:00:00Z"}]}}`)
			return
		}
		io.WriteString(w, `{"success":true,"result":{"name":"drift-pkg","metadata_modified":"2026-07-28T10:00:00.000000","resources":[]}}`)
	}))
	defer ckan.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&syncWriter{w: &logBuf, mu: &mu}, nil))
	handler := testHandler(ckanPCConfig(ckan.URL), logger)
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatalf("newResultCache: %v", err)
	}
	handler.cache = cache
	logged := func() string {
		mu.Lock()
		defer mu.Unlock()
		return logBuf.String()
	}

	// The first request stores the entry.
	rr1 := analyzeWithToken(handler, "drift-pkg", "tok")
	if rr1.Code != http.StatusOK {
		t.Fatalf("first: expected 200, got %d (body: %s)", rr1.Code, rr1.Body.String())
	}
	if got := rr1.Header().Get("X-PC-Cache"); got != "miss" {
		t.Errorf("first: X-PC-Cache = %q, want miss", got)
	}

	// The second is still served from it - by the post-fetch read, after the
	// package_show that the probe was supposed to make unnecessary. Drift is
	// invisible in the response and shows up only as cost.
	rr2 := analyzeWithToken(handler, "drift-pkg", "tok")
	if rr2.Code != http.StatusOK {
		t.Fatalf("second: expected 200, got %d (body: %s)", rr2.Code, rr2.Body.String())
	}
	if got := rr2.Header().Get("X-PC-Cache"); got != "hit" {
		t.Errorf("second: X-PC-Cache = %q, want hit", got)
	}

	// A third request is what tells the two readings of one stale record apart:
	// stale once ever (the package changed) from stale on every probing request
	// (the drift). Only the first request had no entry to revalidate.
	rr3 := analyzeWithToken(handler, "drift-pkg", "tok")
	if rr3.Code != http.StatusOK {
		t.Fatalf("third: expected 200, got %d (body: %s)", rr3.Code, rr3.Body.String())
	}
	if got := calls.count("package_show"); got != 3 {
		t.Errorf("package_show called %d times, want 3 - a probe that never matches saves nothing", got)
	}
	// One per probing request, not one per change: that ratio IS the drift
	// signature, and nothing else in the logs reports it.
	if stale := countProbeRecords(t, []byte(logged()), probeResultStale, "drift-pkg"); stale != 2 {
		t.Errorf("stale probe records = %d, want 2 (one per probing request); log: %s", stale, logged())
	}
}

// TestHandler_Analyze_NoCachedEntry_SkipsProbe: with nothing stored, the probe has no entry to
// serve, so the request does not spend a search ahead of the package_show it needs anyway.
func TestHandler_Analyze_NoCachedEntry_SkipsProbe(t *testing.T) {
	calls := newCKANCalls()
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.record(r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if isPackageSearch(r) {
			io.WriteString(w, `{"success":true,"result":{"count":1,"results":[`+
				`{"id":"cold-pkg","metadata_modified":"2026-07-28T10:00:00.000000"}]}}`)
			return
		}
		io.WriteString(w, `{"success":true,"result":{"name":"cold-pkg","metadata_modified":"2026-07-28T10:00:00.000000","resources":[]}}`)
	}))
	defer ckan.Close()

	handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatalf("newResultCache: %v", err)
	}
	handler.cache = cache

	if rr := analyzeWithToken(handler, "cold-pkg", "tok"); rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	if got := calls.count("package_search"); got != 0 {
		t.Errorf("package_search called %d times, want 0 - an empty cache has nothing to revalidate", got)
	}
	if got := calls.count("package_show"); got != 1 {
		t.Errorf("package_show called %d times, want 1", got)
	}
}

// TestHandler_Analyze_CacheDisabled_NeverProbes: with no result cache there is
// nothing to revalidate, so the request must not spend a search on it.
func TestHandler_Analyze_CacheDisabled_NeverProbes(t *testing.T) {
	calls := newCKANCalls()
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.record(r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if isPackageSearch(r) {
			io.WriteString(w, `{"success":true,"result":{"count":1,"results":[`+
				`{"id":"nocache-pkg","metadata_modified":"2026-07-28T10:00:00.000000"}]}}`)
			return
		}
		io.WriteString(w, `{"success":true,"result":{"name":"nocache-pkg","metadata_modified":"2026-07-28T10:00:00.000000","resources":[]}}`)
	}))
	defer ckan.Close()

	handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())
	if rr := analyzeWithToken(handler, "nocache-pkg", "tok"); rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if got := calls.count("package_search"); got != 0 {
		t.Errorf("package_search called %d times, want 0 - no cache, no probe", got)
	}
	if got := calls.count("package_show"); got != 1 {
		t.Errorf("package_show called %d times, want 1", got)
	}
}

// TestHandler_Analyze_CancelledChecks_NotCached pins the cache-poisoning guard: once the request
// context has fired, runAnalysis writes no cache entry, or a 503/504 result would be served later.
// The afterChecks seam fires the context deterministically; real truncation is not exercised here.
func TestHandler_Analyze_CancelledChecks_NotCached(t *testing.T) {
	ckan := testkit.FakeCKAN(t, "", "cancel-cache-pkg", `"metadata_modified":"2026-07-28T10:00:00.000000"`, "")

	handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatalf("newResultCache: %v", err)
	}
	handler.cache = cache

	body := bytes.NewBufferString(`{"package_id":"cancel-cache-pkg"}`)
	req := httptest.NewRequest("POST", "/api/v1/analyze", body)
	req = withRequestContext(req, "REQ-CANCEL-CACHE", config.DefaultServerContactMessage)
	req = req.WithContext(context.WithValue(req.Context(), ckanTokenKey, "tok"))
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	req = req.WithContext(ctx)

	// The CKAN fetch succeeds; the context dies only once the checks are done.
	handler.afterChecks = cancel

	rr := httptest.NewRecorder()
	handler.analyze(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on cancellation during checks, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	if resp := decodeEnvelope(t, rr); resp.Error.Code != codeServiceBusy {
		t.Errorf("expected %q, got %q", codeServiceBusy, resp.Error.Code)
	}

	if _, ok := cache.get("cancel-cache-pkg", "2026-07-28T10:00:00.000000"); ok {
		t.Error("cancelled analysis must not write a cache entry")
	}

	// A later request for the same (unchanged) package must re-analyse, not be
	// served the rejected body. Fresh handler over the same cache, so each
	// handler's seam is set once and never mutated.
	handler2 := testHandler(ckanPCConfig(ckan.URL), discardLogger())
	handler2.cache = cache
	rr2 := analyzeWithToken(handler2, "cancel-cache-pkg", "tok")
	if rr2.Code != http.StatusOK {
		t.Fatalf("second: expected 200, got %d (body: %s)", rr2.Code, rr2.Body.String())
	}
	if got := rr2.Header().Get("X-PC-Cache"); got != "miss" {
		t.Errorf("second: X-PC-Cache = %q, want miss", got)
	}

	// Positive control: this fixture IS cacheable - the uncancelled run stored an
	// entry, so the no-entry assertion after the cancelled run was not vacuous.
	if _, ok := cache.get("cancel-cache-pkg", "2026-07-28T10:00:00.000000"); !ok {
		t.Error("expected a cache entry after the successful analysis")
	}
}

// TestHandler_Analyze_TokenForwarding pins the CKAN auth contract: a request Bearer token is
// forwarded verbatim, a request without one is anonymous, and the operator token from the TOML
// config is never sent by the server.
func TestHandler_Analyze_TokenForwarding(t *testing.T) {
	var mu sync.Mutex
	var gotAuth []string
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		// Header.Get returns "" when the header is absent - exactly the
		// "anonymous request" observation we want to record.
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"result":{"name":"pkg","resources":[]}}`)
	}))
	defer ckan.Close()

	// Simulate an operator who put a real token in the TOML for CLI use.
	cfg := ckanPCConfig(ckan.URL)
	cfg.CKAN.Token = "toml-secret"
	handler := testHandler(cfg, discardLogger())

	// Path 1: Bearer token present -> forwarded verbatim.
	if rr := analyzeWithToken(handler, "pkg-with-token", "user-token"); rr.Code != http.StatusOK {
		t.Fatalf("with token: expected 200, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	// Path 2: no token -> anonymous upstream request.
	if rr := analyzeWithToken(handler, "pkg-anonymous", ""); rr.Code != http.StatusOK {
		t.Fatalf("without token: expected 200, got %d (body: %s)", rr.Code, rr.Body.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotAuth) != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", len(gotAuth))
	}
	if gotAuth[0] != "user-token" {
		t.Errorf("with token: CKAN saw Authorization %q, want %q", gotAuth[0], "user-token")
	}
	if gotAuth[1] != "" {
		t.Errorf("without token: CKAN saw Authorization %q, want none", gotAuth[1])
	}
	for i, a := range gotAuth {
		if a == "toml-secret" {
			t.Errorf("call %d sent the TOML config token upstream; the server must never use it", i)
		}
	}
}

// TestHandler_Analyze_MetadataInResponse pins that the response's metadata section comes from the
// same package_show fetch the file collection uses, so a non-conforming title yields findings.
func TestHandler_Analyze_MetadataInResponse(t *testing.T) {
	var calls int
	var mu sync.Mutex
	ckan := statusCKAN(t, http.StatusOK,
		`{"success":true,"result":{"name":"meta-pkg","title":"No prefix here",`+
			`"private":false,"status":"complete","resources":[]}}`,
		&calls, &mu)
	defer ckan.Close()
	handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())

	rr := analyzeWithToken(handler, "meta-pkg", "tok")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rr.Code, rr.Body.String())
	}

	var obj struct {
		Metadata []struct {
			Kind     string `json:"kind"`
			Name     string `json:"name"`
			Findings []struct {
				Check string `json:"check"`
			} `json:"findings"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &obj); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if len(obj.Metadata) == 0 {
		t.Fatal("expected metadata entries, got none")
	}
	ent := obj.Metadata[0]
	if ent.Kind != "package" || ent.Name != "meta-pkg" {
		t.Errorf("expected package entity 'meta-pkg', got %s %q", ent.Kind, ent.Name)
	}
	found := map[string]bool{}
	for _, f := range ent.Findings {
		found[f.Check] = true
	}
	if !found["TitleFormat"] || !found["Required"] {
		t.Errorf("expected TitleFormat and Required findings, got %v", found)
	}

	// The metadata section must come from the single fetch: exactly one
	// package_show call for the whole analysis.
	mu.Lock()
	got := calls
	mu.Unlock()
	if got != 1 {
		t.Errorf("expected exactly 1 package_show call, got %d", got)
	}
}

// analyzeWithToken drives the real analyze handler with the given package id and
// token through a request that carries a populated request context.
func analyzeWithToken(handler *handler, packageID, token string) *httptest.ResponseRecorder {
	body := bytes.NewBufferString(`{"package_id":` + mustJSON(packageID) + `}`)
	req := httptest.NewRequest("POST", "/api/v1/analyze", body)
	req = withRequestContext(req, "REQ-"+packageID, config.DefaultServerContactMessage)
	if token != "" {
		req = req.WithContext(context.WithValue(req.Context(), ckanTokenKey, token))
	}
	rr := httptest.NewRecorder()
	handler.analyze(rr, req)
	return rr
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestHandler_Analyze_ValidPackageNames asserts valid CKAN names and
// lowercase UUIDs pass validation and therefore reach the collector.
func TestHandler_Analyze_ValidPackageNames(t *testing.T) {
	ckan := fakeCKAN(t, nil, nil)
	defer ckan.Close()
	handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())

	valid := []string{
		"my-dataset",
		"dataset_2024",
		"ab",
		"f46e74be-1c61-4866-81da-9282c37c0c42", // lowercase UUID
		strings.Repeat("a", 100),
	}
	for _, name := range valid {
		t.Run(name, func(t *testing.T) {
			rr := analyzeWithToken(handler, name, "tok")
			if rr.Code != http.StatusOK {
				t.Fatalf("valid name %q: expected 200 (reached CKAN), got %d (body: %s)", name, rr.Code, rr.Body.String())
			}
		})
	}
}

// TestHandler_Analyze_InvalidPackageNames asserts injection / illegal-char ids
// are rejected as invalid_package_name (400) BEFORE any CKAN call. To prove no
// CKAN call happens, the fixture counts requests and must stay at zero.
func TestHandler_Analyze_InvalidPackageNames(t *testing.T) {
	var calls int
	var mu sync.Mutex
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		io.WriteString(w, `{"success":true,"result":{"resources":[]}}`)
	}))
	defer ckan.Close()
	handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())

	invalid := []string{
		"Has-Uppercase",
		"with space",
		"semi;colon",
		"slash/injection",
		"../etc/passwd",
		"name?id=other",
		"name&q=1",
		"a",                      // too short (1 char)
		strings.Repeat("a", 101), // too long
		`bad"quote`,
		"unicode-é",
	}
	for _, name := range invalid {
		t.Run(name, func(t *testing.T) {
			rr := analyzeWithToken(handler, name, "tok")
			if rr.Code != http.StatusBadRequest {
				t.Errorf("name %q: expected 400, got %d", name, rr.Code)
			}
			resp := decodeEnvelope(t, rr)
			if resp.Error.Code != codeInvalidPackageName {
				t.Errorf("name %q: expected %q, got %q", name, codeInvalidPackageName, resp.Error.Code)
			}
		})
	}

	mu.Lock()
	defer mu.Unlock()
	if calls != 0 {
		t.Errorf("invalid names must not reach CKAN, but %d call(s) were made", calls)
	}
}

// statusCKAN returns a fake CKAN that answers package_show with a fixed HTTP
// status and body, recording how many package_show calls it received.
func statusCKAN(t *testing.T, status int, body string, calls *int, mu *sync.Mutex) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls != nil && mu != nil {
			mu.Lock()
			*calls++
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
}

// TestHandler_Analyze_CKANOutcomeMapping covers the status mapping for the
// single package_show call.
func TestHandler_Analyze_CKANOutcomeMapping(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		body     string
		wantHTTP int
		wantCode string
	}{
		{"404 -> package_not_found", http.StatusNotFound, ``, http.StatusNotFound, codePackageNotFound},
		{"401 -> invalid_token", http.StatusUnauthorized, ``, http.StatusUnauthorized, codeInvalidToken},
		{"403 -> access_denied", http.StatusForbidden, ``, http.StatusForbidden, codeAccessDenied},
		{"500 -> ckan_unavailable", http.StatusInternalServerError, ``, http.StatusBadGateway, codeCKANUnavailable},
		{"429 -> ckan_unavailable", http.StatusTooManyRequests, ``, http.StatusBadGateway, codeCKANUnavailable},
		{
			name:     "200+success:false -> package_not_found",
			status:   http.StatusOK,
			body:     `{"success":false,"error":{"__type":"Authorization Error"}}`,
			wantHTTP: http.StatusNotFound,
			wantCode: codePackageNotFound,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls int
			var mu sync.Mutex
			ckan := statusCKAN(t, tt.status, tt.body, &calls, &mu)
			defer ckan.Close()
			handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())

			rr := analyzeWithToken(handler, "some-pkg", "tok")
			if rr.Code != tt.wantHTTP {
				t.Errorf("expected HTTP %d, got %d (body: %s)", tt.wantHTTP, rr.Code, rr.Body.String())
			}
			resp := decodeEnvelope(t, rr)
			if resp.Error.Code != tt.wantCode {
				t.Errorf("expected code %q, got %q", tt.wantCode, resp.Error.Code)
			}

			// Exactly one package_show per analyze (single CKAN call).
			mu.Lock()
			got := calls
			mu.Unlock()
			if got != 1 {
				t.Errorf("expected exactly 1 package_show call, got %d", got)
			}
		})
	}
}

// TestHandler_Analyze_AnonymousForbidden asserts a CKAN 403 maps to
// token_required (401) when the request carried NO token, and stays
// access_denied (403) when a token was sent.
func TestHandler_Analyze_AnonymousForbidden(t *testing.T) {
	tests := []struct {
		name     string
		token    string
		wantHTTP int
		wantCode string
	}{
		{"no token -> token_required", "", http.StatusUnauthorized, codeTokenRequired},
		{"with token -> access_denied", "tok", http.StatusForbidden, codeAccessDenied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ckan := statusCKAN(t, http.StatusForbidden, ``, nil, nil)
			defer ckan.Close()
			handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())

			rr := analyzeWithToken(handler, "some-pkg", tt.token)
			if rr.Code != tt.wantHTTP {
				t.Errorf("expected HTTP %d, got %d (body: %s)", tt.wantHTTP, rr.Code, rr.Body.String())
			}
			resp := decodeEnvelope(t, rr)
			if resp.Error.Code != tt.wantCode {
				t.Errorf("expected code %q, got %q", tt.wantCode, resp.Error.Code)
			}
		})
	}
}

// TestHandler_Analyze_TransportError asserts a CKAN connection failure maps to
// ckan_unavailable (502).
func TestHandler_Analyze_TransportError(t *testing.T) {
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := ckan.URL
	ckan.Close() // refuse connections

	cfg := ckanPCConfig(url)
	handler := testHandler(cfg, discardLogger())

	rr := analyzeWithToken(handler, "some-pkg", "tok")
	if rr.Code != http.StatusBadGateway {
		t.Errorf("expected 502, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeCKANUnavailable {
		t.Errorf("expected %q, got %q", codeCKANUnavailable, resp.Error.Code)
	}
}

// TestHandler_Analyze_UnusableCKANBody pins that a CKAN 200 with an unusable body (malformed, or
// no "result" object) is an upstream condition: 502 ckan_unavailable, no admin alert, and an
// unusable_body outcome, distinct from transport.
func TestHandler_Analyze_UnusableCKANBody(t *testing.T) {
	tests := []struct {
		name string
		body string
		// wantDetail is the CKAN client's fixed, non-secret diagnostic. It is
		// spelled out here because it belongs to the log contract (ops dashboards
		// read it), not just to an internal constant in sources.
		wantDetail string
	}{
		{"malformed JSON", `{"success":true,"result":{`, "malformed JSON in package_show response"},
		{"no result object", `{"success":true}`, "package_show response has no 'result' object"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, tt.body)
			}))
			defer ckan.Close()

			var buf bytes.Buffer
			var mu sync.Mutex
			logger := slog.New(slog.NewJSONHandler(&syncWriter{w: &buf, mu: &mu}, nil))
			handler := testHandler(ckanPCConfig(ckan.URL), logger)

			a, alerts := newRecordingAlerter(t, nil)

			body := bytes.NewBufferString(`{"package_id":"garbage-pkg"}`)
			req := httptest.NewRequest("POST", "/api/v1/analyze", body)
			req = withRequestContext(req, "REQ-UNUSABLE", config.DefaultServerContactMessage)
			req = req.WithContext(withAlerter(req.Context(), a))
			req = req.WithContext(context.WithValue(req.Context(), ckanTokenKey, "tok"))
			rr := httptest.NewRecorder()
			handler.analyze(rr, req)

			if rr.Code != http.StatusBadGateway {
				t.Errorf("expected 502, got %d (body: %s)", rr.Code, rr.Body.String())
			}
			envelope := rr.Body.String() // captured before decodeEnvelope consumes it
			resp := decodeEnvelope(t, rr)
			if resp.Error.Code != codeCKANUnavailable {
				t.Errorf("expected code %q, got %q", codeCKANUnavailable, resp.Error.Code)
			}
			// The diagnostic is for ops, not for the client: it must stay out of
			// the envelope, which carries the fixed catalogue message.
			if strings.Contains(envelope, tt.wantDetail) {
				t.Errorf("envelope leaked the CKAN error detail %q; got %s", tt.wantDetail, envelope)
			}

			mu.Lock()
			out := buf.String()
			mu.Unlock()
			if !strings.Contains(out, `"transport_error_class":"unusable_body"`) {
				t.Errorf("expected the unusable_body log class in the CKAN outcome record; got %s", out)
			}
			if strings.Contains(out, `"transport_error_class":"transport"`) {
				t.Errorf("an unusable body must not be logged as a transport failure; got %s", out)
			}
			if !strings.Contains(out, `"ckan_error_detail":"`+tt.wantDetail+`"`) {
				t.Errorf("expected ckan_error_detail %q in the CKAN outcome record; got %s", tt.wantDetail, out)
			}

			// An upstream condition is not a server fault: no admin mail.
			expectNoAlert(t, a, alerts)
		})
	}
}

// TestHandler_Analyze_MissingUpload_ResourceUnreadable asserts a url_type=
// "upload" resource whose backing file is absent on disk maps to
// resource_unreadable (500), not a panic or silent skip.
func TestHandler_Analyze_MissingUpload_ResourceUnreadable(t *testing.T) {
	const resID = "abcdef0123456789" // -> resources/abc/def/0123456789 (no file written)
	resourceURL := fmt.Sprintf("https://ckan.example.org/dataset/x/resource/%s/download/data.csv", resID)
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, fmt.Sprintf(
			`{"success":true,"result":{"name":"p","resources":[`+
				`{"url_type":"upload","url":%q,"name":"data.csv","size":10}]}}`, resourceURL))
	}))
	defer ckan.Close()

	cfg := ckanPCConfig(ckan.URL)
	cfg.CKAN.StoragePath = t.TempDir()
	handler := testHandler(cfg, discardLogger())

	rr := analyzeWithToken(handler, "upload-pkg", "tok")
	if rr.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeResourceUnreadable {
		t.Errorf("expected %q, got %q", codeResourceUnreadable, resp.Error.Code)
	}
}

// TestHandler_Analyze_BodyTooLarge asserts an oversized body is rejected as
// invalid_request (the MaxBytesReader cap).
func TestHandler_Analyze_BodyTooLarge(t *testing.T) {
	handler := testHandler(&config.Config{}, discardLogger())

	huge := `{"package_id":"` + strings.Repeat("a", 8000) + `"}`
	req := httptest.NewRequest("POST", "/api/v1/analyze", bytes.NewBufferString(huge))
	req = withRequestContext(req, "REQ-HUGE", config.DefaultServerContactMessage)
	rr := httptest.NewRecorder()
	handler.analyze(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for oversized body, got %d", rr.Code)
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeInvalidRequest {
		t.Errorf("expected %q, got %q", codeInvalidRequest, resp.Error.Code)
	}
}

// TestHandler_Analyze_Timeout_HungUpstream is the case the timeout exists
// for: CKAN accepts the TCP connection but NEVER responds.
func TestHandler_Analyze_Timeout_HungUpstream(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: runs without -short (merge gate, CI)")
	}
	release := make(chan struct{})
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release // never respond until released
	}))
	// Defers run LIFO: close(release) must happen BEFORE ckan.Close(), otherwise
	// Close() blocks forever waiting on the still-parked handler goroutine.
	defer ckan.Close()
	defer close(release)

	cfg := ckanPCConfig(ckan.URL)
	cfg.Server.RequestTimeoutSeconds = 1
	handler := testHandler(cfg, discardLogger())

	done := make(chan *httptest.ResponseRecorder, 1)
	start := time.Now()
	go func() { done <- analyzeWithToken(handler, "hung-pkg", "tok") }()

	select {
	case rr := <-done:
		elapsed := time.Since(start)
		if rr.Code != http.StatusGatewayTimeout {
			t.Errorf("expected 504 on hung upstream, got %d (body: %s)", rr.Code, rr.Body.String())
		}
		resp := decodeEnvelope(t, rr)
		if resp.Error.Code != codeAnalysisTimeout {
			t.Errorf("expected %q, got %q", codeAnalysisTimeout, resp.Error.Code)
		}
		// Must finish near the 1s budget. A 5s ceiling is generous for CI
		// scheduling jitter yet tight enough to catch a regression that waited on
		// a longer timeout (e.g. a 5s/300s WriteTimeout) instead of the 1s one.
		if elapsed > 5*time.Second {
			t.Errorf("handler did not honor the 1s request timeout: took %v", elapsed)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("handler hung on a non-responding CKAN: request timeout was not enforced on the in-flight call")
	}
}

// TestHandler_Analyze_ClientCancelled_ServiceBusy drives analyze with a
// request context that is ALREADY cancelled (the client went away).
func TestHandler_Analyze_ClientCancelled_ServiceBusy(t *testing.T) {
	ckan := fakeCKAN(t, nil, nil)
	defer ckan.Close()

	handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())

	body := bytes.NewBufferString(`{"package_id":"cancel-pkg"}`)
	req := httptest.NewRequest("POST", "/api/v1/analyze", body)
	req = withRequestContext(req, "REQ-CANCEL", config.DefaultServerContactMessage)
	req = req.WithContext(context.WithValue(req.Context(), ckanTokenKey, "tok"))

	// Pre-cancel the request context: simulate the client disconnecting before /
	// while the analysis runs. The handler's own WithTimeout wraps this cancelled
	// parent, so the derived ctx is cancelled (Canceled, not DeadlineExceeded).
	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	req = req.WithContext(ctx)

	rr := httptest.NewRecorder()
	handler.analyze(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on client cancellation, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeServiceBusy {
		t.Errorf("expected %q on client cancellation (not the 504 deadline branch), got %q", codeServiceBusy, resp.Error.Code)
	}
}

// TestHandler_Analyze_UnknownCKANType_InternalNoLeak: CKAN answers HTTP 200
// with success:false and an UNRECOGNISED error.__type ("Validation Error").
func TestHandler_Analyze_UnknownCKANType_InternalNoLeak(t *testing.T) {
	const leakyType = "Validation Error"
	const leakySecret = "internal-ckan-detail-do-not-leak"
	body := `{"success":false,"error":{"__type":"` + leakyType + `","message":"` + leakySecret + `"}}`
	ckan := statusCKAN(t, http.StatusOK, body, nil, nil)
	defer ckan.Close()

	handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())

	rr := analyzeWithToken(handler, "unknown-type-pkg", "tok")
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 internal_error for an unknown __type, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	resp := decodeEnvelope(t, rr)
	if resp.Error.Code != codeInternalError {
		t.Errorf("expected %q for an unknown CKAN __type, got %q", codeInternalError, resp.Error.Code)
	}
	// The verbose CKAN body must not surface to the client.
	raw := rr.Body.String()
	if strings.Contains(raw, leakyType) {
		t.Errorf("CKAN __type leaked into the client envelope: %s", raw)
	}
	if strings.Contains(raw, leakySecret) {
		t.Errorf("CKAN body detail leaked into the client envelope: %s", raw)
	}
}

// TestHandler_Analyze_MalformedResource_Surfaced: a malformed resource is a
// user-fixable data problem, not a server fault.
func TestHandler_Analyze_MalformedResource_Surfaced(t *testing.T) {
	cases := []struct {
		name      string
		pkg       string
		resources string
		wantLabel string // resource label that must appear in the surfaced message
		wantHints []string
	}{
		{
			name:      "missing url_type and url",
			pkg:       "malformed-pkg",
			resources: `{"name":"broken-resource","size":10}`,
			wantLabel: "broken-resource",
			wantHints: []string{"url_type", "recreate", "reupload"},
		},
		{
			name:      "upload missing required metadata",
			pkg:       "malformed-upload-pkg",
			resources: `{"url_type":"upload","name":"half-upload","size":10}`, // no url
			wantLabel: "half-upload",
			wantHints: []string{"missing required", "recreate", "reupload"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"success":true,"result":{"name":"`+tc.pkg+`","resources":[`+tc.resources+`]}}`)
			}))
			defer ckan.Close()

			handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())

			rr := analyzeWithToken(handler, tc.pkg, "tok")
			if rr.Code != http.StatusUnprocessableEntity {
				t.Fatalf("expected 422 malformed_resource, got %d (body: %s)", rr.Code, rr.Body.String())
			}
			resp := decodeEnvelope(t, rr)
			if resp.Error.Code != codeMalformedResource {
				t.Errorf("expected %q, got %q", codeMalformedResource, resp.Error.Code)
			}
			// The authored message MUST be surfaced: it names the resource and
			// package and tells the user what to do.
			msg := resp.Error.Message
			if !strings.Contains(msg, tc.wantLabel) {
				t.Errorf("surfaced message must name the resource %q; got %q", tc.wantLabel, msg)
			}
			if !strings.Contains(msg, tc.pkg) {
				t.Errorf("surfaced message must name the package %q; got %q", tc.pkg, msg)
			}
			for _, hint := range tc.wantHints {
				if !strings.Contains(msg, hint) {
					t.Errorf("surfaced message missing guidance %q; got %q", hint, msg)
				}
			}
		})
	}
}

func TestWithRequestID_Additive(t *testing.T) {
	in := `{"timestamp":"t","scanned":[],"skipped":[]}`
	out, err := withRequestID([]byte(in), "REQ-XYZ")
	if err != nil {
		t.Fatalf("withRequestID error: %v", err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(out, &obj); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := obj["timestamp"]; !ok {
		t.Error("existing field 'timestamp' was dropped")
	}
	if _, ok := obj["skipped"]; !ok {
		t.Error("existing field 'skipped' was dropped")
	}
	var id string
	if err := json.Unmarshal(obj["request_id"], &id); err != nil || id != "REQ-XYZ" {
		t.Errorf("request_id = %q (err %v), want REQ-XYZ", id, err)
	}

	// The body is spliced, never parsed and re-marshaled: everything after the
	// opening brace must survive byte for byte. A re-marshal would reorder the
	// keys (map marshaling sorts them) and this would fail.
	if !bytes.HasSuffix(out, []byte(in[1:])) {
		t.Errorf("body was rewritten, not spliced: %s", out)
	}
}

// A CKAN that does not answer package_show within ckanRequestTimeoutSeconds is
// unavailable (502 ckan_unavailable) at about that bound, not at the whole
// request budget.
func TestHandler_Analyze_SlowCKAN_TimesOutAsUnavailable(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: runs without -short (merge gate, CI)")
	}
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(release) // runs before slow.Close, unblocking the stub

	pcConfig := ckanPCConfig(slow.URL)
	pcConfig.Server.CKANRequestTimeoutSeconds = 1
	handler := testHandler(pcConfig, discardLogger())

	body := bytes.NewBufferString(`{"package_id": "slow-pkg"}`)
	req := httptest.NewRequest("POST", "/api/v1/analyze", body)
	req = withRequestContext(req, "REQ-SLOWCKAN", config.DefaultServerContactMessage)

	start := time.Now()
	rr := httptest.NewRecorder()
	handler.analyze(rr, req)
	elapsed := time.Since(start)

	if rr.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 ckan_unavailable, got %d (body: %s)", rr.Code, rr.Body.String())
	}
	if resp := decodeEnvelope(t, rr); resp.Error.Code != codeCKANUnavailable {
		t.Errorf("expected code %q, got %q", codeCKANUnavailable, resp.Error.Code)
	}
	if elapsed > 5*time.Second {
		t.Errorf("handler took %s; the 1s CKAN deadline was not enforced", elapsed)
	}
}

// makeBrokenArchiveCKAN serves one uploaded resource whose stored bytes are not the archive
// their name claims, so the engine emits a run diagnostic. It returns the storage root, so a
// caller can assert that path never reaches the response.
func makeBrokenArchiveCKAN(t *testing.T) (*httptest.Server, *config.Config, string) {
	t.Helper()

	storage := t.TempDir()
	server := testkit.FakeCKAN(t, storage, "zip-pkg", "", "",
		testkit.Upload{ID: "abcdef0123456789", Name: "broken.zip", Data: []byte("not a zip at all")})

	cfg, err := config.LoadConfig("../testdata/test_config.toml")
	if err != nil {
		t.Fatalf("load test config: %v", err)
	}
	cfg.Server = &config.ServerConfig{ContactMessage: config.DefaultServerContactMessage, LogClientIP: true}
	cfg.CKAN.URL = server.URL
	cfg.CKAN.Verify = false
	cfg.CKAN.StoragePath = storage
	return server, cfg, storage
}

// TestHandler_Analyze_EngineDiagnosticReachesResponse pins the server wiring of diagnostics:
// one the check engine produced must reach the operator log in raw text and the depositor's
// response as a path-free acknowledgement. It asserts the engine's own text, which parsers' warning does not carry.
func TestHandler_Analyze_EngineDiagnosticReachesResponse(t *testing.T) {
	ckan, pcConfig, storage := makeBrokenArchiveCKAN(t)
	defer ckan.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	handler := testHandler(pcConfig, logger)

	req := httptest.NewRequest("POST", "/api/v1/analyze", bytes.NewBufferString(`{"package_id":"zip-pkg"}`))
	req = withRequestContext(req, "REQ-DIAG", config.DefaultServerContactMessage)
	req = req.WithContext(context.WithValue(req.Context(), ckanTokenKey, "tok"))
	rec := httptest.NewRecorder()
	handler.analyze(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}

	// Provenance: the engine's own diagnostic text reached the operator log.
	if !strings.Contains(logBuf.String(), "archive filelist checks") {
		t.Errorf("engine-returned diagnostic never reached the operator log: %s", logBuf.String())
	}

	body := rec.Body.String()
	if !strings.Contains(body, unscannedReason) {
		t.Errorf("no soft acknowledgement for the unreadable archive: %s", body)
	}
	if strings.Contains(body, storage) {
		t.Errorf("FileStore path leaked into the response: %s", body)
	}

	// The response carries NO raw diagnostics: the report is built with none, so
	// the arrays are empty as a property of the wiring. Asserting the arrays
	// rather than the absence of one substring is what pins that.
	var result struct {
		Errors   []json.RawMessage `json:"errors"`
		Warnings []json.RawMessage `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if len(result.Errors) != 0 || len(result.Warnings) != 0 {
		t.Errorf("raw diagnostics reached the depositor response: errors=%v warnings=%v", result.Errors, result.Warnings)
	}
}

// TestHandler_Analyze_RuleFocusedInResponse pins that the configured rule, not only the check,
// reaches the response, on the finding and in the rules list. The assertion is on the rule name:
// a rule-name regression would show "HasReadme" in both fields.
func TestHandler_Analyze_RuleFocusedInResponse(t *testing.T) {
	ckan, pcConfig, _ := makeBrokenArchiveCKAN(t)
	defer ckan.Close()
	const readmeMessage = "Every package needs a readme at the top level."
	for i := range pcConfig.Rules {
		if pcConfig.Rules[i].Name == "readme-present" {
			pcConfig.Rules[i].Message = readmeMessage
		}
	}

	handler := testHandler(pcConfig, slog.New(slog.NewJSONHandler(io.Discard, nil)))

	req := httptest.NewRequest("POST", "/api/v1/analyze", bytes.NewBufferString(`{"package_id":"zip-pkg"}`))
	req = withRequestContext(req, "REQ-RULES", config.DefaultServerContactMessage)
	req = req.WithContext(context.WithValue(req.Context(), ckanTokenKey, "tok"))
	rec := httptest.NewRecorder()
	handler.analyze(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}

	var response struct {
		Repository struct {
			Findings []struct {
				Check string   `json:"check"`
				Rules []string `json:"rules"`
			} `json:"findings"`
		} `json:"repository"`
		Rules []struct {
			Rule     string `json:"rule"`
			Check    string `json:"check"`
			Findings int    `json:"findings"`
			Message  string `json:"message"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if len(response.Rules) == 0 {
		t.Fatalf("rules is empty: %s", rec.Body.String())
	}

	found := false
	for _, entry := range response.Rules {
		if entry.Rule != "readme-present" {
			continue
		}
		found = true
		if entry.Check != "HasReadme" || entry.Findings != 1 || entry.Message != readmeMessage {
			t.Errorf("rule %q: check = %q, findings = %d, message = %q, want HasReadme, 1, %q", entry.Rule, entry.Check, entry.Findings, entry.Message, readmeMessage)
		}
	}
	if !found {
		t.Errorf("no rules entry for rule \"readme-present\": %s", rec.Body.String())
	}
	// The finding names its rule in the repository block.
	if fs := response.Repository.Findings; len(fs) != 1 || fs[0].Check != "HasReadme" || len(fs[0].Rules) != 1 || fs[0].Rules[0] != "readme-present" {
		t.Errorf("repository findings = %+v, want one HasReadme finding of rule readme-present", fs)
	}
}

// unscannedReason is the response's acknowledgement of a file a diagnostic
// names (checks.UnscannedSkip), as docs/content/docs/server.md promises it.
const unscannedReason = "The file could not be fully scanned."

// TestConvertScanDiagnostics asserts the server split of raw scan diagnostics: one soft skip
// acknowledgement per distinct affected file, and subject-less diagnostics stay log-only.
func TestConvertScanDiagnostics(t *testing.T) {
	var logger model.Logger

	// Two diagnostics for the SAME file, one for another file, one subject-less.
	// data.csv's File is named by its name alone, like a name-only diagnostic's.
	dataCSV := model.File{Path: "data.csv", Name: "data.csv", RelPath: "data.csv"}
	logger.FileWarningOf(dataCSV, "Error getting file info '/nfsmount/ckan/default/resources/aaa/bbb/ccc': stat: permission denied")
	logger.FileWarningOf(dataCSV, "Error reading file '/nfsmount/ckan/default/resources/aaa/bbb/ccc': read: i/o error")
	logger.Warning("CKAN request failed with status code 500")

	// checks.Run hands the handler the run's WHOLE diagnostic set: the three
	// above plus the two name-only ones below. Both classes must be split the
	// same way.
	nameOnly := func(subject, message string) model.Diagnostic {
		return model.Diagnostic{Level: model.DiagError, Message: message, Subject: subject, Timestamp: "2026-08-13T00:00:00Z"}
	}
	diags := append(logger.Drain(),
		nameOnly("archive.zip", "Processing archive 'archive.zip' failed: internal error"),
		nameOnly("broken.zip", "Check IsFreeOfKeywords on file 'broken.zip' failed: internal error"),
	)

	h := testHandler(&config.Config{}, discardLogger())
	soft := h.convertScanDiagnostics(context.Background(), "pkg-x", diags)

	if len(soft) != 3 {
		t.Fatalf("expected 3 deduplicated soft skips, got %d: %v", len(soft), soft)
	}
	subjects := map[string]bool{}
	for _, m := range soft {
		if !m.Skipped {
			t.Errorf("soft acknowledgement must be a skip entry, got %+v", m)
		}
		if m.Content != unscannedReason {
			t.Errorf("soft acknowledgement must use the soft reason, got %+v", m)
		}
		f, ok := m.Source.(model.File)
		if !ok {
			t.Fatalf("soft acknowledgement source must be a File, got %T", m.Source)
		}
		// Known by name only: the name is its path too (the report shows the
		// path relative, never Path).
		if f.Path != f.Name || f.RelPath != f.Name {
			t.Errorf("name-only acknowledgement must be named by its name alone, got %+v", f)
		}
		if strings.Contains(m.Content, "/nfsmount") || strings.Contains(m.Content, "Error") {
			t.Errorf("soft acknowledgement leaks raw diagnostic text: %+v", m)
		}
		subjects[f.Name] = true
	}
	if !subjects["data.csv"] || !subjects["archive.zip"] {
		t.Errorf("expected soft skips for data.csv and archive.zip, got %v", subjects)
	}
	// A name-only diagnostic must be acknowledged exactly like one that
	// carries its File.
	if !subjects["broken.zip"] {
		t.Errorf("name-only diagnostic produced no soft skip, got %v", subjects)
	}
}

// TestConvertScanDiagnostics_SameNameTwoFiles: two files of one display name are two files,
// each acknowledged at its own source; two diagnostics about one file give one acknowledgement.
func TestConvertScanDiagnostics_SameNameTwoFiles(t *testing.T) {
	notesA := model.File{Path: "/store/a/notes.txt", Name: "notes.txt", RelPath: "a/notes.txt", DisplayName: "notes.txt"}
	notesB := model.File{Path: "/store/b/notes.txt", Name: "notes.txt", RelPath: "b/notes.txt", DisplayName: "notes.txt"}
	archive := model.File{Path: "/store/data.zip", Name: "data.zip", RelPath: "data.zip", DisplayName: "data.zip"}
	member := model.NewMember(archive, "data.zip", 1)
	diag := func(f model.File, msg string) model.Diagnostic {
		return model.Diagnostic{Level: model.DiagWarning, Message: msg, Subject: f.GetDisplayName(), File: &f}
	}
	diags := []model.Diagnostic{
		diag(notesA, "first"), diag(notesB, "second"), diag(notesA, "again"),
		diag(archive, "archive"), diag(member, "member"),
	}

	h := testHandler(&config.Config{}, discardLogger())
	soft := h.convertScanDiagnostics(context.Background(), "pkg-x", diags)

	var got []string
	for _, m := range soft {
		f := m.Source.(model.File)
		if m.Content != unscannedReason {
			t.Errorf("acknowledgement text changed: %q", m.Content)
		}
		got = append(got, f.ArchiveName+"|"+f.RelPath)
	}
	want := []string{"|a/notes.txt", "|b/notes.txt", "|data.zip", "data.zip|data.zip"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("acknowledgements = %q, want %q", got, want)
	}
}
