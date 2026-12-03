package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

func TestHandler_Health(t *testing.T) {
	rr := httptest.NewRecorder()
	testHandler(&config.Config{}, discardLogger()).health(rr, httptest.NewRequest("GET", "/health", nil))

	var response healthResponse
	if err := json.NewDecoder(rr.Body).Decode(&response); err != nil || rr.Code != http.StatusOK || response.Status != "ok" || response.Timestamp == "" {
		t.Errorf("status %d, body %+v (err %v); want 200 with status ok and a timestamp", rr.Code, response, err)
	}
}

func TestHandler_Analyze_Rejects(t *testing.T) {
	calls := newCKANCalls()
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.record(r.URL.Path) }))
	defer ckan.Close()
	h := testHandler(ckanPCConfig(ckan.URL), discardLogger())
	h.analysisBusyWait = 20 * time.Millisecond
	h.sem <- struct{}{} // an analysis holds the slot
	defer func() { <-h.sem }()

	cases := []struct{ name, body, code string }{
		{"missing package id", `{}`, codeMissingPackage},
		{"invalid JSON", `{invalid json}`, codeInvalidRequest},
		{"body over the size cap", `{"package_id":"` + strings.Repeat("a", 8000) + `"}`, codeInvalidRequest},
		{"name of 1 character", `{"package_id":"a"}`, codeInvalidPackageName},
		{"name of 101 characters", `{"package_id":"` + strings.Repeat("a", 101) + `"}`, codeInvalidPackageName},
		{"uppercase", `{"package_id":"Has-Uppercase"}`, codeInvalidPackageName},
		{"space", `{"package_id":"with space"}`, codeInvalidPackageName},
		{"slash", `{"package_id":"slash/injection"}`, codeInvalidPackageName},
	}
	for _, tc := range cases {
		rr := analyzeVia(http.HandlerFunc(h.analyze), tc.body)
		if code := decodeEnvelope(t, rr).Error.Code; rr.Code != http.StatusBadRequest || code != tc.code {
			t.Errorf("%s: status %d, code %q; want 400 %q", tc.name, rr.Code, code, tc.code)
		}
	}
	if n := calls.count("package_show") + calls.count("package_search"); n != 0 {
		t.Errorf("rejected requests made %d CKAN calls, want 0", n)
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

func TestHandler_Analyze_LinkResourceNamedInNote(t *testing.T) {
	storage := t.TempDir()
	testkit.WriteFile(t, storage+"/resources/abc/def/0123456789", []byte("plain text\n"))
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"success":true,"result":{"name":"mixed-pkg","resources":[`+
			`{"url_type":"upload","url":"https://ckan.example.org/dataset/x/resource/abcdef0123456789/download/notes.txt","name":"notes.txt","size":11},`+
			`{"url_type":null,"url":"https://doi.org/10.25678/0000nn","name":"DOI"}]}}`)
	}))
	defer ckan.Close()
	cfg := ckanPCConfig(ckan.URL)
	cfg.CKAN.StoragePath = storage

	rr := analyzeWithToken(testHandler(cfg, discardLogger()), "mixed-pkg", "tok")
	var doc struct {
		Summary struct {
			Files        int
			FilesSkipped int `json:"files_skipped"`
		}
		Repository struct {
			Skipped []struct{ Type, Reason string }
		}
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil || rr.Code != http.StatusOK {
		t.Fatalf("status %d, body %s: %v", rr.Code, rr.Body.String(), err)
	}
	want := []struct{ Type, Reason string }{{"SkippedResource", "Resource skipped: 'DOI' is not an uploaded file (a link, for example)."}}
	if fmt.Sprint(doc.Repository.Skipped) != fmt.Sprint(want) || doc.Summary.Files != 1 || doc.Summary.FilesSkipped != 0 {
		t.Errorf("repository skipped %v, files %d, files skipped %d; want %v, 1, 0", doc.Repository.Skipped, doc.Summary.Files, doc.Summary.FilesSkipped, want)
	}
}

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
			// CKAN searches with the token's permissions: the probe must carry the caller's own.
			if auth != token && auth != foreignToken && auth != probeOnlyToken {
				t.Errorf("probe Authorization = %q, want the requesting client's token", auth)
			}
			if auth == foreignToken {
				io.WriteString(w, `{"success":true,"result":{"count":0,"results":[]}}`)
				return
			}
			io.WriteString(w, `{"success":true,"result":{"count":1,"results":[`+
				`{"id":"cache-pkg","metadata_modified":"`+mm+`"}]}}`)
			return
		}
		if auth != token {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		io.WriteString(w, `{"success":true,"result":{"name":"cache-pkg","metadata_modified":"`+mm+`","resources":[]}}`)
	}))
	defer ckan.Close()

	logger, logged := captureLogger()
	handler := testHandler(ckanPCConfig(ckan.URL), logger)
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatalf("newResultCache: %v", err)
	}
	handler.cache = cache

	rr1 := analyzeWithToken(handler, "cache-pkg", token)
	if rr1.Code != http.StatusOK {
		t.Fatalf("first: expected 200, got %d (body: %s)", rr1.Code, rr1.Body.String())
	}
	if got := rr1.Header().Get("X-PC-Cache"); got != "miss" {
		t.Errorf("first: X-PC-Cache = %q, want miss", got)
	}
	if got := calls.count("package_search"); got != 0 {
		t.Errorf("first: package_search called %d times, want 0", got)
	}
	if got := calls.count("package_show"); got != 1 {
		t.Errorf("first: package_show called %d times, want 1", got)
	}

	// A distinct request id, so the id-injection check below means something.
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
	for _, key := range []string{"summary", "files", "metadata", "rules"} {
		if len(b1[key]) == 0 {
			t.Errorf("first response has no %q", key)
		}
		if string(b1[key]) != string(b2[key]) {
			t.Errorf("cached %q must equal the original analysis", key)
		}
	}

	if got := calls.count("package_search"); got != 1 {
		t.Errorf("second: package_search called %d times in total, want 1", got)
	}
	if got := calls.count("package_show"); got != 1 {
		t.Errorf("second: package_show called %d times in total, want 1 - a cache hit must not fetch the document", got)
	}

	mu.Lock()
	metadataModified = "2026-07-28T11:11:11.000000" // package changed upstream
	mu.Unlock()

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

	// The search index answers this token while package_show would not: the probe's word stands.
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
	for result, want := range map[string]int{probeResultMatched: 2, probeResultStale: 1, probeResultUnusable: 1} {
		if got := countProbeRecords(t, []byte(logged()), result, "cache-pkg"); got != want {
			t.Errorf("%s probe records = %d, want %d; log: %s", result, got, want, logged())
		}
	}
}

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
					return []model.Message{{Content: "skipped", Source: repo, Kind: model.Skip, Transient: tt.transient}}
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

func TestHandler_Analyze_ProbeFailure_FallsThrough(t *testing.T) {
	calls := newCKANCalls()
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.record(r.URL.Path)
		if isPackageSearch(r) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		io.WriteString(w, `{"success":true,"result":{"name":"probe-pkg","metadata_modified":"2026-07-28T10:00:00.000000","resources":[]}}`)
	}))
	defer ckan.Close()
	logger, logged := captureLogger()
	handler := testHandler(ckanPCConfig(ckan.URL), logger)
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatalf("newResultCache: %v", err)
	}
	handler.cache = cache
	// An entry from before the package changed, so the first request probes.
	if err := cache.put("probe-pkg", "2026-07-27T09:00:00.000000", []byte(`{"stale":"entry"}`)); err != nil {
		t.Fatalf("seeding the stale entry: %v", err)
	}

	for i, want := range []string{"miss", "hit"} {
		rr := analyzeWithToken(handler, "probe-pkg", "tok")
		if rr.Code != http.StatusOK || rr.Header().Get("X-PC-Cache") != want {
			t.Fatalf("request %d: status %d, X-PC-Cache %q; want 200 %s (body: %s)", i+1, rr.Code, rr.Header().Get("X-PC-Cache"), want, rr.Body.String())
		}
		if got := calls.count("package_show"); got != i+1 {
			t.Errorf("request %d: package_show called %d times, want %d - a failed probe falls through", i+1, got, i+1)
		}
	}
	for _, want := range []string{"ckan_probe_failed", `"ckan_action":"package_search"`, `"ckan_action":"package_show"`, `"probe_result":"failed"`} {
		if !strings.Contains(logged(), want) {
			t.Errorf("log lacks %s: %s", want, logged())
		}
	}
	if strings.Contains(logged(), "scan_diagnostic") {
		t.Errorf("a probe failure must not surface as a scan diagnostic, got: %s", logged())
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
		if id, _ := rec["request_id"].(string); rec["package_id"] != packageID || id == "" {
			t.Errorf("%s probe record must name request and package, got %v", probeResult, rec)
		}
	}
	return n
}

func TestHandler_Analyze_CacheDisabled(t *testing.T) {
	calls := newCKANCalls()
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.record(r.URL.Path)
		if isPackageSearch(r) {
			io.WriteString(w, `{"success":true,"result":{"count":1,"results":[{"id":"cold-pkg","metadata_modified":"2026-07-28T10:00:00.000000"}]}}`)
			return
		}
		io.WriteString(w, `{"success":true,"result":{"name":"cold-pkg","metadata_modified":"2026-07-28T10:00:00.000000","resources":[]}}`)
	}))
	defer ckan.Close()

	rr := analyzeWithToken(testHandler(ckanPCConfig(ckan.URL), discardLogger()), "cold-pkg", "tok")
	if rr.Code != http.StatusOK || rr.Header().Get("X-PC-Cache") != "" {
		t.Fatalf("status %d, X-PC-Cache %q; want 200 and no header (body: %s)", rr.Code, rr.Header().Get("X-PC-Cache"), rr.Body.String())
	}
	if search, show := calls.count("package_search"), calls.count("package_show"); search != 0 || show != 1 {
		t.Errorf("package_search %d, package_show %d; want 0 and 1", search, show)
	}
}

func TestHandler_Analyze_CancelledChecks_NotCached(t *testing.T) {
	const pkg, modified = "cancel-cache-pkg", "2026-07-28T10:00:00.000000"
	ckan := testkit.FakeCKAN(t, "", pkg, `"metadata_modified":"`+modified+`"`, "")
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatalf("newResultCache: %v", err)
	}
	req := newAnalyzeRequest(pkg, "tok")
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	ct := checks.CheckType{
		Name:   "cancelling",
		Scopes: checks.ScopesOf(checks.ScopeRepository),
		RunRepository: func(context.Context, model.Repository, *checks.Batch, []*checks.BoundRule) []model.Message {
			cancel() // the client leaves while the checks run
			return nil
		},
	}
	plan := checks.NewPlan(map[checks.Scope][]checks.PlanEntry{checks.ScopeRepository: {{
		Def: &ct, Batch: &checks.Batch{}, Rules: []*checks.BoundRule{{Rule: "cancelling"}},
	}}})
	handler := testHandlerWithPlan(ckanPCConfig(ckan.URL), discardLogger(), plan)
	handler.cache = cache

	rr := httptest.NewRecorder()
	handler.analyze(rr, req.WithContext(ctx))
	if code := decodeEnvelope(t, rr).Error.Code; rr.Code != http.StatusServiceUnavailable || code != codeServiceBusy {
		t.Fatalf("status %d, code %q; want 503 %q", rr.Code, code, codeServiceBusy)
	}
	if _, ok := cache.get(pkg, modified); ok {
		t.Error("cancelled analysis must not write a cache entry")
	}

	handler2 := testHandler(ckanPCConfig(ckan.URL), discardLogger())
	handler2.cache = cache
	if rr := analyzeWithToken(handler2, pkg, "tok"); rr.Code != http.StatusOK || rr.Header().Get("X-PC-Cache") != "miss" {
		t.Fatalf("next request: status %d, X-PC-Cache %q; want 200 miss", rr.Code, rr.Header().Get("X-PC-Cache"))
	}
	if _, ok := cache.get(pkg, modified); !ok {
		t.Error("the uncancelled analysis stored no entry, so the check above proves nothing")
	}
}

func TestHandler_Analyze_TokenForwarding(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	ckan := fakeCKAN(t, &mu, seen)
	defer ckan.Close()
	cfg := ckanPCConfig(ckan.URL)
	cfg.CKAN.Token = "toml-secret"
	handler := testHandler(cfg, discardLogger())
	handler.analysisBusyWait = time.Minute

	want := map[string]string{}
	for i := range 25 {
		token := ""
		if i%2 == 0 {
			token = fmt.Sprintf("token-for-%d", i)
		}
		want[fmt.Sprintf("pkg-%d", i)] = token
	}
	var wg sync.WaitGroup
	for pkg, token := range want {
		wg.Go(func() {
			if rr := analyzeWithToken(handler, pkg, token); rr.Code != http.StatusOK {
				t.Errorf("%s: status %d, want 200 (body: %s)", pkg, rr.Code, rr.Body.String())
			}
		})
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if !maps.Equal(seen, want) {
		t.Errorf("CKAN saw Authorization %v, want %v (empty = anonymous)", seen, want)
	}
}

func TestHandler_Analyze_MetadataInResponse(t *testing.T) {
	var calls int
	var mu sync.Mutex
	ckan := statusCKAN(t, http.StatusOK, `{"success":true,"result":{"name":"meta-pkg","title":"No prefix here",`+
		`"private":false,"status":"complete","resources":[]}}`, &calls, &mu)
	defer ckan.Close()

	rr := analyzeWithToken(testHandler(ckanPCConfig(ckan.URL), discardLogger()), "meta-pkg", "tok")
	var obj struct {
		Metadata []struct {
			Kind, Name string
			Findings   []struct{ Check string }
		}
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &obj); err != nil || rr.Code != http.StatusOK || len(obj.Metadata) == 0 {
		t.Fatalf("status %d, metadata %+v (err %v); body %s", rr.Code, obj.Metadata, err, rr.Body.String())
	}
	ent := obj.Metadata[0]
	found := map[string]bool{}
	for _, f := range ent.Findings {
		found[f.Check] = true
	}
	if ent.Kind != "package" || ent.Name != "meta-pkg" || !found["TitleFormat"] || !found["Required"] {
		t.Errorf("metadata entry %+v, want package meta-pkg with TitleFormat and Required findings", ent)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Errorf("package_show called %d times, want 1", calls)
	}
}

// analyzeWithToken drives the real analyze handler with the given package id and
// token through a request that carries a populated request context.
func analyzeWithToken(handler *handler, packageID, token string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	handler.analyze(rr, newAnalyzeRequest(packageID, token))
	return rr
}

func TestHandler_Analyze_ValidPackageNames(t *testing.T) {
	ckan := fakeCKAN(t, nil, nil)
	defer ckan.Close()
	handler := testHandler(ckanPCConfig(ckan.URL), discardLogger())

	for _, name := range []string{"ab", strings.Repeat("a", 100), "dataset_2024", "f46e74be-1c61-4866-81da-9282c37c0c42"} {
		if rr := analyzeWithToken(handler, name, "tok"); rr.Code != http.StatusOK {
			t.Errorf("valid name %q: status %d, want 200 (body: %s)", name, rr.Code, rr.Body.String())
		}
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

func TestHandler_Analyze_CKANOutcomeMapping(t *testing.T) {
	const upload = `{"success":true,"result":{"name":"some-pkg","resources":[{"url_type":"upload",` +
		`"url":"https://ckan.example.org/dataset/x/resource/abcdef0123456789/download/data.csv","name":"data.csv","size":10}]}}`
	tests := []struct {
		name     string
		status   int // 0: the connection is refused
		body     string
		token    string
		wantHTTP int
		wantCode string
		wantLog  string   // in the ckan_upstream_outcome record
		wantMsg  []string // in the answer's message
		hidden   []string // never in the answer
	}{
		{name: "404", status: 404, token: "tok", wantHTTP: 404, wantCode: codePackageNotFound},
		{name: "401", status: 401, token: "tok", wantHTTP: 401, wantCode: codeInvalidToken},
		{name: "403 with token", status: 403, token: "tok", wantHTTP: 403, wantCode: codeAccessDenied},
		{name: "403 without token", status: 403, wantHTTP: 401, wantCode: codeTokenRequired},
		{name: "500", status: 500, token: "tok", wantHTTP: 502, wantCode: codeCKANUnavailable},
		{name: "429", status: 429, token: "tok", wantHTTP: 502, wantCode: codeCKANUnavailable},
		{name: "200 success:false Authorization Error", status: 200, token: "tok", wantHTTP: 404, wantCode: codePackageNotFound,
			body: `{"success":false,"error":{"__type":"Authorization Error"}}`},
		{name: "200 success:false unknown type", status: 200, token: "tok", wantHTTP: 500, wantCode: codeInternalError,
			body:   `{"success":false,"error":{"__type":"Validation Error","message":"internal-ckan-detail-do-not-leak"}}`,
			hidden: []string{"Validation Error", "internal-ckan-detail-do-not-leak"}},
		{name: "connection refused", token: "tok", wantHTTP: 502, wantCode: codeCKANUnavailable,
			wantLog: `"transport_error_class":"transport"`},
		{name: "unusable body", status: 200, token: "tok", wantHTTP: 502, wantCode: codeCKANUnavailable,
			body:    `{"success":true,"result":{`,
			wantLog: `"transport_error_class":"unusable_body","ckan_error_detail":"malformed JSON in package_show response"`,
			hidden:  []string{"malformed JSON"}},
		{name: "malformed resource", status: 200, token: "tok", wantHTTP: 422, wantCode: codeMalformedResource,
			body:    `{"success":true,"result":{"name":"some-pkg","resources":[{"name":"broken-resource","size":10}]}}`,
			wantMsg: []string{"broken-resource", "some-pkg", "url_type", "recreate", "reupload"}},
		{name: "uploaded file missing from storage", status: 200, token: "tok", wantHTTP: 500, wantCode: codeResourceUnreadable,
			body: upload, wantLog: `"transport_error_class":"resource_unreadable"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls int
			var mu sync.Mutex
			ckan := statusCKAN(t, tt.status, tt.body, &calls, &mu)
			if tt.status == 0 {
				ckan.Close()
			} else {
				defer ckan.Close()
			}
			cfg := ckanPCConfig(ckan.URL)
			cfg.CKAN.StoragePath = t.TempDir()
			logger, logged := captureLogger()
			handler := testHandler(cfg, logger)
			a, alerts := newRecordingAlerter(t, nil)

			req := newAnalyzeRequest("some-pkg", tt.token)
			rr := httptest.NewRecorder()
			handler.analyze(rr, req.WithContext(withAlerter(req.Context(), a)))

			answer := rr.Body.String()
			resp := decodeEnvelope(t, rr).Error
			if rr.Code != tt.wantHTTP || resp.Code != tt.wantCode {
				t.Errorf("status %d, code %q; want %d %q (body: %s)", rr.Code, resp.Code, tt.wantHTTP, tt.wantCode, answer)
			}
			for _, want := range tt.wantMsg {
				if !strings.Contains(resp.Message, want) {
					t.Errorf("message %q must contain %q", resp.Message, want)
				}
			}
			for _, leak := range tt.hidden {
				if strings.Contains(answer, leak) {
					t.Errorf("%q reached the answer: %s", leak, answer)
				}
			}
			if !strings.Contains(logged(), tt.wantLog) {
				t.Errorf("log lacks %s: %s", tt.wantLog, logged())
			}
			mu.Lock()
			if tt.status != 0 && calls != 1 {
				t.Errorf("expected exactly 1 package_show call, got %d", calls)
			}
			mu.Unlock()
			if tt.wantCode == codeInternalError || tt.wantCode == codeResourceUnreadable {
				expectOneAlert(t, a, alerts, tt.wantCode)
			} else {
				expectNoAlert(t, a, alerts)
			}
		})
	}
}

func TestHandler_Analyze_Timeouts(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: runs without -short (merge gate, CI)")
	}
	for _, tc := range []struct {
		name                 string
		request, ckanTimeout int
		wantHTTP             int
		wantCode             string
	}{
		{"request timeout", 1, 10, http.StatusGatewayTimeout, codeAnalysisTimeout},
		{"CKAN timeout", 300, 1, http.StatusBadGateway, codeCKANUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}))
			defer ckan.Close()
			defer close(release) // runs before ckan.Close, unblocking the stub
			cfg := ckanPCConfig(ckan.URL)
			cfg.Server.RequestTimeoutSeconds, cfg.Server.CKANRequestTimeoutSeconds = tc.request, tc.ckanTimeout
			handler := testHandler(cfg, discardLogger())

			start := time.Now()
			rr := analyzeWithToken(handler, "hung-pkg", "tok")
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Errorf("took %s; the 1 s deadline was not enforced", elapsed)
			}
			if code := decodeEnvelope(t, rr).Error.Code; rr.Code != tc.wantHTTP || code != tc.wantCode {
				t.Errorf("status %d, code %q; want %d %q", rr.Code, code, tc.wantHTTP, tc.wantCode)
			}
		})
	}
}

func TestHandler_Analyze_RealConfig(t *testing.T) {
	const readmeMessage = "Every package needs a readme at the top level."
	storage := t.TempDir()
	ckan := testkit.FakeCKAN(t, storage, "zip-pkg", "", "",
		testkit.Upload{ID: "abcdef0123456789", Name: "broken.zip", Data: []byte("not a zip at all")})
	cfg, err := config.LoadConfig("../testdata/test_config.toml")
	if err != nil {
		t.Fatalf("load test config: %v", err)
	}
	cfg.Server = &config.ServerConfig{ContactMessage: config.DefaultServerContactMessage}
	cfg.CKAN.URL, cfg.CKAN.Verify, cfg.CKAN.StoragePath = ckan.URL, false, storage
	for i := range cfg.Rules {
		if cfg.Rules[i].Name == "readme-present" {
			cfg.Rules[i].Message = readmeMessage
		}
	}
	logger, logged := captureLogger()

	rr := analyzeWithToken(testHandler(cfg, logger), "zip-pkg", "tok")
	body := rr.Body.String()
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rr.Code, body)
	}
	if !strings.Contains(logged(), "archive filelist checks") {
		t.Errorf("the engine's diagnostic never reached the log: %s", logged())
	}
	if !strings.Contains(body, "the archive is corrupt or not a valid archive.") || strings.Contains(body, unscannedReason) {
		t.Errorf("want the corrupt archive's own note and no general one: %s", body)
	}
	if strings.Contains(body, storage) {
		t.Errorf("FileStore path leaked into the response: %s", body)
	}

	var response struct {
		Repository struct {
			Findings []struct {
				Check string
				Rules []string
			}
		}
		Rules []struct {
			Rule, Check, Message string
			Findings             int
		}
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &response); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if fs := response.Repository.Findings; len(fs) != 1 || fs[0].Check != "HasReadme" || len(fs[0].Rules) != 1 || fs[0].Rules[0] != "readme-present" {
		t.Errorf("repository findings = %+v, want one HasReadme finding of rule readme-present", fs)
	}
	for _, entry := range response.Rules {
		if entry.Rule == "readme-present" {
			if entry.Check != "HasReadme" || entry.Findings != 1 || entry.Message != readmeMessage {
				t.Errorf("rules entry %+v, want HasReadme, 1 finding, %q", entry, readmeMessage)
			}
			return
		}
	}
	t.Errorf("no rules entry for readme-present: %s", body)
}

const unscannedReason = "Some checks skipped: the file could not be fully checked (details in the server log)."

func TestDiagnosticSkips_SameNameTwoFiles(t *testing.T) {
	notesA := model.File{Path: "/store/a/notes.txt", Name: "notes.txt", RelPath: "a/notes.txt", DisplayName: "notes.txt"}
	notesB := model.File{Path: "/store/b/notes.txt", Name: "notes.txt", RelPath: "b/notes.txt", DisplayName: "notes.txt"}
	archive := model.File{Path: "/store/data.zip", Name: "data.zip", RelPath: "data.zip", DisplayName: "data.zip"}
	member := model.NewMember(archive, "data.zip", 1)
	other := model.NewMember(archive, "other.txt", 1)
	diag := func(f model.File, msg string) model.Diagnostic {
		return model.Diagnostic{Level: model.DiagWarning, Message: msg, Subject: f.Label(), File: &f}
	}
	diags := []model.Diagnostic{
		diag(notesA, "first"), diag(notesB, "second"), diag(notesA, "again"),
		diag(archive, "archive"), diag(member, "member"), diag(other, "other"),
	}

	messages := []model.Message{
		model.NewFinding(notesA, "a finding is no note"),
		model.NewWarning(notesB, model.ContentScan, model.Cause{Reason: model.ReasonTextTruncated, Limit: 1}),
		model.NewSkip(member, model.ContentScan, model.Cause{Reason: model.ReasonBinary}),
	}

	logger, logged := captureLogger()
	soft := testHandler(&config.Config{}, logger).diagnosticSkips(context.Background(), "pkg-x", diags, messages)
	if !strings.Contains(logged(), `"message":"member","archive":"data.zip"`) {
		t.Errorf("the member's log record must name its archive: %s", logged())
	}

	var got []string
	for _, m := range soft {
		f := m.Source.(model.File)
		if m.Content != unscannedReason {
			t.Errorf("acknowledgement text changed: %q", m.Content)
		}
		got = append(got, f.ArchiveName+"|"+f.RelPath)
	}
	want := []string{"|a/notes.txt", "|data.zip", "data.zip|other.txt"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("acknowledgements = %q, want %q", got, want)
	}
}

func TestHandler_Analyze_SlotHeld(t *testing.T) {
	h, _ := contractHandler(t, true)
	var logged func() string
	h.logger, logged = captureLogger()
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	h.cache = cache
	h.analysisBusyWait = 20 * time.Millisecond

	do := func() *httptest.ResponseRecorder { return analyzeWithToken(h, "golden-pkg", "tok") }
	if rr := do(); rr.Code != http.StatusOK || rr.Header().Get("X-PC-Cache") != "miss" {
		t.Fatalf("first request: status %d, X-PC-Cache %q, want 200 miss", rr.Code, rr.Header().Get("X-PC-Cache"))
	}
	if !strings.Contains(logged(), `"analysis_start"`) {
		t.Fatalf("the served request logged no analysis_start:\n%s", logged())
	}

	h.sem <- struct{}{} // an analysis holds the slot
	defer func() { <-h.sem }()
	if rr := do(); rr.Code != http.StatusOK || rr.Header().Get("X-PC-Cache") != "hit" {
		t.Errorf("cache hit while the slot is held: status %d, X-PC-Cache %q, want 200 hit", rr.Code, rr.Header().Get("X-PC-Cache"))
	}
	h.cache = nil
	starts := strings.Count(logged(), `"analysis_start"`)
	rr := do()
	if code := decodeEnvelope(t, rr).Error.Code; rr.Code != http.StatusServiceUnavailable || code != codeServiceBusy || rr.Header().Get("Retry-After") == "" {
		t.Errorf("uncached request while the slot is held: status %d, code %q, Retry-After %q; want 503 %q with Retry-After",
			rr.Code, code, rr.Header().Get("Retry-After"), codeServiceBusy)
	}
	if got := strings.Count(logged(), `"analysis_start"`); got != starts {
		t.Errorf("a busy 503 logged analysis_start:\n%s", logged())
	}
}

// analyzeVia sends one analyze request with body through mw.
func analyzeVia(mw http.Handler, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/api/v1/analyze", strings.NewReader(body))
	req = withRequestContext(req, "REQ-SLOT", config.DefaultServerContactMessage)
	rr := httptest.NewRecorder()
	mw.ServeHTTP(rr, req)
	return rr
}

func TestHandler_Analyze_DeadlineDuringSlotWait(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: runs without -short (merge gate, CI)")
	}
	h, _ := contractHandler(t, false)
	var logged func() string
	h.logger, logged = captureLogger()
	h.pcConfig.Server.RequestTimeoutSeconds = 1
	h.analysisBusyWait = time.Minute
	h.limiter = newRateLimiter(1, 1, 100)
	mw := h.rateLimit(http.HandlerFunc(h.analyze))

	h.sem <- struct{}{} // an analysis holds the slot past the deadline
	freed := make(chan struct{})
	time.AfterFunc(1500*time.Millisecond, func() { <-h.sem; close(freed) })

	rr := analyzeVia(mw, `{"package_id":"golden-pkg"}`)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("deadline during the wait: status %d, want 503", rr.Code)
	}
	if got := decodeEnvelope(t, rr).Error.Code; got != codeServiceBusy {
		t.Errorf("code %q, want %q", got, codeServiceBusy)
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Error("no Retry-After on the busy answer")
	}
	for _, event := range []string{`"analysis_start"`, `"analysis_cancelled"`, "CKAN"} {
		if strings.Contains(logged(), event) {
			t.Errorf("a request turned away at its deadline logged %s:\n%s", event, logged())
		}
	}

	<-freed
	if rr := analyzeVia(mw, `{"package_id":"golden-pkg"}`); rr.Code != http.StatusOK {
		t.Errorf("request after the refunded one: status %d, want 200", rr.Code)
	}
}

// The server's response body: the report document, compact. Rewrite the
// golden with `go test ./server -run TestServerBodyGolden -update`.

// serverNotes name the known flaws where the server golden shows them.
var serverNotes = []testkit.Note{
	{After: `"files": [`, Contains: `"name": "results.csv"`,
		Text: "two CKAN resources named results.csv have the same name and path; only their order (by FileStore path) tells them apart (plan-output-json.md, open point 1)."},
}

// fixturePaths is every File.Path the fixture hands the server: its files,
// PDFs, message sources and diagnostic files.
func fixturePaths(f testkit.Fixture) []string {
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

func TestServerBodyGolden(t *testing.T) {
	handler, storage := contractHandler(t, false)
	rr := analyzeWithToken(handler, "golden-pkg", "tok")
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d, body %s", rr.Code, rr.Body.String())
	}
	// Anywhere in the body, texts included: no input path, no FileStore
	// path, no resource id.
	leaks := append(fixturePaths(testkit.Build()), storage, contractResourceID, "/scan/", "/store/", `"path":"/`, `"archive":"/`)
	for _, leak := range leaks {
		if bytes.Contains(rr.Body.Bytes(), []byte(leak)) {
			t.Errorf("%q reached the response: %s", leak, rr.Body.String())
		}
	}
	ordered, err := testkit.OrderedJSON(rr.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	testkit.Golden(t, "testdata/body.golden", string(ordered), serverNotes)
}
