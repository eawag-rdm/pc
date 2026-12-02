package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers/pdf"
	"github.com/eawag-rdm/pc/sources"
	"github.com/eawag-rdm/pc/testkit"
)

// newTestAlerter builds an alerter with the worker started and a caller-supplied send wired
// before the worker can read it. A non-nil clock replaces the wall clock for the cooldown gate,
// so a window can be crossed without sleeping.
func newTestAlerter(t *testing.T, send func(alertPayload) error, clock *time.Time) *alerter {
	t.Helper()
	a := &alerter{
		from:   "alerts@example.org",
		to:     []string{"admin@example.org"},
		addr:   "smtp.example.org:25",
		logger: discardLogger(),
		send:   send,
		queue:  make(chan alertPayload, config.AlertQueue),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	if clock != nil {
		a.dedup.now = func() time.Time { return *clock }
	}
	go a.worker()
	t.Cleanup(a.Close)
	return a
}

// newRecordingAlerter is newTestAlerter with a send that records every delivered
// payload to the returned channel instead of mailing it.
func newRecordingAlerter(t *testing.T, clock *time.Time) (*alerter, <-chan alertPayload) {
	t.Helper()
	got := make(chan alertPayload, 8)
	a := newTestAlerter(t, func(p alertPayload) error {
		got <- p
		return nil
	}, clock)
	return a, got
}

// receiveAlert waits for the next delivered alert.
func receiveAlert(t *testing.T, got <-chan alertPayload) alertPayload {
	t.Helper()
	select {
	case p := <-got:
		return p
	case <-time.After(2 * time.Second):
		t.Fatal("expected an alert delivery, got none")
		return alertPayload{}
	}
}

// expectOneAlert asserts the next alert on got carries wantCode and no second
// one is pending.
func expectOneAlert(t *testing.T, a *alerter, got <-chan alertPayload, wantCode string) {
	t.Helper()
	if p := receiveAlert(t, got); p.Code != wantCode {
		t.Errorf("alert code = %q, want %q", p.Code, wantCode)
	}
	expectNoAlert(t, a, got)
}

// expectNoAlert asserts no alert is pending on got, without waiting out a window: Notify queues
// synchronously and one worker delivers in order, so a flush alert sent now arrives after any queued one.
func expectNoAlert(t *testing.T, a *alerter, got <-chan alertPayload) {
	t.Helper()
	a.Notify(alertPayload{RequestID: "REQ-FLUSH", Code: codeInternalError})
	if p := receiveAlert(t, got); p.RequestID != "REQ-FLUSH" {
		t.Errorf("expected no alert, got %+v", p)
	}
}

// TestMain hands over to the PDF worker loop when the binary was re-executed as a worker.
// Without the handover the pool refuses to start workers, so a PDF added later would be
// acknowledged as an unavailable engine while the suite stayed green.
func TestMain(m *testing.M) {
	pdf.RunWorker()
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

// decodeEnvelope decodes the standard error envelope.
func decodeEnvelope(t *testing.T, rr *httptest.ResponseRecorder) errorResponse {
	t.Helper()
	var resp errorResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode envelope: %v", err)
	}
	return resp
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

func newAnalyzeRequest(packageID, token string) *http.Request {
	body := bytes.NewBufferString(`{"package_id":` + mustJSON(packageID) + `}`)
	req := httptest.NewRequest("POST", "/api/v1/analyze", body)
	req = withRequestContext(req, "REQ-"+packageID, config.DefaultServerContactMessage)
	if token != "" {
		req = req.WithContext(context.WithValue(req.Context(), ckanTokenKey, token))
	}
	return req
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// syncWriter serializes concurrent writes to the underlying buffer for tests.
type syncWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// trackedKeys returns the number of per-client counters (test helper).
func (rl *rateLimiter) trackedKeys() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.perIP)
}

// rateTestHandler builds a handler whose limiter/semaphore come from the given
// [server] config, with a capturing JSON logger.
func rateTestHandler(t *testing.T, srv *config.ServerConfig) (*handler, *bytes.Buffer, *sync.Mutex) {
	t.Helper()
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&syncWriter{w: &buf, mu: &mu}, nil))
	h := testHandler(&config.Config{Server: srv}, logger)
	return h, &buf, &mu
}

// inAnalysisSlot runs inner in the analysis slot, the way analyze runs an
// analysis.
func inAnalysisSlot(h *handler, inner http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		release, ok := h.enterAnalysisSlot(r.Context(), w, r)
		if !ok {
			return
		}
		defer release()
		inner.ServeHTTP(w, r)
	})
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
func fixturePlan(f testkit.Fixture) *checks.Plan {
	var order []string
	byCheck := map[string][]model.Message{}
	for _, m := range f.Messages {
		if _, isMeta := m.Source.(*model.Entity); isMeta {
			continue
		}
		if _, seen := byCheck[m.Check]; !seen {
			order = append(order, m.Check)
		}
		byCheck[m.Check] = append(byCheck[m.Check], m)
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
							batch.Logger().WarnFile(*d.File, "%s", d.Message)
						} else {
							batch.Logger().Warn("%s", d.Message)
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
	f := testkit.Build()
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
