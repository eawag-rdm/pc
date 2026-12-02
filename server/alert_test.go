package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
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

// TestNewAlerter_DisabledReturnsNil asserts admin alerts are disabled (nil
// alerter) for every "not configured" shape: nil cfg, empty host, or host set
// but no recipients.
func TestNewAlerter_DisabledReturnsNil(t *testing.T) {
	cases := []struct {
		name string
		cfg  *config.SMTPConfig
	}{
		{"nil cfg", nil},
		{"empty host", &config.SMTPConfig{Host: "", From: "a@b.c", To: []string{"x@y.z"}}},
		{"whitespace host", &config.SMTPConfig{Host: "   ", From: "a@b.c", To: []string{"x@y.z"}}},
		{"host but no recipients", &config.SMTPConfig{Host: "smtp.example.org", From: "a@b.c", To: nil}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if a := newAlerter(tc.cfg, discardLogger()); a != nil {
				t.Errorf("expected nil alerter (alerts disabled) for %q, got %v", tc.name, a)
			}
		})
	}
}

// TestNewAlerter_EnabledStartsWorker asserts a valid config produces a live
// alerter that delivers an enqueued payload to its send, carrying the exact
// non-secret fields.
func TestNewAlerter_EnabledStartsWorker(t *testing.T) {
	a := newAlerter(&config.SMTPConfig{
		Host: "smtp.example.org",
		Port: 25,
		From: "alerts@example.org",
		To:   []string{"admin@example.org"},
	}, discardLogger())
	if a == nil {
		t.Fatal("expected a non-nil alerter for a valid config")
	}
	defer a.Close()

	got := make(chan alertPayload, 1)
	a.send = func(p alertPayload) error {
		got <- p
		return nil
	}

	want := alertPayload{RequestID: "REQ-1", Method: "POST", Path: "/api/v1/analyze", PackageID: "pkg-1", Code: codeInternalError, Time: time.Now()}
	a.Notify(want)

	select {
	case p := <-got:
		if p.RequestID != want.RequestID {
			t.Errorf("RequestID = %q, want %q", p.RequestID, want.RequestID)
		}
		if p.Code != want.Code {
			t.Errorf("Code = %q, want %q", p.Code, want.Code)
		}
		if p.PackageID != want.PackageID {
			t.Errorf("PackageID = %q, want %q", p.PackageID, want.PackageID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("alert was never delivered to send")
	}
}

// TestAlerter_NotifyDeliversPayload asserts Notify hands the exact payload to
// the (fake) send via the worker, and Close drains it.
func TestAlerter_NotifyDeliversPayload(t *testing.T) {
	got := make(chan alertPayload, 1)
	a := newTestAlerter(t, func(p alertPayload) error {
		got <- p
		return nil
	}, nil)

	want := alertPayload{RequestID: "REQ-42", Method: "GET", Path: "/x", PackageID: "the-pkg", Code: codeResourceUnreadable, Time: time.Now()}
	a.Notify(want)

	select {
	case p := <-got:
		if p.RequestID != "REQ-42" || p.Code != codeResourceUnreadable || p.PackageID != "the-pkg" {
			t.Errorf("delivered payload mismatch: got %+v", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("payload was never delivered")
	}

	a.Close()
}

// TestAlerter_CloseDrainsAndIsIdempotent asserts Close waits for the worker to
// finish in-flight work and is safe to call twice (no double-close panic).
func TestAlerter_CloseDrainsAndIsIdempotent(t *testing.T) {
	var delivered int
	done := make(chan struct{}, 4)
	a := newTestAlerter(t, func(p alertPayload) error {
		delivered++
		done <- struct{}{}
		return nil
	}, nil)

	a.Notify(alertPayload{RequestID: "REQ-A", Code: codeInternalError})
	a.Notify(alertPayload{RequestID: "REQ-B", Code: codeInternalError})

	// Wait for both deliveries so the count is deterministic before Close.
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("alert was never delivered")
		}
	}

	a.Close()
	a.Close() // idempotent: a second Close must not panic on a re-closed channel.

	if delivered != 2 {
		t.Errorf("expected 2 deliveries, got %d", delivered)
	}
}

// TestAlerter_ResourceUnreadableCooldown pins the noise cap: a package missing from storage
// alerts once per window, and the next delivered alert reports how many were swallowed.
func TestAlerter_ResourceUnreadableCooldown(t *testing.T) {
	now := time.Date(2026, 8, 10, 9, 0, 0, 0, time.UTC)
	a, got := newRecordingAlerter(t, &now)

	unreadable := func(reqID string) alertPayload {
		return alertPayload{RequestID: reqID, Method: "POST", Path: "/api/v1/analyze",
			PackageID: "broken-pkg", Code: codeResourceUnreadable, Time: now}
	}

	// First fault delivers immediately, with nothing suppressed yet.
	a.Notify(unreadable("REQ-1"))
	first := receiveAlert(t, got)
	if first.RequestID != "REQ-1" {
		t.Errorf("first delivery = %q, want REQ-1", first.RequestID)
	}
	if first.Suppressed != 0 {
		t.Errorf("first delivery Suppressed = %d, want 0", first.Suppressed)
	}

	// Two more inside the window: both swallowed, nothing delivered.
	now = now.Add(10 * time.Minute)
	a.Notify(unreadable("REQ-2"))
	now = now.Add(10 * time.Minute)
	a.Notify(unreadable("REQ-3"))
	expectNoAlert(t, a, got)

	// Past the window the next fault delivers again and reports the tally.
	now = now.Add(config.AlertCooldown)
	a.Notify(unreadable("REQ-4"))
	second := receiveAlert(t, got)
	if second.RequestID != "REQ-4" {
		t.Errorf("second delivery = %q, want REQ-4", second.RequestID)
	}
	if second.Suppressed != 2 {
		t.Errorf("second delivery Suppressed = %d, want 2", second.Suppressed)
	}

	// The counter is read AND reset at gate-pass time: the delivery after the
	// following window must not re-report the same two.
	now = now.Add(config.AlertCooldown)
	a.Notify(unreadable("REQ-5"))
	third := receiveAlert(t, got)
	if third.Suppressed != 0 {
		t.Errorf("third delivery Suppressed = %d, want 0 (counter must reset)", third.Suppressed)
	}
}

// TestAlerter_CooldownIsPerPackage asserts the window is keyed on the
// package, so one noisy dataset can never mute a DIFFERENT dataset's first
// fault.
func TestAlerter_CooldownIsPerPackage(t *testing.T) {
	now := time.Date(2026, 8, 10, 9, 0, 0, 0, time.UTC)
	a, got := newRecordingAlerter(t, &now)

	for _, pkg := range []string{"pkg-a", "pkg-b", "", ""} {
		a.Notify(alertPayload{RequestID: "REQ-" + pkg, PackageID: pkg,
			Code: codeResourceUnreadable, Time: now})
	}

	seen := map[string]int{}
	for i := 0; i < 4; i++ {
		seen[receiveAlert(t, got).PackageID]++
	}
	if seen["pkg-a"] != 1 || seen["pkg-b"] != 1 {
		t.Errorf("expected one delivery per distinct package, got %v", seen)
	}
	if seen[""] != 2 {
		t.Errorf("expected both empty-package faults delivered (no shared bucket), got %d", seen[""])
	}
	expectNoAlert(t, a, got)
}

// TestAlerter_InternalErrorNeverSuppressed pins the hard rule: only
// resource_unreadable is deduplicated.
func TestAlerter_InternalErrorNeverSuppressed(t *testing.T) {
	now := time.Date(2026, 8, 10, 9, 0, 0, 0, time.UTC)
	a, got := newRecordingAlerter(t, &now)

	const n = 3
	for i := 0; i < n; i++ {
		a.Notify(alertPayload{RequestID: fmt.Sprintf("REQ-%d", i), PackageID: "same-pkg",
			Code: codeInternalError, Time: now})
	}
	for i := 0; i < n; i++ {
		p := receiveAlert(t, got)
		if p.Suppressed != 0 {
			t.Errorf("internal_error must never carry a suppression count, got %d", p.Suppressed)
		}
	}
	expectNoAlert(t, a, got)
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

// TestAlerter_BuildMessage_SuppressedLine asserts the suppression tally is
// rendered as exactly one extra line, and only when there is something to
// report (an alert with nothing suppressed must look exactly as before).
func TestAlerter_BuildMessage_SuppressedLine(t *testing.T) {
	a := &alerter{
		from:   "alerts@example.org",
		to:     []string{"admin@example.org"},
		addr:   "smtp.example.org:25",
		logger: discardLogger(),
	}
	base := alertPayload{
		RequestID: "REQ-SUP", Method: "POST", Path: "/api/v1/analyze",
		PackageID: "broken-pkg", Code: codeResourceUnreadable,
		Time: time.Date(2026, 8, 10, 9, 0, 0, 0, time.UTC),
	}

	none := a.buildMessage(base)
	if strings.Contains(none, "suppressed") {
		t.Errorf("no suppression line expected for Suppressed=0; got:\n%s", none)
	}

	base.Suppressed = 7
	some := a.buildMessage(base)
	if !strings.Contains(some, "suppressed:  7 further occurrences since last alert") {
		t.Errorf("missing suppression line; got:\n%s", some)
	}
	if strings.Count(some, "\r\n") != strings.Count(none, "\r\n")+1 {
		t.Errorf("suppression must add exactly one line: none=%d some=%d",
			strings.Count(none, "\r\n"), strings.Count(some, "\r\n"))
	}
}

// TestAlerter_BuildMessage asserts the rendered mail carries the documented
// non-secret fields and required RFC 5322 headers with CRLF line endings, and
// that it leaks nothing it was never given.
func TestAlerter_BuildMessage(t *testing.T) {
	a := &alerter{
		from:   "alerts@example.org",
		to:     []string{"admin1@example.org", "admin2@example.org"},
		addr:   "smtp.example.org:25",
		logger: discardLogger(),
	}
	p := alertPayload{
		RequestID: "REQ-MSG",
		Method:    "POST",
		Path:      "/api/v1/analyze",
		PackageID: "msg-pkg",
		Code:      codeInternalError,
		Time:      time.Date(2026, 6, 24, 12, 0, 0, 0, time.UTC),
	}
	msg := a.buildMessage(p)

	// Required headers.
	for _, h := range []string{"From: ", "To: ", "Subject: ", "Date: "} {
		if !strings.Contains(msg, h) {
			t.Errorf("message missing %q header; got:\n%s", h, msg)
		}
	}
	// CRLF line endings (and not bare LF without CR).
	if !strings.Contains(msg, "\r\n") {
		t.Error("message must use CRLF line endings")
	}
	if strings.Contains(strings.ReplaceAll(msg, "\r\n", ""), "\n") {
		t.Error("message contains a bare LF not preceded by CR")
	}

	// The documented fields must all be present.
	for _, want := range []string{
		p.Code, p.RequestID, p.PackageID, p.Method, p.Path,
		"code:", "request_id:", "package_id:", a.from, a.to[0], a.to[1],
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message missing expected content %q; got:\n%s", want, msg)
		}
	}

	// It must NOT carry any secret: no token field and no Authorization header.
	for _, bad := range []string{"token", "Authorization", "Bearer"} {
		if strings.Contains(msg, bad) {
			t.Errorf("message unexpectedly contains %q; got:\n%s", bad, msg)
		}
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

// TestRenderError_AlertsOnlyOnServerFaults asserts writeError fires exactly
// one admin alert for the server-fault codes (internal_error,
// resource_unreadable) and NONE for non-faults (a 4xx and analysis_timeout).
func TestRenderError_AlertsOnlyOnServerFaults(t *testing.T) {
	alerts := []struct {
		name      string
		code      string
		wantAlert bool
	}{
		{"internal_error fires", codeInternalError, true},
		{"resource_unreadable fires", codeResourceUnreadable, true},
		{"missing_package (4xx) does not fire", codeMissingPackage, false},
		{"analysis_timeout does not fire", codeAnalysisTimeout, false},
	}
	for _, tc := range alerts {
		t.Run(tc.name, func(t *testing.T) {
			a, got := newRecordingAlerter(t, nil)

			req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
			req = withRequestContext(req, "REQ-"+tc.code, config.DefaultServerContactMessage)
			req = req.WithContext(withAlerter(req.Context(), a))
			rr := httptest.NewRecorder()

			writeError(rr, req, tc.code)

			if tc.wantAlert {
				expectOneAlert(t, a, got, tc.code)
			} else {
				expectNoAlert(t, a, got)
			}
		})
	}
}

// TestRenderError_CooldownGateSeesPackageID pins that the resource_unreadable cooldown is keyed
// on the package id, which only the access-log middleware's holder provides. Without it every
// payload carries "" and the cooldown silently does nothing.
func TestRenderError_CooldownGateSeesPackageID(t *testing.T) {
	now := time.Date(2026, 8, 10, 9, 0, 0, 0, time.UTC)
	a, got := newRecordingAlerter(t, &now)

	fault := func() {
		req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
		req = withRequestContext(req, "REQ-COOLDOWN", config.DefaultServerContactMessage)
		req = req.WithContext(withAlerter(req.Context(), a))
		// Exactly what accessLog installs and analyze writes in production.
		req = withPackageIDHolder(req)
		setPackageID(req, "broken-pkg")
		writeError(httptest.NewRecorder(), req, codeResourceUnreadable)
	}

	fault()
	now = now.Add(time.Minute)
	fault()

	select {
	case p := <-got:
		if p.PackageID != "broken-pkg" {
			t.Errorf("alert PackageID = %q, want \"broken-pkg\" (the holder must reach renderError)", p.PackageID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected one resource_unreadable alert, got none")
	}
	// The second fault is inside the window: the gate must have swallowed it.
	expectNoAlert(t, a, got)
}

// TestRecover_PanicFiresExactlyOneAlert pins that a panic recovered by recoverPanics fires
// exactly one internal_error alert: a second direct Notify would double-send.
func TestRecover_PanicFiresExactlyOneAlert(t *testing.T) {
	a, got := newRecordingAlerter(t, nil)

	h := &handler{logger: discardLogger(), contactMsg: config.DefaultServerContactMessage, alerter: a}

	boom := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("kaboom")
	})
	// Production chain order: recoverPanics wraps requestContext (which generates the id
	// and also stashes the alerter for the non-panic path).
	chain := h.recoverPanics(h.requestContext(boom))

	req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	rr := httptest.NewRecorder()
	chain.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 after recovered panic, got %d", rr.Code)
	}
	expectOneAlert(t, a, got, codeInternalError)
}
