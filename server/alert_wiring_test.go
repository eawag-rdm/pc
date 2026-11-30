package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
)

// expectOneAlert asserts the next alert on got carries wantCode and no second
// one is pending.
func expectOneAlert(t *testing.T, a *alerter, got <-chan alertPayload, wantCode string) {
	t.Helper()
	if p := receiveAlert(t, got); p.Code != wantCode {
		t.Errorf("alert code = %q, want %q", p.Code, wantCode)
	}
	expectNoAlert(t, a, got)
}

// expectNoAlert asserts no alert is pending on got, without waiting out a
// window: Notify queues synchronously and the one worker delivers in queue
// order, so once a flush alert sent now comes back, any alert queued before
// it has arrived first.
func expectNoAlert(t *testing.T, a *alerter, got <-chan alertPayload) {
	t.Helper()
	a.Notify(alertPayload{RequestID: "REQ-FLUSH", Code: CodeInternalError})
	if p := receiveAlert(t, got); p.RequestID != "REQ-FLUSH" {
		t.Errorf("expected no alert, got %+v", p)
	}
}

// TestRenderError_AlertsOnlyOnServerFaults asserts writeError fires exactly one
// admin alert for the server-fault codes (internal_error, resource_unreadable)
// and NONE for non-faults (a 4xx and analysis_timeout). The alert is driven via
// a request whose context carries the alerter, exactly as RequestContext stashes
// it in production.
func TestRenderError_AlertsOnlyOnServerFaults(t *testing.T) {
	alerts := []struct {
		name      string
		code      string
		wantAlert bool
	}{
		{"internal_error fires", CodeInternalError, true},
		{"resource_unreadable fires", CodeResourceUnreadable, true},
		{"missing_package (4xx) does not fire", CodeMissingPackage, false},
		{"analysis_timeout does not fire", CodeAnalysisTimeout, false},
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

// TestRenderError_CooldownGateSeesPackageID pins the ACTIVATION path of the
// resource_unreadable cooldown: renderError keys the alert on getPackageID(r),
// which answers only when the access-log middleware installed the package-id
// holder and the handler wrote into it. Without that plumbing every payload
// carries "" - which fails open past the gate - and the cooldown is silently a
// no-op. Two faults for the same package must therefore yield exactly ONE alert,
// carrying the package id.
func TestRenderError_CooldownGateSeesPackageID(t *testing.T) {
	now := time.Date(2026, 8, 10, 9, 0, 0, 0, time.UTC)
	a, got := newRecordingAlerter(t, &now)

	fault := func() {
		req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
		req = withRequestContext(req, "REQ-COOLDOWN", config.DefaultServerContactMessage)
		req = req.WithContext(withAlerter(req.Context(), a))
		// Exactly what AccessLog installs and Analyze writes in production.
		req = withPackageIDHolder(req)
		setPackageID(req, "broken-pkg")
		writeError(httptest.NewRecorder(), req, CodeResourceUnreadable)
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

// TestRenderError_NoAlerterIsNoOp asserts renderError does not panic and simply
// skips alerting when the request context carries no alerter (e.g. a handler
// exercised in isolation). alerterFromContext returns nil; Notify is nil-safe.
func TestRenderError_NoAlerterIsNoOp(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	req = withRequestContext(req, "REQ-NOALERTER", config.DefaultServerContactMessage)
	rr := httptest.NewRecorder()

	// Must not panic even though no alerter is in the context.
	writeError(rr, req, CodeInternalError)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rr.Code)
	}
}

// TestRecover_PanicFiresExactlyOneAlert asserts a panicking downstream handler
// recovered by h.Recover fires exactly one internal_error alert. Recover is the
// outermost middleware, so the alert path depends on Recover stashing h.alerter
// onto the original request before writeError runs. Exactly-once matters: a
// second direct Notify would double-send.
func TestRecover_PanicFiresExactlyOneAlert(t *testing.T) {
	a, got := newRecordingAlerter(t, nil)

	h := &Handler{logger: discardLogger(), contactMsg: config.DefaultServerContactMessage, alerter: a}

	boom := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("kaboom")
	})
	// Production chain order: Recover wraps RequestContext (which generates the id
	// and also stashes the alerter for the non-panic path).
	chain := h.Recover(h.RequestContext(boom))

	req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	rr := httptest.NewRecorder()
	chain.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 after recovered panic, got %d", rr.Code)
	}
	expectOneAlert(t, a, got, CodeInternalError)
}
