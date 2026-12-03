package server

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
)

func TestNewAlerter_DisabledReturnsNil(t *testing.T) {
	cases := map[string]*config.SMTPConfig{
		"nil cfg":                nil,
		"empty host":             {Host: "", From: "a@b.c", To: []string{"x@y.z"}},
		"whitespace host":        {Host: "   ", From: "a@b.c", To: []string{"x@y.z"}},
		"host but no recipients": {Host: "smtp.example.org", From: "a@b.c"},
	}
	for name, cfg := range cases {
		if a := newAlerter(cfg, discardLogger()); a != nil {
			t.Errorf("%s: expected nil alerter (alerts disabled), got %v", name, a)
		}
	}
}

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

	a.Notify(alertPayload{RequestID: "REQ-1", PackageID: "pkg-1", Code: codeInternalError})
	if p := receiveAlert(t, got); p.RequestID != "REQ-1" || p.PackageID != "pkg-1" || p.Code != codeInternalError {
		t.Errorf("delivered payload = %+v, want REQ-1, pkg-1, %s", p, codeInternalError)
	}
}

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

func TestAlerter_CooldownScope(t *testing.T) {
	now := time.Date(2026, 8, 10, 9, 0, 0, 0, time.UTC)
	a, got := newRecordingAlerter(t, &now)
	notify := func(pkg, code string) {
		a.Notify(alertPayload{RequestID: "REQ-" + pkg, PackageID: pkg, Code: code, Time: now})
	}
	for _, pkg := range []string{"pkg-a", "pkg-b", "", ""} {
		notify(pkg, codeResourceUnreadable)
	}
	for range 3 {
		notify("same-pkg", codeInternalError)
	}

	seen := map[string]int{}
	for range 7 {
		p := receiveAlert(t, got)
		if p.Suppressed != 0 {
			t.Errorf("%s of %q carries a suppression count %d, want 0", p.Code, p.PackageID, p.Suppressed)
		}
		seen[p.Code+" "+p.PackageID]++
	}
	want := map[string]int{
		codeResourceUnreadable + " pkg-a": 1,
		codeResourceUnreadable + " pkg-b": 1,
		codeResourceUnreadable + " ":      2,
		codeInternalError + " same-pkg":   3,
	}
	if !maps.Equal(seen, want) {
		t.Errorf("deliveries = %v, want %v", seen, want)
	}
	expectNoAlert(t, a, got)
}

func TestAlerter_BuildMessage(t *testing.T) {
	a := &alerter{from: "alerts@example.org", to: []string{"admin1@example.org", "admin2@example.org"}}
	p := alertPayload{
		RequestID: "REQ-MSG",
		Method:    "POST",
		Path:      "/api/v1/analyze",
		PackageID: "msg-pkg",
		Code:      codeResourceUnreadable,
		Time:      time.Date(2026, 6, 24, 12, 0, 0, 0, time.UTC),
	}
	msg := a.buildMessage(p)
	for _, want := range []string{
		"From: alerts@example.org", "To: admin1@example.org, admin2@example.org",
		"Subject: [pc-server] resource_unreadable (request REQ-MSG)", "Date: ",
		"code:        resource_unreadable", "request_id:  REQ-MSG", "method:      POST",
		"path:        /api/v1/analyze", "package_id:  msg-pkg",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message missing %q; got:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "suppressed") {
		t.Errorf("no suppression line expected for Suppressed=0; got:\n%s", msg)
	}

	p.Suppressed = 7
	some := a.buildMessage(p)
	if !strings.Contains(some, "suppressed:  7 further occurrences since last alert") {
		t.Errorf("missing suppression line; got:\n%s", some)
	}
	if strings.Count(some, "\r\n") != strings.Count(msg, "\r\n")+1 {
		t.Errorf("suppression must add exactly one line: none=%d some=%d",
			strings.Count(msg, "\r\n"), strings.Count(some, "\r\n"))
	}
}
