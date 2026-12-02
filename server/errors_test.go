package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
)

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
