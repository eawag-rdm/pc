package server

import (
	"encoding/json"
	"net/http"
	"time"
)

// Error codes for the fixed error catalogue (§3). Every failure rendered to a
// client uses exactly one of these codes.
const (
	codeMissingPackage     = "missing_package"
	codeInvalidPackageName = "invalid_package_name"
	codeInvalidRequest     = "invalid_request"
	codeInvalidToken       = "invalid_token"
	codeTokenRequired      = "token_required"
	codeAccessDenied       = "access_denied"
	codeClientNotAllowed   = "client_not_allowed"
	codePackageNotFound    = "package_not_found"
	codeNotFound           = "not_found"
	codeMethodNotAllowed   = "method_not_allowed"
	codeRateLimited        = "rate_limited"
	codeServiceBusy        = "service_busy"
	codeServiceNotReady    = "service_not_ready"
	codeServerRestarting   = "server_restarting"
	codeCKANUnavailable    = "ckan_unavailable"
	codeMalformedResource  = "malformed_resource"
	codeAnalysisTimeout    = "analysis_timeout"
	codeResourceUnreadable = "resource_unreadable"
	codeInternalError      = "internal_error"
)

// catalogueEntry is a fixed mapping from an error code to its HTTP status and
// non-technical, English, client-facing message.
type catalogueEntry struct {
	Status  int
	Message string
}

// errorCatalogue is the single source of truth for client-facing error
// responses (§3). Messages are intentionally non-technical: raw errors, CKAN
// bodies, URLs and file paths are kept out and logged instead.
var errorCatalogue = map[string]catalogueEntry{
	codeMissingPackage:     {http.StatusBadRequest, "Please provide a dataset name."},
	codeInvalidPackageName: {http.StatusBadRequest, "That dataset name contains characters CKAN doesn't allow. Please check the name and try again."},
	codeInvalidRequest:     {http.StatusBadRequest, "Your request was malformed. Please check it and try again."},
	codeInvalidToken:       {http.StatusUnauthorized, "The access token wasn't accepted. Please check that it's correct and hasn't expired."},
	codeTokenRequired:      {http.StatusUnauthorized, "This dataset isn't publicly readable and no access token was provided. Please pass your access token - you can create one in your CKAN user profile."},
	codeAccessDenied:       {http.StatusForbidden, "Your token doesn't have permission to read this dataset."},
	codeClientNotAllowed:   {http.StatusForbidden, "This client isn't authorized to use this service."},
	codePackageNotFound:    {http.StatusNotFound, "We couldn't find a dataset with that name. Either the name is misspelled, or it's private - make it public in CKAN, or provide your access token to that package."},
	codeNotFound:           {http.StatusNotFound, "There's nothing at this URL. Please check the endpoint path."},
	codeMethodNotAllowed:   {http.StatusMethodNotAllowed, "This endpoint doesn't support that HTTP method."},
	codeRateLimited:        {http.StatusTooManyRequests, "You've reached the limit of analyses for this hour. Please try again later."},
	codeServiceBusy:        {http.StatusServiceUnavailable, "The analysis service is busy right now. Please try again in a minute. If this keeps happening, contact us."},
	codeServiceNotReady:    {http.StatusServiceUnavailable, "The service isn't ready yet (the data repository or storage is unavailable). Please try again shortly."},
	codeServerRestarting:   {http.StatusServiceUnavailable, "The service is restarting. Please try again in a moment."},
	codeCKANUnavailable:    {http.StatusBadGateway, "The data repository is unavailable or returned an unusable response. This is usually temporary - please try again shortly."},
	codeMalformedResource:  {http.StatusUnprocessableEntity, "A resource in this dataset is malformed and can't be processed. Please check the dataset and try again."},
	codeAnalysisTimeout:    {http.StatusGatewayTimeout, "The analysis took too long and was stopped. Please try again; if it keeps happening, contact us."},
	codeResourceUnreadable: {http.StatusInternalServerError, "A file in this dataset couldn't be read from storage."},
	// internal_error's catalogue message is never rendered verbatim: renderError
	// always rebuilds it with the live request_id. Only the Status is read.
	codeInternalError: {http.StatusInternalServerError, "Something went wrong on our side."},
}

// errorBody is the nested payload of the error envelope (§3).
type errorBody struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Contact   string `json:"contact,omitempty"`
	RequestID string `json:"request_id"`
}

// errorResponse is the single error envelope returned for every failure.
type errorResponse struct {
	Error errorBody `json:"error"`
}

// writeError renders the error envelope for the given catalogue code. The
// request_id is taken from the request context (set by the request-id
// middleware) and echoed in the X-Request-Id header. The contact suffix is
// included for every code except internal_error, which instead cites the
// request_id in its message.
func writeError(w http.ResponseWriter, r *http.Request, code string) {
	renderError(w, r, code, "")
}

// writeErrorMessage renders the envelope for code but with a dynamic,
// already-user-facing message in place of the catalogue default. It is used for
// malformed_resource, whose message is authored by the collector and names the
// exact resource + package the user must fix (spec §3). The override is safe to
// surface verbatim: it carries no token, URL or internal path. The override is
// ignored for internal_error, which always cites the request_id instead.
func writeErrorMessage(w http.ResponseWriter, r *http.Request, code, message string) {
	renderError(w, r, code, message)
}

// renderError is the single envelope renderer shared by writeError and
// writeErrorMessage: it resolves the catalogue entry (unknown codes fall back
// to internal_error). When messageOverride is non-empty it replaces the
// catalogue message (except for internal_error, which always cites the
// request_id and omits contact).
func renderError(w http.ResponseWriter, r *http.Request, code string, messageOverride string) {
	entry, ok := errorCatalogue[code]
	if !ok {
		code = codeInternalError
		entry = errorCatalogue[codeInternalError]
	}
	status := entry.Status

	requestID := requestIDOf(r)
	if requestID == "" {
		// The recoverPanics middleware is the OUTERMOST middleware (spec §9), so its
		// deferred handler still holds the ORIGINAL request whose context predates
		// requestContext and therefore carries no request_id. requestContext does,
		// however, set the X-Request-Id response header on the shared
		// ResponseWriter before calling downstream. Fall back to that header so the
		// recovered internal_error envelope still cites a valid id (spec §3:
		// request_id present and equals X-Request-Id).
		requestID = w.Header().Get("X-Request-Id")
	}

	message := entry.Message
	switch {
	case code == codeInternalError:
		// internal_error cites the request_id in its message and omits contact.
		message = "Something went wrong on our side. Please quote reference " + requestID + " if you contact us."
	case messageOverride != "":
		message = messageOverride
	}

	body := errorBody{
		Code:      code,
		Message:   message,
		RequestID: requestID,
	}
	if code != codeInternalError {
		body.Contact = contactMessage(r)
	}

	if requestID != "" {
		w.Header().Set("X-Request-Id", requestID)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(errorResponse{Error: body})

	// After the response is written, email the admin list for server-fault
	// responses ONLY (internal_error - including a recovered panic - and
	// resource_unreadable). 4xx and the other 5xx codes (analysis_timeout,
	// ckan_unavailable, service_busy, ...) are not server faults and never alert.
	// Notify is non-blocking and nil-safe (a nil alerter = alerts disabled) and
	// applies the resource_unreadable cooldown itself, so this gate stays a pure
	// "is this a server fault?" test.
	if code == codeInternalError || code == codeResourceUnreadable {
		a := alerterFromContext(r.Context())
		a.Notify(alertPayload{
			RequestID: requestID,
			Method:    r.Method,
			Path:      r.URL.Path,
			PackageID: getPackageID(r),
			Code:      code,
			Time:      time.Now(),
		})
	}
}
