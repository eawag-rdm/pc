// The client for the Eawag CKAN Action API: the package_show fetch, the
// package_search freshness probe and the status_show readiness ping. Each
// response is read once and decoded once into typed results.

package sources

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"strings"
	"time"

	"github.com/eawag-rdm/pc/config"
)

// maxResponseBytes caps how much of a CKAN response is read.
var maxResponseBytes int64 = 50 << 20 // 50 MiB

// CKANError carries the outcome of a CKAN call, so the server can map it to its
// error catalogue without re-fetching.
type CKANError struct {
	StatusCode     int  // HTTP status; for a success:false body this is the effective status (e.g. 404)
	Transport      bool // true for a transport/connection error (no HTTP response)
	StatusFromBody bool // true when StatusCode was derived from a success:false body, not the HTTP status
	Unusable       bool // true when a response arrived but is not usable (malformed JSON, no result, oversized)
	// Detail is a safe, static diagnostic for the Unusable case, surfaced by
	// Error() so the CLI (which has no server log to fall back on) still says
	// WHAT was wrong with the response.
	Detail string
}

// unusableDetail* is the closed set of CKANError.Detail values. Keeping them as
// named constants makes the "static, nothing interpolated" guarantee
// enumerable: a new unusable case must add a constant here, not a format call.
const (
	unusableDetailOversized           = "package_show response exceeded the size limit"
	unusableDetailMalformedJSON       = "malformed JSON in package_show response"
	unusableDetailNoResult            = "package_show response has no 'result' object"
	unusableDetailSearchMalformedJSON = "malformed JSON in package_search response"
	unusableDetailSearchNoResult      = "package_search response has no 'result' object"
)

func (e *CKANError) Error() string {
	switch {
	case e.Transport:
		return "ckan request failed: transport error"
	case e.Unusable:
		return "ckan response was unusable: " + e.Detail
	}
	return fmt.Sprintf("ckan request failed with status %d", e.StatusCode)
}

// actionErrorStatus returns the effective HTTP status a success:false body
// implies by its error.__type. CKAN may answer HTTP 200 with success:false, so
// the body must be parsed, not just the status.
func actionErrorStatus(errType string) int {
	switch errType {
	case "Authorization Error":
		// CKAN uses this for both "not authorized" and "not found" under the
		// default reveal_private_datasets=false; treat it as 404 so it maps to
		// the combined package_not_found message.
		return http.StatusNotFound
	case "Not Found Error":
		return http.StatusNotFound
	default:
		return http.StatusInternalServerError
	}
}

// newTransport builds the transport shared by all CKAN calls with the given
// TLS verification mode. Keeping connections idle between calls avoids a fresh
// TCP+TLS handshake per package_show, which dominates the request cost.
func newTransport(verifyTLS bool) *http.Transport {
	return &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !verifyTLS,
		},
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConnsPerHost: 4,
	}
}

// One http.Client per TLS verification mode, shared process-wide: a per-call
// client would discard its connection pool (and leak idle connections) on every
// CKAN request.
var (
	httpVerify   = &http.Client{Transport: newTransport(true)}
	httpNoVerify = &http.Client{Transport: newTransport(false)}
)

// CKANClient talks to one CKAN instance.
type CKANClient struct {
	baseURL string
	http    *http.Client
}

// NewCKANClient returns the client for the [collector.CkanCollector]
// settings, refusing a section that fails cc.Validate. verify selects whether
// the certificate is verified.
func NewCKANClient(cc *config.CKANConfig) (*CKANClient, error) {
	if err := cc.Validate(); err != nil {
		return nil, err
	}
	c := &CKANClient{baseURL: cc.URL, http: httpNoVerify}
	if cc.Verify {
		c.http = httpVerify
	}
	return c, nil
}

// action names one Action API call and the Detail values of its unusable
// responses.
type action struct {
	name, malformed, noResult string
}

var (
	packageShow   = action{"package_show", unusableDetailMalformedJSON, unusableDetailNoResult}
	packageSearch = action{"package_search", unusableDetailSearchMalformedJSON, unusableDetailSearchNoResult}
)

// envelope is the Action API response wrapper. success and error are kept raw:
// only success:false and a string error.__type mean anything.
type envelope struct {
	Success json.RawMessage
	Error   json.RawMessage
	Result  result
}

func (e *envelope) UnmarshalJSON(b []byte) error {
	return decodeFields(b, func(key string) json.Unmarshaler {
		switch key {
		case "success":
			return &e.Success
		case "error":
			return &e.Error
		case "result":
			return &e.Result
		}
		return nil
	})
}

// result decodes the "result" member into v, and records whether it was an
// object at all.
type result struct {
	v     json.Unmarshaler
	found bool
}

func (r *result) UnmarshalJSON(b []byte) error {
	r.found = len(b) > 0 && b[0] == '{'
	if !r.found {
		return nil
	}
	return r.v.UnmarshalJSON(b)
}

// call performs an Action API GET and decodes the "result" object into dst.
func (c *CKANClient) call(ctx context.Context, a action, query, token string, dst json.Unmarshaler) error {
	url := fmt.Sprintf("%s/api/3/action/%s?%s", c.baseURL, a.name, query)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		// Transport/connection failure (including a context deadline/cancel
		// aborting the in-flight call): no usable HTTP response.
		return &CKANError{Transport: true}
	}
	defer resp.Body.Close()

	// Read one byte past the cap so an oversized response is detectable below.
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))

	if resp.StatusCode != http.StatusOK {
		// The status code only: never the URL (it carries the package id query)
		// or the token (exfiltration vector).
		return &CKANError{StatusCode: resp.StatusCode}
	}
	if readErr != nil {
		// The connection died mid-body: same failure class as a failed dial - no
		// usable response. Never embed the underlying error (URL/token hygiene,
		// see above).
		return &CKANError{Transport: true}
	}
	if int64(len(body)) > maxResponseBytes {
		// A response DID arrive - it is simply too big to use. That is an unusable
		// body, not a transport failure (nothing failed at the socket level).
		return &CKANError{Unusable: true, Detail: unusableDetailOversized}
	}

	// A 200 whose body is not the document we asked for is an UPSTREAM condition,
	// not a fault of ours: CKAN answered, but with something unusable. Never wrap
	// the parse error (it can quote the body) - the Detail is a fixed string.
	env := envelope{Result: result{v: dst}}
	if err := json.Unmarshal(body, &env); err != nil {
		return &CKANError{Unusable: true, Detail: a.malformed}
	}
	// HTTP 200 may still carry a CKAN Action API failure (success:false).
	if bytes.Equal(env.Success, []byte("false")) {
		// An error that is not an object, or a __type that is not a string, has
		// no type.
		var errObj map[string]json.RawMessage
		var errType string
		if json.Unmarshal(env.Error, &errObj) == nil {
			_ = json.Unmarshal(errObj["__type"], &errType)
		}
		return &CKANError{StatusCode: actionErrorStatus(errType), StatusFromBody: true}
	}
	if !env.Result.found {
		return &CKANError{Unusable: true, Detail: a.noResult}
	}
	return nil
}

// PackageShow performs the single CKAN package_show call for a package.
func (c *CKANClient) PackageShow(ctx context.Context, packageID, token string) (*Package, error) {
	// Always escape the package id when building the CKAN URL: the id
	// is validated upstream, but escaping is a defence-in-depth invariant of URL
	// construction here.
	var pkg Package
	if err := c.call(ctx, packageShow, "id="+neturl.QueryEscape(packageID), token, &pkg); err != nil {
		return nil, err
	}
	return &pkg, nil
}

// solrPhraseEscaper escapes the two characters that can end or reshape a quoted
// Solr term.
var solrPhraseEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// searchResult is the part of a package_search result the probe reads.
type searchResult struct {
	Count   Value
	Results List[searchHit]
}

func (s *searchResult) UnmarshalJSON(b []byte) error {
	return decodeFields(b, func(key string) json.Unmarshaler {
		switch key {
		case "count":
			return &s.Count
		case "results":
			return &s.Results
		}
		return nil
	})
}

type searchHit struct {
	ID               Value
	Name             Value
	MetadataModified Value
}

func (h *searchHit) UnmarshalJSON(b []byte) error {
	return decodeFields(b, func(key string) json.Unmarshaler {
		switch key {
		case "id":
			return &h.ID
		case "name":
			return &h.Name
		case "metadata_modified":
			return &h.MetadataModified
		}
		return nil
	})
}

// ModifiedAt asks package_search (private datasets included) for one package's
// metadata_modified. ok is true only when exactly the asked package matched; a
// false ok is not an error for the caller.
func (c *CKANClient) ModifiedAt(ctx context.Context, packageID, token string) (string, bool, error) {
	// Both spellings, quoted: package_show accepts an id or a name, so the
	// probe must resolve whichever the caller passed.
	term := solrPhraseEscaper.Replace(packageID)
	fq := neturl.QueryEscape(fmt.Sprintf(`(name:"%s" OR id:"%s")`, term, term))

	var res searchResult
	if err := c.call(ctx, packageSearch, "fq="+fq+"&rows=1&include_private=true", token, &res); err != nil {
		return "", false, err
	}

	// Exactly one match, or the probe cannot say which package it is looking at.
	if n, ok := res.Count.number(); !ok || n != 1 {
		return "", false, nil
	}
	if len(res.Results) != 1 || res.Results[0] == nil {
		return "", false, nil
	}
	hit := res.Results[0]
	// The filter query is a request, not a promise: a mangled query or an
	// analysed Solr field can match a neighbouring package, whose timestamp
	// would then be trusted as this package's freshness signal.
	id, _ := hit.ID.Str()
	name, _ := hit.Name.Str()
	if id != packageID && name != packageID {
		return "", false, nil
	}
	modified, ok := hit.MetadataModified.Str()
	if !ok || modified == "" {
		return "", false, nil
	}
	return modified, true, nil
}

// Ping reports whether the CKAN Action API is reachable.
func (c *CKANClient) Ping(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/3/action/status_show", nil)
	if err != nil {
		return false
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}
