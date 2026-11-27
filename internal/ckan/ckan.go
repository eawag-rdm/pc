// Package ckan is the client for the Eawag CKAN Action API: the package_show
// fetch, the package_search freshness probe and the status_show readiness
// ping. Each response is read once and decoded once into typed results.
package ckan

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

	"github.com/eawag-rdm/pc/pkg/output"
)

// maxResponseBytes caps how much of a CKAN response is read. Package metadata
// for even very large packages is a few MB of JSON; the cap only guards
// against a misbehaving/compromised upstream streaming unbounded data into
// memory. A response exceeding it is treated as an unusable response (mapped to
// ckan_unavailable), like any other unusable reply. It is a var (not a const)
// so tests can lower it without allocating the full default.
var maxResponseBytes int64 = 50 << 20 // 50 MiB

// Error carries the outcome of a CKAN call so the caller (the server) can map
// the package_show one to the fixed error catalogue (spec §3, §5) WITHOUT
// re-fetching; a freshness-probe error is logged, never mapped. It
// distinguishes:
//   - a transport/connection failure (Transport == true, StatusCode == 0) →
//     mapped to ckan_unavailable;
//   - a response that DID arrive but is unusable - malformed JSON, no "result"
//     object, or a body past the size cap (Unusable == true) → also
//     ckan_unavailable, but a distinct upstream condition: CKAN is reachable and
//     speaking garbage, which is not the same fault as CKAN being down;
//   - an HTTP status (StatusCode set), including a CKAN Action API body that
//     reports success:false even on HTTP 200 (StatusFromBody == true) →
//     mapped by status (404 → package_not_found, 401 → invalid_token,
//     403 → access_denied, 5xx → ckan_unavailable).
//
// The error message is deliberately non-secret: it never embeds the token or
// the package-id-carrying URL, only the status code and (for Unusable) a static
// Detail string chosen from the unusableDetail* constants below.
//
// The discriminators are checked in the fixed order Transport > Unusable >
// StatusCode (here in Error() and in the server's mapping/logging switches);
// no constructor sets more than one of them.
type Error struct {
	StatusCode     int  // HTTP status; for a success:false body this is the effective status (e.g. 404)
	Transport      bool // true for a transport/connection error (no HTTP response)
	StatusFromBody bool // true when StatusCode was derived from a success:false body, not the HTTP status
	Unusable       bool // true when a response arrived but is not usable (malformed JSON, no result, oversized)
	// Detail is a safe, static diagnostic for the Unusable case, surfaced by
	// Error() so the CLI (which has no server log to fall back on) still says
	// WHAT was wrong with the response. It never carries a URL, a token or any
	// upstream body content.
	Detail string
}

// unusableDetail* is the closed set of Error.Detail values. Keeping them as
// named constants makes the "static, nothing interpolated" guarantee
// enumerable: a new unusable case must add a constant here, not a format call.
const (
	unusableDetailOversized           = "package_show response exceeded the size limit"
	unusableDetailMalformedJSON       = "malformed JSON in package_show response"
	unusableDetailNoResult            = "package_show response has no 'result' object"
	unusableDetailSearchMalformedJSON = "malformed JSON in package_search response"
	unusableDetailSearchNoResult      = "package_search response has no 'result' object"
)

func (e *Error) Error() string {
	switch {
	case e.Transport:
		return "ckan request failed: transport error"
	case e.Unusable:
		return "ckan response was unusable: " + e.Detail
	}
	return fmt.Sprintf("ckan request failed with status %d", e.StatusCode)
}

// actionErrorStatus returns the effective HTTP status a success:false body
// implies by its error.__type. CKAN may answer HTTP 200 with success:false
// (spec §3), so the body must be parsed, not just the status.
func actionErrorStatus(errType string) int {
	switch errType {
	case "Authorization Error":
		// CKAN uses this for both "not authorized" and "not found" under the
		// default reveal_private_datasets=false; treat it as 404 so it maps to
		// the combined package_not_found message (spec §3).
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

// Client talks to one CKAN instance.
type Client struct {
	baseURL string
	http    *http.Client
}

// New returns a client for the CKAN at baseURL; verifyTLS selects whether its
// certificate is verified.
func New(baseURL string, verifyTLS bool) *Client {
	c := &Client{baseURL: baseURL, http: httpNoVerify}
	if verifyTLS {
		c.http = httpVerify
	}
	return c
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

// call performs an Action API GET and decodes the "result" object into dst. The
// supplied context bounds the in-flight call: when its deadline fires (the
// server's hard requestTimeout, spec §2) or it is cancelled (client
// disconnect), client.Do and the subsequent body read are aborted instead of
// blocking on a slow/hung CKAN socket. A cancelled/expired context surfaces as
// a transport *Error (mapped to ckan_unavailable / 504 by the server). Every
// failure is also reported to logger, the run's diagnostics.
func (c *Client) call(ctx context.Context, logger *output.Logger, a action, query, token string, dst json.Unmarshaler) error {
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
		// aborting the in-flight call): no usable HTTP response. Never embed the
		// underlying error (it can carry the package-id-carrying URL) nor the
		// token; the server maps this to ckan_unavailable (and distinguishes a
		// deadline as 504 via the request context).
		logger.Warning("CKAN request failed: transport error")
		return &Error{Transport: true}
	}
	defer resp.Body.Close()

	// Read one byte past the cap so an oversized response is detectable below.
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))

	if resp.StatusCode != http.StatusOK {
		// Log a non-secret diagnostic: status code only. Never log the URL (it
		// carries the package id query) or the token (exfiltration vector).
		logger.Warning("CKAN request failed with status code %d", resp.StatusCode)
		return &Error{StatusCode: resp.StatusCode}
	}
	if readErr != nil {
		// The connection died mid-body: same failure class as a failed dial - no
		// usable response. Never embed the underlying error (URL/token hygiene,
		// see above).
		logger.Warning("CKAN request failed: transport error reading response body")
		return &Error{Transport: true}
	}
	if int64(len(body)) > maxResponseBytes {
		// A response DID arrive - it is simply too big to use. That is an unusable
		// body, not a transport failure (nothing failed at the socket level).
		logger.Warning("CKAN response exceeded the %d byte limit and was rejected", maxResponseBytes)
		return &Error{Unusable: true, Detail: unusableDetailOversized}
	}

	// A 200 whose body is not the document we asked for is an UPSTREAM condition,
	// not a fault of ours: CKAN answered, but with something unusable. Never wrap
	// the parse error (it can quote the body) - the Detail is a fixed string.
	env := envelope{Result: result{v: dst}}
	if err := json.Unmarshal(body, &env); err != nil {
		// Log what the parser objected to (an offset/single char, never body
		// content) so the discarded cause is not lost.
		logger.Warning("CKAN %s response could not be parsed as JSON: %v", a.name, err)
		return &Error{Unusable: true, Detail: a.malformed}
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
		logger.Warning("CKAN request succeeded (200) but body reports failure (__type=%q)", errType)
		return &Error{StatusCode: actionErrorStatus(errType), StatusFromBody: true}
	}
	if !env.Result.found {
		logger.Warning("CKAN %s response has no 'result' object", a.name)
		return &Error{Unusable: true, Detail: a.noResult}
	}
	return nil
}

// PackageShow performs THE single CKAN package_show call for a package (spec
// §5). The context bounds the upstream HTTP call so a slow/hung CKAN cannot
// outlive the caller's deadline (spec §2); CLI callers with no deadline pass
// context.Background(). It is the sole fetch of the package document: the
// files and the metadata checks both work from the returned Package, so one
// analysis fetches the package exactly once. token authenticates the call; an
// empty one makes it anonymous.
func (c *Client) PackageShow(ctx context.Context, logger *output.Logger, packageID, token string) (*Package, error) {
	// Always escape the package id when building the CKAN URL (spec §2): the id
	// is validated upstream, but escaping is a defence-in-depth invariant of URL
	// construction here.
	var pkg Package
	if err := c.call(ctx, logger, packageShow, "id="+neturl.QueryEscape(packageID), token, &pkg); err != nil {
		return nil, err
	}
	return &pkg, nil
}

// solrPhraseEscaper escapes the two characters that can end or reshape a quoted
// Solr term. Everything else inside the quotes is literal to Solr, and URL
// escaping does not help here: an embedded '"' terminates the phrase after CKAN
// has decoded the parameter.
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

// ModifiedAt is a best-effort freshness probe: it asks package_search for one
// package's metadata_modified instead of fetching the whole document, so a
// caller holding a cached result can revalidate it without paying for a full
// package_show. ok is true ONLY when the search matched exactly one package,
// that package IS the one asked for (its id or name), and it carried a
// non-empty metadata_modified. Every other outcome - no match, several
// matches, a different package, a missing field - returns ok=false with a nil
// error, and a transport/HTTP/parse failure returns ok=false with the error for
// logging. A false ok is never an error condition for the caller: it falls
// back to package_show, which owns the error surface. In particular a count of
// 0 is ambiguous (an absent package and one this token may not read look
// identical here), so it must never be mapped to a response code.
//
// The search runs with include_private=true: without it stock CKAN never
// returns private datasets from search at all, which would make the probe -
// and with it the cache - inert for every token-gated package. With it CKAN
// applies the request token's own permission labels, so a private package
// appears only for a token authorized to read it.
//
// packageID is expected to be a valid CKAN name or id; the Solr terms it goes
// into are escaped so a stray quote or backslash cannot restructure the query,
// not so that arbitrary text becomes a meaningful search.
func (c *Client) ModifiedAt(ctx context.Context, packageID, token string) (string, bool, error) {
	// Both spellings, quoted: package_show accepts an id or a name, so the probe
	// must resolve whichever the caller passed. Quoting keeps a value with Solr
	// syntax in it from becoming query structure, and the whole term is escaped
	// on the way into the URL. Parenthesized: CKAN silently drops an fq whose top
	// level contains a bare OR, degrading the filter to match-all.
	term := solrPhraseEscaper.Replace(packageID)
	fq := neturl.QueryEscape(fmt.Sprintf(`(name:"%s" OR id:"%s")`, term, term))

	var res searchResult
	// No run's diagnostics: the caller logs the probe's outcome.
	if err := c.call(ctx, nil, packageSearch, "fq="+fq+"&rows=1&include_private=true", token, &res); err != nil {
		return "", false, err
	}

	// Exactly one match, or the probe cannot say which package it is looking at.
	if n, ok := res.Count.Num(); !ok || n != 1 {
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

// Ping reports whether the CKAN Action API is reachable. It issues a tokenless
// GET to status_show (a public, cheap action) and treats any HTTP response as
// "reachable" - readiness only needs the repository to answer, not a specific
// status. A transport error (DNS / connection refused / timeout) means not
// reachable. It never logs the URL or any secret.
func (c *Client) Ping(ctx context.Context) bool {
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
