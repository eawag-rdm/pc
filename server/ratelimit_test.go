package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
)

// fixedClock returns a now() that the test can advance.
type fixedClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fixedClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fixedClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// testWindowStart is 10:30, half-way through a clock hour.
var testWindowStart = time.Date(2026, 6, 24, 10, 30, 0, 0, time.UTC)

// newTestLimiter builds a limiter whose clock starts at testWindowStart.
func newTestLimiter(perIP, global, maxKeys int) (*rateLimiter, *fixedClock) {
	rl := newRateLimiter(perIP, global, maxKeys)
	clk := &fixedClock{t: testWindowStart}
	rl.now = clk.now
	return rl, clk
}

// admitted reports whether take admitted a request from key.
func admitted(rl *rateLimiter, key string) bool {
	return charged(rl, key) != nil
}

// charged returns the charge take made for a request from key, nil if refused.
func charged(rl *rateLimiter, key string) *rateCharge {
	c, _, _, _, _ := rl.take(key)
	return c
}

// trackedKeys returns the number of per-client counters (test helper).
func (rl *rateLimiter) trackedKeys() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.perIP)
}

// TestRateLimiter_PerIPLimit: a client gets exactly perIPMax requests per
// window; the next is refused with scope ip, and other clients are unaffected.
func TestRateLimiter_PerIPLimit(t *testing.T) {
	rl, _ := newTestLimiter(6, 0, 100)
	for i := 1; i <= 6; i++ {
		if !admitted(rl, "192.0.2.1") {
			t.Fatalf("request %d refused below the limit", i)
		}
	}
	_, scope, count, limit, _ := rl.take("192.0.2.1")
	if scope != scopeIP || count != 6 || limit != 6 {
		t.Errorf("7th request: scope=%q count=%d limit=%d, want ip 6 6", scope, count, limit)
	}
	if !admitted(rl, "192.0.2.2") {
		t.Error("another client was refused: the per-IP counter is shared")
	}
}

// TestRateLimiter_GlobalLimit: all clients together get globalMax requests.
func TestRateLimiter_GlobalLimit(t *testing.T) {
	rl, _ := newTestLimiter(0, 3, 100)
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		if !admitted(rl, ip) {
			t.Fatalf("%s refused below the global limit", ip)
		}
	}
	_, scope, count, limit, _ := rl.take("192.0.2.4")
	if scope != scopeGlobal || count != 3 || limit != 3 {
		t.Errorf("4th request: scope=%q count=%d limit=%d, want global 3 3", scope, count, limit)
	}
}

// TestRateLimiter_RefusedIsNotCharged: a refused request costs nothing, so a
// client over its own limit cannot use up the global budget, and a request the
// global limit refuses does not use up the client's own budget.
func TestRateLimiter_RefusedIsNotCharged(t *testing.T) {
	t.Run("per-IP refusal leaves the global counter", func(t *testing.T) {
		rl, _ := newTestLimiter(1, 3, 100)
		admitted(rl, "192.0.2.1")
		for i := 0; i < 5; i++ {
			if admitted(rl, "192.0.2.1") {
				t.Fatal("request over the per-IP limit admitted")
			}
		}
		if !admitted(rl, "192.0.2.2") || !admitted(rl, "192.0.2.3") {
			t.Fatal("per-IP refusals used up the global budget")
		}
	})
	t.Run("global refusal leaves the per-IP counter", func(t *testing.T) {
		rl, _ := newTestLimiter(1, 1, 100)
		c := charged(rl, "192.0.2.1")
		if admitted(rl, "192.0.2.2") {
			t.Fatal("request over the global limit admitted")
		}
		rl.refund(c) // frees the global slot
		if !admitted(rl, "192.0.2.2") {
			t.Fatal("the global refusal was charged to the client's own counter")
		}
	})
}

// TestRateLimiter_HourlyReset: every counter resets together at the clock
// hour, not earlier, and the old client keys are dropped.
func TestRateLimiter_HourlyReset(t *testing.T) {
	rl, clk := newTestLimiter(1, 2, 100)
	admitted(rl, "192.0.2.1")
	admitted(rl, "192.0.2.2")

	clk.advance(29*time.Minute + 59*time.Second) // 10:59:59
	if admitted(rl, "192.0.2.1") || admitted(rl, "192.0.2.3") {
		t.Fatal("a counter reset before the hour ended")
	}

	clk.advance(time.Second) // 11:00:00
	if !admitted(rl, "192.0.2.1") {
		t.Fatal("per-IP counter did not reset at the hour")
	}
	if !admitted(rl, "192.0.2.3") {
		t.Fatal("global counter did not reset at the hour")
	}
	if got := rl.trackedKeys(); got != 2 {
		t.Errorf("tracked keys after reset = %d, want 2 (the old window's keys dropped)", got)
	}
}

// TestRateLimiter_RetryAfter: Retry-After is the time to the next clock hour.
func TestRateLimiter_RetryAfter(t *testing.T) {
	rl, clk := newTestLimiter(1, 0, 100)
	if _, _, _, _, retry := rl.take("192.0.2.1"); retry != 30*time.Minute {
		t.Errorf("retryAfter at 10:30 = %v, want 30m", retry)
	}
	clk.advance(29*time.Minute + 59*time.Second)
	if _, _, _, _, retry := rl.take("192.0.2.1"); retry != time.Second {
		t.Errorf("retryAfter at 10:59:59 = %v, want 1s", retry)
	}
}

// TestRateLimiter_RefundCacheHit: a refunded cache hit does not count against
// either limit, however often it repeats, and one charge refunds only once.
func TestRateLimiter_RefundCacheHit(t *testing.T) {
	rl, _ := newTestLimiter(1, 1, 100)
	for i := 1; i <= 20; i++ {
		c := charged(rl, "192.0.2.1")
		if c == nil {
			t.Fatalf("cache hit %d refused: the refund did not return the charge", i)
		}
		rl.refundCacheHit(c)
	}
	c := charged(rl, "192.0.2.2")
	if c == nil {
		t.Fatal("refunds did not return the global charge")
	}
	rl.refund(c)
	rl.refund(c) // a second refund of the same charge must do nothing
	charged(rl, "192.0.2.3")
	if admitted(rl, "192.0.2.4") {
		t.Error("a charge was refunded twice")
	}
}

// TestRateLimiter_CacheHitCap: a client gets at most cacheHitRefundFactor ×
// perIPMax refunded cache hits per window; after that a hit counts.
func TestRateLimiter_CacheHitCap(t *testing.T) {
	rl, clk := newTestLimiter(2, 0, 100)
	const capHits = cacheHitRefundFactor * 2
	for i := 1; i <= capHits; i++ {
		c := charged(rl, "192.0.2.1")
		if c == nil {
			t.Fatalf("cache hit %d refused below the cap", i)
		}
		rl.refundCacheHit(c)
	}
	rl.refundCacheHit(charged(rl, "192.0.2.1")) // past the cap: counts
	rl.refundCacheHit(charged(rl, "192.0.2.1")) // counts
	if admitted(rl, "192.0.2.1") {
		t.Error("cache hits past the cap were still refunded")
	}
	if !admitted(rl, "192.0.2.2") {
		t.Error("the cap of one client limited another")
	}
	clk.advance(time.Hour)
	c := charged(rl, "192.0.2.1")
	rl.refundCacheHit(c)
	if c.bucket != "" {
		t.Error("the cache-hit cap did not reset with the window")
	}
}

// TestRateLimiter_RefundedKeyLeavesTable: a client whose every request was
// refunded holds no table slot, so cache hits from many networks cannot push
// new clients into the overflow counter.
func TestRateLimiter_RefundedKeyLeavesTable(t *testing.T) {
	rl, _ := newTestLimiter(6, 0, 2)
	for i := 0; i < 10; i++ {
		rl.refundCacheHit(charged(rl, fmt.Sprintf("2001:db8:%x::/64", i)))
	}
	if got := rl.trackedKeys(); got != 0 {
		t.Errorf("tracked keys after refunded hits = %d, want 0", got)
	}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		if c := charged(rl, ip); c == nil || c.bucket != ip {
			t.Errorf("new client %s charged to %+v, want its own counter", ip, c)
		}
	}
}

// TestRateLimiter_RefundUsesChargedCounter: a refund undoes the counter take
// charged, even after the table has shrunk so the client would now get its
// own counter.
func TestRateLimiter_RefundUsesChargedCounter(t *testing.T) {
	rl, _ := newTestLimiter(1, 0, 1)
	a := charged(rl, "192.0.2.1")
	b := charged(rl, "192.0.2.2") // table full: charged to the overflow counter
	if b == nil || b.bucket != overflowKey {
		t.Fatalf("second client charged to %+v, want the overflow counter", b)
	}
	rl.refund(a) // 192.0.2.1 leaves the table
	rl.refund(b)
	if got := rl.trackedKeys(); got != 0 {
		t.Errorf("tracked keys = %d, want 0: the overflow charge was not refunded", got)
	}
}

// TestRateLimiter_OverflowIsNotAClient: the overflow counter does not take one
// of the maxKeys client slots, so a slot freed by a refund goes to a new client.
func TestRateLimiter_OverflowIsNotAClient(t *testing.T) {
	rl, _ := newTestLimiter(6, 0, 2)
	a := charged(rl, "192.0.2.1")
	charged(rl, "192.0.2.2")
	charged(rl, "192.0.2.3") // overflow
	rl.refund(a)
	if c := charged(rl, "192.0.2.4"); c == nil || c.bucket != "192.0.2.4" {
		t.Errorf("new client after a freed slot charged to %+v, want its own counter", c)
	}
}

// TestRateLimiter_RefundAfterHourChange: a charge from the previous window is
// not refunded into the new one.
func TestRateLimiter_RefundAfterHourChange(t *testing.T) {
	rl, clk := newTestLimiter(1, 1, 100)
	clk.advance(29*time.Minute + 59*time.Second) // 10:59:59
	old := charged(rl, "192.0.2.1")
	clk.advance(time.Second) // 11:00:00
	charged(rl, "192.0.2.2")
	rl.refundCacheHit(old)
	rl.refund(old)
	if admitted(rl, "192.0.2.3") {
		t.Error("a refund from the previous window credited the new one")
	}
}

// TestRateLimiter_RefusalReportsItsCounter: a refusal reports the count and
// limit of the counter that refused, per-IP or global.
func TestRateLimiter_RefusalReportsItsCounter(t *testing.T) {
	rl, _ := newTestLimiter(2, 3, 100)
	charged(rl, "192.0.2.1")
	charged(rl, "192.0.2.1")
	if _, scope, count, limit, _ := rl.take("192.0.2.1"); scope != scopeIP || count != 2 || limit != 2 {
		t.Errorf("per-IP refusal: scope=%q count=%d limit=%d, want ip 2 2", scope, count, limit)
	}
	charged(rl, "192.0.2.2")
	if _, scope, count, limit, _ := rl.take("192.0.2.3"); scope != scopeGlobal || count != 3 || limit != 3 {
		t.Errorf("global refusal: scope=%q count=%d limit=%d, want global 3 3", scope, count, limit)
	}
}

// TestRateLimiter_Overflow: once maxKeys clients are tracked, every new client
// shares one overflow counter; tracked clients keep their own, nothing is
// evicted, and the next window starts empty.
func TestRateLimiter_Overflow(t *testing.T) {
	rl, clk := newTestLimiter(1, 0, 2)
	admitted(rl, "192.0.2.1")
	admitted(rl, "192.0.2.2")
	c := charged(rl, "192.0.2.3")
	if c == nil {
		t.Fatal("first client past maxKeys refused: the overflow counter should admit it")
	}
	_, scope, count, _, _ := rl.take("192.0.2.4")
	if scope != scopeIP || count != 1 {
		t.Errorf("second client past maxKeys: scope=%q count=%d, want ip 1 (shared overflow counter)", scope, count)
	}
	if admitted(rl, "192.0.2.1") {
		t.Error("a tracked client lost its counter")
	}
	if got := rl.trackedKeys(); got != 3 {
		t.Errorf("tracked keys = %d, want 3 (maxKeys plus the overflow counter)", got)
	}

	rl.refund(c) // refunds the overflow counter it was charged to
	if !admitted(rl, "192.0.2.5") {
		t.Error("refund of an overflow client did not return the overflow charge")
	}

	clk.advance(time.Hour)
	if !admitted(rl, "192.0.2.4") || !admitted(rl, "192.0.2.5") {
		t.Error("clients still share the overflow counter in the next window")
	}
}

// TestClientIPKey_ProxyTrust: X-Real-IP is honoured only from a trusted proxy.
func TestClientIPKey_ProxyTrust(t *testing.T) {
	rl := newRateLimiter(6, 0, 1000)
	rl.trustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("10.0.0.0/8")}

	r := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("X-Real-IP", "203.0.113.7")
	if got := rl.clientIPKey(r); got != "203.0.113.7" {
		t.Errorf("trusted proxy: key = %q, want client IP 203.0.113.7", got)
	}

	r2 := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	r2.RemoteAddr = "198.51.100.9:6666"
	r2.Header.Set("X-Real-IP", "203.0.113.7") // spoof attempt
	if got := rl.clientIPKey(r2); got != "198.51.100.9" {
		t.Errorf("untrusted peer: key = %q, want connection IP 198.51.100.9", got)
	}
}

// TestClientIPKey_NoTrustedProxies: an empty trustedProxies list trusts no
// X-Real-IP at all, loopback included.
func TestClientIPKey_NoTrustedProxies(t *testing.T) {
	rl := newRateLimiter(6, 0, 1000)
	r := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("X-Real-IP", "203.0.113.7")
	if got := rl.clientIPKey(r); got != "127.0.0.1" {
		t.Errorf("no trusted proxies: key = %q, want 127.0.0.1", got)
	}
}

// TestIPKey_IPv6On64: two IPv6 addresses sharing a /64 collapse to the same key
// (§4), while a different /64 keys separately. IPv4 keys on the full address.
func TestIPKey_IPv6On64(t *testing.T) {
	a := net.ParseIP("2001:db8:abcd:1234::1")
	b := net.ParseIP("2001:db8:abcd:1234:ffff:ffff:ffff:ffff")
	c := net.ParseIP("2001:db8:abcd:5678::1")

	if ipKey(a) != ipKey(b) {
		t.Errorf("same /64 should share a key: %q vs %q", ipKey(a), ipKey(b))
	}
	if ipKey(a) == ipKey(c) {
		t.Errorf("different /64 should not share a key: %q == %q", ipKey(a), ipKey(c))
	}
	if !strings.HasSuffix(ipKey(a), "/64") {
		t.Errorf("IPv6 key should carry /64 suffix, got %q", ipKey(a))
	}

	v4 := net.ParseIP("192.0.2.55")
	if ipKey(v4) != "192.0.2.55" {
		t.Errorf("IPv4 key = %q, want full address", ipKey(v4))
	}
}

func TestHashIPKey(t *testing.T) {
	const ip = "203.0.113.7"
	h := hashIPKey(ip)
	if h == ip {
		t.Fatal("hash equals raw IP")
	}
	if len(h) != 12 {
		t.Errorf("hash length = %d, want 12", len(h))
	}
	if h != hashIPKey(ip) {
		t.Error("hash not stable")
	}
}

// rateTestHandler builds a handler whose limiter/semaphore come from the given
// [server] config, with a capturing JSON logger.
func rateTestHandler(t *testing.T, srv *config.ServerConfig) (*Handler, *bytes.Buffer, *sync.Mutex) {
	t.Helper()
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&syncWriter{w: &buf, mu: &mu}, nil))
	h := testHandler(&config.Config{Server: srv}, logger)
	return h, &buf, &mu
}

// rateRequest sends one analyze request from remoteAddr through mw.
func rateRequest(mw http.Handler, remoteAddr string, header http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	req.RemoteAddr = remoteAddr
	for k, v := range header {
		req.Header[k] = v
	}
	req = withRequestContext(req, "REQ-RL", config.DefaultServerContactMessage)
	rr := httptest.NewRecorder()
	mw.ServeHTTP(rr, req)
	return rr
}

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })

// TestRateLimit_PerIP429: over the per-IP limit the middleware answers with the
// rate_limited envelope and Retry-After up to the next hour, and logs a
// rate_limited event with the hashed client key - never the raw IP or the token.
func TestRateLimit_PerIP429(t *testing.T) {
	const token = "secret-token-do-not-log"
	h, buf, mu := rateTestHandler(t, &config.ServerConfig{PerIPRequestsPerHour: 2, MaxTrackedRateKeys: 100})
	clk := &fixedClock{t: testWindowStart}
	h.limiter.now = clk.now
	mw := h.RateLimit(okHandler)
	auth := http.Header{"Authorization": {"Bearer " + token}}

	for i := 1; i <= 2; i++ {
		if rr := rateRequest(mw, "192.0.2.10:1111", auth); rr.Code != http.StatusOK {
			t.Fatalf("request %d: status %d, want 200", i, rr.Code)
		}
	}
	rr := rateRequest(mw, "192.0.2.10:1111", auth)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd request: status %d, want 429", rr.Code)
	}
	if ra := rr.Header().Get("Retry-After"); ra != "1800" {
		t.Errorf("Retry-After at 10:30 = %q, want 1800", ra)
	}
	var resp ErrorResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if resp.Error.Code != CodeRateLimited {
		t.Errorf("code = %q, want %q", resp.Error.Code, CodeRateLimited)
	}

	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if !strings.Contains(out, `"rate_limited"`) {
		t.Errorf("expected a rate_limited log event, got: %s", out)
	}
	if strings.Contains(out, token) {
		t.Errorf("rate_limited log leaked the token: %s", out)
	}
	if strings.Contains(out, "192.0.2.10") {
		t.Errorf("rate_limited log leaked the raw IP: %s", out)
	}
	if want := `"key":"` + hashIPKey("192.0.2.10") + `"`; !strings.Contains(out, want) {
		t.Errorf("rate_limited log missing %s; got: %s", want, out)
	}
	if !strings.Contains(out, `"scope":"ip"`) {
		t.Errorf("rate_limited log missing scope=ip; got: %s", out)
	}
}

// TestRateLimit_Global429: the global limit refuses across clients and logs
// scope global with the global counter's hashed key.
func TestRateLimit_Global429(t *testing.T) {
	h, buf, mu := rateTestHandler(t, &config.ServerConfig{GlobalRequestsPerHour: 2, MaxTrackedRateKeys: 100})
	mw := h.RateLimit(okHandler)

	for i, addr := range []string{"192.0.2.1:2222", "192.0.2.2:2222"} {
		if rr := rateRequest(mw, addr, nil); rr.Code != http.StatusOK {
			t.Fatalf("request %d: status %d, want 200", i+1, rr.Code)
		}
	}
	if rr := rateRequest(mw, "192.0.2.3:2222", nil); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd client: status %d, want 429", rr.Code)
	}

	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if !strings.Contains(out, `"scope":"global"`) {
		t.Errorf("expected scope=global rate_limited event; got: %s", out)
	}
	if want := `"key":"` + hashIPKey(globalKey) + `"`; !strings.Contains(out, want) {
		t.Errorf("global rate_limited event missing %s; got: %s", want, out)
	}
}

// TestRateLimit_IPv6SharesOne64: two hosts in one /64 share a per-IP counter
// through the middleware.
func TestRateLimit_IPv6SharesOne64(t *testing.T) {
	h, _, _ := rateTestHandler(t, &config.ServerConfig{PerIPRequestsPerHour: 2, MaxTrackedRateKeys: 100})
	mw := h.RateLimit(okHandler)
	rateRequest(mw, "[2001:db8::1]:1111", nil)
	rateRequest(mw, "[2001:db8::2]:1111", nil)
	if rr := rateRequest(mw, "[2001:db8::3]:1111", nil); rr.Code != http.StatusTooManyRequests {
		t.Errorf("3rd request from the same /64: status %d, want 429", rr.Code)
	}
	if rr := rateRequest(mw, "[2001:db8:0:1::1]:1111", nil); rr.Code != http.StatusOK {
		t.Errorf("request from another /64: status %d, want 200", rr.Code)
	}
}

// TestRateLimit_TrustedProxyKeysOnRealIP: behind a trusted proxy each X-Real-IP
// client has its own counter; from an untrusted peer the header is ignored and
// the peer's counter applies.
func TestRateLimit_TrustedProxyKeysOnRealIP(t *testing.T) {
	h, _, _ := rateTestHandler(t, &config.ServerConfig{PerIPRequestsPerHour: 1, MaxTrackedRateKeys: 100})
	h.limiter.trustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	mw := h.RateLimit(okHandler)

	for _, client := range []string{"203.0.113.1", "203.0.113.2"} {
		if rr := rateRequest(mw, "127.0.0.1:1111", http.Header{"X-Real-Ip": {client}}); rr.Code != http.StatusOK {
			t.Errorf("client %s behind the trusted proxy: status %d, want 200", client, rr.Code)
		}
	}
	rateRequest(mw, "198.51.100.9:1111", http.Header{"X-Real-Ip": {"203.0.113.3"}})
	if rr := rateRequest(mw, "198.51.100.9:1111", http.Header{"X-Real-Ip": {"203.0.113.4"}}); rr.Code != http.StatusTooManyRequests {
		t.Errorf("untrusted peer rotating X-Real-IP: status %d, want 429", rr.Code)
	}
}

// TestRateLimit_RetryAfterRoundsUp: Retry-After is the seconds to the next
// hour rounded up, and at least 1.
func TestRateLimit_RetryAfterRoundsUp(t *testing.T) {
	for _, tc := range []struct {
		left time.Duration
		want string
	}{{1500 * time.Millisecond, "2"}, {time.Millisecond, "1"}, {time.Second, "1"}} {
		h, _, _ := rateTestHandler(t, &config.ServerConfig{PerIPRequestsPerHour: 1, MaxTrackedRateKeys: 100})
		clk := &fixedClock{t: testWindowStart.Add(30*time.Minute - tc.left)}
		h.limiter.now = clk.now
		mw := h.RateLimit(okHandler)
		rateRequest(mw, "192.0.2.1:1111", nil)
		if got := rateRequest(mw, "192.0.2.1:1111", nil).Header().Get("Retry-After"); got != tc.want {
			t.Errorf("%v before the hour: Retry-After = %q, want %q", tc.left, got, tc.want)
		}
	}
}

// TestClientIPKey_MappedIPv4RealIP: an IPv4-mapped X-Real-IP keys as the plain
// IPv4 address, not as an IPv6 /64.
func TestClientIPKey_MappedIPv4RealIP(t *testing.T) {
	rl := newRateLimiter(6, 0, 100)
	rl.trustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	r := httptest.NewRequest("POST", "/api/v1/analyze", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("X-Real-IP", "::ffff:203.0.113.7")
	if got := rl.clientIPKey(r); got != "203.0.113.7" {
		t.Errorf("key = %q, want 203.0.113.7", got)
	}
}

// inAnalysisSlot runs inner in the analysis slot, the way Analyze runs an
// analysis.
func inAnalysisSlot(h *Handler, inner http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		release, ok := h.enterAnalysisSlot(r.Context(), w, r)
		if !ok {
			return
		}
		defer release()
		inner.ServeHTTP(w, r)
	})
}

// TestRateLimit_BusyAndAbandonedCostNothing: a request the analysis slot turns
// away (503 service_busy) or whose client leaves while waiting is refunded.
func TestRateLimit_BusyAndAbandonedCostNothing(t *testing.T) {
	h, _, _ := rateTestHandler(t, &config.ServerConfig{PerIPRequestsPerHour: 1, GlobalRequestsPerHour: 3, MaxTrackedRateKeys: 100})
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hold") != "" {
			entered <- struct{}{}
			<-release
		}
		w.WriteHeader(http.StatusOK)
	})
	mw := h.RateLimit(inAnalysisSlot(h, inner))

	done := make(chan struct{})
	go func() {
		defer close(done)
		rateRequest(mw, "192.0.2.1:1111", http.Header{"X-Hold": {"1"}})
	}()
	<-entered

	h.analysisBusyWait = 20 * time.Millisecond
	if rr := rateRequest(mw, "192.0.2.2:1111", nil); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("busy request: status %d, want 503", rr.Code)
	}

	h.analysisBusyWait = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("POST", "/api/v1/analyze", nil).WithContext(ctx)
	req.RemoteAddr = "192.0.2.3:1111"
	req = withRequestContext(req, "REQ-GONE", config.DefaultServerContactMessage)
	waited := make(chan struct{})
	go func() {
		defer close(waited)
		mw.ServeHTTP(httptest.NewRecorder(), req)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-waited

	close(release)
	<-done
	for _, addr := range []string{"192.0.2.2:1111", "192.0.2.3:1111"} {
		if rr := rateRequest(mw, addr, nil); rr.Code != http.StatusOK {
			t.Errorf("%s after a refunded request: status %d, want 200", addr, rr.Code)
		}
	}
}

// TestRateLimit_CacheHitIsFree drives the real analyze handler behind the
// limiter: the handler's cache-hit hook refunds the charge, so repeated hits
// pass a limit that a single miss already half fills.
func TestRateLimit_CacheHitIsFree(t *testing.T) {
	h, _ := contractHandler(t, true)
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	h.cache = cache
	h.limiter = newRateLimiter(2, 2, 100)
	mw := h.RateLimit(http.HandlerFunc(h.Analyze))

	do := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/v1/analyze", strings.NewReader(`{"package_id":"golden-pkg"}`))
		req = withRequestContext(req, "REQ-CACHE", config.DefaultServerContactMessage)
		req = req.WithContext(context.WithValue(req.Context(), CKANTokenKey, "tok"))
		rr := httptest.NewRecorder()
		mw.ServeHTTP(rr, req)
		return rr
	}
	if rr := do(); rr.Code != http.StatusOK {
		t.Fatalf("first request (miss): status %d, want 200", rr.Code)
	}
	for i := 1; i <= 5; i++ {
		rr := do()
		if rr.Code != http.StatusOK {
			t.Fatalf("cache hit %d: status %d, want 200 (hits must not count)", i, rr.Code)
		}
		if got := rr.Header().Get("X-PC-Cache"); got != "hit" {
			t.Fatalf("request %d: X-PC-Cache = %q, want hit", i+1, got)
		}
	}
}

// TestHandler_Analyze_CacheHitSkipsTheSlot pins that a cache hit is answered
// while an analysis holds the single analysis slot, and that a request the
// cache cannot answer still waits for the slot.
func TestHandler_Analyze_CacheHitSkipsTheSlot(t *testing.T) {
	h, _ := contractHandler(t, true)
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	h.cache = cache
	h.sem = make(chan struct{}, 1)
	h.analysisBusyWait = 20 * time.Millisecond

	do := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/v1/analyze", strings.NewReader(`{"package_id":"golden-pkg"}`))
		req = withRequestContext(req, "REQ-SLOT", config.DefaultServerContactMessage)
		req = req.WithContext(context.WithValue(req.Context(), CKANTokenKey, "tok"))
		rr := httptest.NewRecorder()
		h.Analyze(rr, req)
		return rr
	}
	if rr := do(); rr.Code != http.StatusOK || rr.Header().Get("X-PC-Cache") != "miss" {
		t.Fatalf("first request: status %d, X-PC-Cache %q, want 200 miss", rr.Code, rr.Header().Get("X-PC-Cache"))
	}

	h.sem <- struct{}{} // an analysis holds the slot
	defer func() { <-h.sem }()
	if rr := do(); rr.Code != http.StatusOK || rr.Header().Get("X-PC-Cache") != "hit" {
		t.Errorf("cache hit while the slot is held: status %d, X-PC-Cache %q, want 200 hit", rr.Code, rr.Header().Get("X-PC-Cache"))
	}
	h.cache = nil
	if rr := do(); rr.Code != http.StatusServiceUnavailable {
		t.Errorf("request the cache cannot answer while the slot is held: status %d, want 503", rr.Code)
	}
}

// slotTestHandler is the contract handler with its single analysis slot and
// its lifecycle log captured.
func slotTestHandler(t *testing.T) (h *Handler, logged func() string) {
	t.Helper()
	h, _ = contractHandler(t, false)
	var buf bytes.Buffer
	var mu sync.Mutex
	h.logger = slog.New(slog.NewJSONHandler(&syncWriter{w: &buf, mu: &mu}, nil))
	h.sem = make(chan struct{}, 1)
	return h, func() string {
		mu.Lock()
		defer mu.Unlock()
		return buf.String()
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

// TestHandler_Analyze_BusyLogsNoStart: a request the analysis slot turns away
// ran nothing, so it logs no analysis_start; the same request served once the
// slot is free does.
func TestHandler_Analyze_BusyLogsNoStart(t *testing.T) {
	h, logged := slotTestHandler(t)
	h.analysisBusyWait = 20 * time.Millisecond
	mw := http.HandlerFunc(h.Analyze)

	h.sem <- struct{}{} // an analysis holds the slot
	if rr := analyzeVia(mw, `{"package_id":"golden-pkg"}`); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("busy request: status %d, want 503", rr.Code)
	}
	if strings.Contains(logged(), `"analysis_start"`) {
		t.Errorf("a busy 503 logged analysis_start:\n%s", logged())
	}
	<-h.sem
	if rr := analyzeVia(mw, `{"package_id":"golden-pkg"}`); rr.Code != http.StatusOK {
		t.Fatalf("request with the slot free: status %d, want 200", rr.Code)
	}
	if !strings.Contains(logged(), `"analysis_start"`) {
		t.Errorf("a served request logged no analysis_start:\n%s", logged())
	}
}

// TestHandler_Analyze_DeadlineDuringSlotWait: a request whose deadline falls
// while it waits for the slot is turned away like the end of the busy wait -
// 503 service_busy with Retry-After, refunded - even when the busy wait is
// longer and the slot frees after the deadline, instead of analyzing with no
// time left.
func TestHandler_Analyze_DeadlineDuringSlotWait(t *testing.T) {
	h, logged := slotTestHandler(t)
	h.pcConfig.Server.RequestTimeoutSeconds = 1
	h.analysisBusyWait = time.Minute
	h.limiter = newRateLimiter(1, 1, 100)
	mw := h.RateLimit(http.HandlerFunc(h.Analyze))

	h.sem <- struct{}{} // an analysis holds the slot past the deadline
	freed := make(chan struct{})
	time.AfterFunc(1500*time.Millisecond, func() { <-h.sem; close(freed) })

	rr := analyzeVia(mw, `{"package_id":"golden-pkg"}`)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("deadline during the wait: status %d, want 503", rr.Code)
	}
	if got := decodeEnvelope(t, rr).Error.Code; got != CodeServiceBusy {
		t.Errorf("code %q, want %q", got, CodeServiceBusy)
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

// TestHandler_Analyze_MalformedWhenBusy pins that a busy server still
// validates first: a malformed request gets its 400, not 503.
func TestHandler_Analyze_MalformedWhenBusy(t *testing.T) {
	h, _ := slotTestHandler(t)
	h.analysisBusyWait = 20 * time.Millisecond
	h.sem <- struct{}{} // an analysis holds the slot
	defer func() { <-h.sem }()
	for _, body := range []string{`not json`, `{"package_id":"Not A Name!"}`} {
		if rr := analyzeVia(http.HandlerFunc(h.Analyze), body); rr.Code != http.StatusBadRequest {
			t.Errorf("malformed request %s on a busy server: status %d, want 400", body, rr.Code)
		}
	}
}

// TestConcurrency_ServiceBusyNoQueueing exercises the single serialization gate
// (concurrency = 1) and its bounded busy-wait (§4/§9):
//
//	(a) a second request that arrives while the slot is busy SUCCEEDS if the
//	    holder finishes within the busy-wait window; and
//	(b) a second request that is still blocked after the busy-wait window gets
//	    the busy response - HTTP 503, envelope code service_busy, and a
//	    Retry-After header.
func TestConcurrency_ServiceBusyNoQueueing(t *testing.T) {
	// Sub-case (a): the waiter proceeds once the holder releases within the
	// busy-wait grace period.
	t.Run("ProceedsIfSlotFreesWithinGrace", func(t *testing.T) {
		srv := &config.ServerConfig{MaxTrackedRateKeys: 100}
		h, _, _ := rateTestHandler(t, srv)
		h.analysisBusyWait = time.Second // generous grace for the holder to finish

		release := make(chan struct{})
		entered := make(chan struct{}, 1)
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-release // hold the single slot until the test releases it
			w.WriteHeader(http.StatusOK)
		})
		mw := inAnalysisSlot(h, inner)

		// Occupy the single slot with a blocked holder.
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := withRequestContext(httptest.NewRequest("POST", "/api/v1/analyze", nil), "REQ-HOLD", config.DefaultServerContactMessage)
			mw.ServeHTTP(httptest.NewRecorder(), req)
		}()
		<-entered // holder is inside the handler, owns the slot

		// A second request arrives while busy; it must WAIT, not reject.
		rr := httptest.NewRecorder()
		waiterDone := make(chan struct{})
		go func() {
			req := withRequestContext(httptest.NewRequest("POST", "/api/v1/analyze", nil), "REQ-WAIT", config.DefaultServerContactMessage)
			mw.ServeHTTP(rr, req)
			close(waiterDone)
		}()

		// Prove the waiter is genuinely blocked in the gate before freeing the
		// slot. Without this barrier the scheduler could let the holder release
		// and the waiter take the fast path before ever parking, so an
		// immediate-reject regression (no busy-wait) would still reach 200 and
		// ship green. If the waiter returns here it did NOT wait - fail loudly.
		select {
		case <-waiterDone:
			t.Fatal("waiter returned before the slot was freed (it must WAIT in the gate, not reject)")
		case <-time.After(50 * time.Millisecond):
		}

		// Free the slot well within the busy-wait window; the waiter should now
		// acquire it and run the inner handler to a 200.
		close(release)
		select {
		case <-waiterDone:
		case <-time.After(2 * time.Second):
			t.Fatal("waiter never completed after the slot freed")
		}
		if rr.Code != http.StatusOK {
			t.Errorf("waiter status = %d, want 200 (should proceed once slot freed)", rr.Code)
		}
		wg.Wait()
	})

	// Sub-case (b): the waiter is still blocked after the busy-wait window and
	// must get the busy response. The status and code are asserted
	// UNCONDITIONALLY (not gated behind a successful decode).
	t.Run("RejectsAfterGraceWithBusyEnvelope", func(t *testing.T) {
		srv := &config.ServerConfig{MaxTrackedRateKeys: 100}
		h, _, _ := rateTestHandler(t, srv)
		h.analysisBusyWait = 50 * time.Millisecond // short grace so the test is fast

		release := make(chan struct{})
		entered := make(chan struct{}, 1)
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-release // hold the single slot past the busy-wait window
			w.WriteHeader(http.StatusOK)
		})
		mw := inAnalysisSlot(h, inner)

		// Occupy the single slot and keep it occupied past the grace period.
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := withRequestContext(httptest.NewRequest("POST", "/api/v1/analyze", nil), "REQ-HOLD", config.DefaultServerContactMessage)
			mw.ServeHTTP(httptest.NewRecorder(), req)
		}()
		<-entered

		// The second request waits out the busy-wait window and is rejected.
		req := withRequestContext(httptest.NewRequest("POST", "/api/v1/analyze", nil), "REQ-BUSY", config.DefaultServerContactMessage)
		rr := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			mw.ServeHTTP(rr, req)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			close(release)
			wg.Wait()
			t.Fatal("busy request never returned (gate did not time out)")
		}

		// Assert the busy response UNCONDITIONALLY.
		if rr.Code != http.StatusServiceUnavailable {
			t.Errorf("busy request: status %d, want 503", rr.Code)
		}
		if ra := rr.Header().Get("Retry-After"); ra == "" {
			t.Error("busy request: missing Retry-After header on 503")
		}
		var resp ErrorResponse
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatalf("decode busy envelope: %v", err)
		}
		if resp.Error.Code != CodeServiceBusy {
			t.Errorf("code = %q, want %q", resp.Error.Code, CodeServiceBusy)
		}

		// Release the holder.
		close(release)
		wg.Wait()
	})
}
