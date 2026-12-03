package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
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

// charged returns the charge take made for a request from key, nil if refused.
func charged(rl *rateLimiter, key string) *rateCharge {
	c, _, _, _, _ := rl.take(key)
	return c
}

func TestRateLimiter_RefusedIsNotCharged(t *testing.T) {
	rl, _ := newTestLimiter(1, 1, 100)
	c := charged(rl, "192.0.2.1")
	if charged(rl, "192.0.2.2") != nil {
		t.Fatal("request over the global limit admitted")
	}
	rl.refund(c) // frees the global slot
	if charged(rl, "192.0.2.2") == nil {
		t.Fatal("the global refusal was charged to the client's own counter")
	}
}

func TestRateLimiter_HourlyReset(t *testing.T) {
	rl, clk := newTestLimiter(1, 2, 100)
	charged(rl, "192.0.2.1")
	charged(rl, "192.0.2.2")

	clk.advance(29*time.Minute + 59*time.Second) // 10:59:59
	if charged(rl, "192.0.2.1") != nil || charged(rl, "192.0.2.3") != nil {
		t.Fatal("a counter reset before the hour ended")
	}

	clk.advance(time.Second) // 11:00:00
	if charged(rl, "192.0.2.1") == nil {
		t.Fatal("per-IP counter did not reset at the hour")
	}
	if charged(rl, "192.0.2.3") == nil {
		t.Fatal("global counter did not reset at the hour")
	}
	if got := rl.trackedKeys(); got != 2 {
		t.Errorf("tracked keys after reset = %d, want 2 (the old window's keys dropped)", got)
	}
}

func TestRateLimiter_CacheHitCap(t *testing.T) {
	rl, clk := newTestLimiter(2, 0, 100)
	const capHits = config.CacheHitRefundFactor * 2
	for i := 1; i <= capHits; i++ {
		c := charged(rl, "192.0.2.1")
		if c == nil {
			t.Fatalf("cache hit %d refused below the cap", i)
		}
		rl.refundCacheHit(c)
	}
	rl.refundCacheHit(charged(rl, "192.0.2.1")) // past the cap: counts
	rl.refundCacheHit(charged(rl, "192.0.2.1")) // counts
	if charged(rl, "192.0.2.1") != nil {
		t.Error("cache hits past the cap were still refunded")
	}
	if charged(rl, "192.0.2.2") == nil {
		t.Error("the cap of one client limited another")
	}
	clk.advance(time.Hour)
	c := charged(rl, "192.0.2.1")
	rl.refundCacheHit(c)
	if c.bucket != "" {
		t.Error("the cache-hit cap did not reset with the window")
	}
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

func TestRateLimit_Refusal(t *testing.T) {
	const token = "secret-token-do-not-log"
	for _, tc := range []struct {
		scope   string
		srv     config.ServerConfig
		clients []string
		key     string
	}{
		{"ip", config.ServerConfig{PerIPRequestsPerHour: 2}, []string{"192.0.2.10", "192.0.2.10", "192.0.2.10"}, "192.0.2.10"},
		{"global", config.ServerConfig{GlobalRequestsPerHour: 2}, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}, globalKey},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			tc.srv.MaxTrackedRateKeys = 100
			h := testHandler(&config.Config{Server: &tc.srv}, discardLogger())
			var logged func() string
			h.logger, logged = captureLogger()
			h.limiter.now = (&fixedClock{t: testWindowStart}).now
			mw := h.rateLimit(okHandler)
			auth := http.Header{"Authorization": {"Bearer " + token}}

			for i, client := range tc.clients[:2] {
				if rr := rateRequest(mw, client+":1111", auth); rr.Code != http.StatusOK {
					t.Fatalf("request %d: status %d, want 200", i+1, rr.Code)
				}
			}
			rr := rateRequest(mw, tc.clients[2]+":1111", auth)
			if code := decodeEnvelope(t, rr).Error.Code; rr.Code != http.StatusTooManyRequests || code != codeRateLimited {
				t.Fatalf("3rd request: status %d, code %q; want 429 %q", rr.Code, code, codeRateLimited)
			}
			if ra := rr.Header().Get("Retry-After"); ra != "1800" {
				t.Errorf("Retry-After at 10:30 = %q, want 1800", ra)
			}
			for _, want := range []string{`"msg":"rate_limited"`, `"scope":"` + tc.scope + `"`, `"key":"` + hashIPKey(tc.key) + `"`} {
				if !strings.Contains(logged(), want) {
					t.Errorf("rate_limited log missing %s; got: %s", want, logged())
				}
			}
			if strings.Contains(logged(), token) || strings.Contains(logged(), tc.clients[2]) {
				t.Errorf("rate_limited log leaked the token or the raw IP: %s", logged())
			}
		})
	}
}

func TestRateLimit_IPv6SharesOne64(t *testing.T) {
	h := testHandler(&config.Config{Server: &config.ServerConfig{PerIPRequestsPerHour: 2, MaxTrackedRateKeys: 100}}, discardLogger())
	mw := h.rateLimit(okHandler)
	rateRequest(mw, "[2001:db8::1]:1111", nil)
	rateRequest(mw, "[2001:db8::2]:1111", nil)
	if rr := rateRequest(mw, "[2001:db8::3]:1111", nil); rr.Code != http.StatusTooManyRequests {
		t.Errorf("3rd request from the same /64: status %d, want 429", rr.Code)
	}
	if rr := rateRequest(mw, "[2001:db8:0:1::1]:1111", nil); rr.Code != http.StatusOK {
		t.Errorf("request from another /64: status %d, want 200", rr.Code)
	}
}

func TestRateLimit_TrustedProxyKeysOnRealIP(t *testing.T) {
	for _, tc := range []struct {
		name          string
		proxies       []string
		peer          string
		wantOwnBudget bool
	}{
		{"trusted proxy", []string{"127.0.0.1/32"}, "127.0.0.1:1111", true},
		{"untrusted peer", []string{"127.0.0.1/32"}, "198.51.100.9:1111", false},
		{"no trusted proxies, loopback peer", nil, "127.0.0.1:1111", false},
	} {
		h := testHandler(&config.Config{Server: &config.ServerConfig{PerIPRequestsPerHour: 1, TrustedProxies: tc.proxies, MaxTrackedRateKeys: 100}}, discardLogger())
		mw := h.rateLimit(okHandler)
		rateRequest(mw, tc.peer, http.Header{"X-Real-Ip": {"203.0.113.1"}})
		rr := rateRequest(mw, tc.peer, http.Header{"X-Real-Ip": {"203.0.113.2"}})
		if got := rr.Code == http.StatusOK; got != tc.wantOwnBudget {
			t.Errorf("%s: second X-Real-IP client got status %d, own budget = %v, want %v", tc.name, rr.Code, got, tc.wantOwnBudget)
		}
	}
}

func TestRateLimit_RetryAfterRoundsUp(t *testing.T) {
	for _, tc := range []struct {
		left time.Duration
		want string
	}{{1500 * time.Millisecond, "2"}, {time.Millisecond, "1"}, {time.Second, "1"}} {
		h := testHandler(&config.Config{Server: &config.ServerConfig{PerIPRequestsPerHour: 1, MaxTrackedRateKeys: 100}}, discardLogger())
		clk := &fixedClock{t: testWindowStart.Add(30*time.Minute - tc.left)}
		h.limiter.now = clk.now
		mw := h.rateLimit(okHandler)
		rateRequest(mw, "192.0.2.1:1111", nil)
		if got := rateRequest(mw, "192.0.2.1:1111", nil).Header().Get("Retry-After"); got != tc.want {
			t.Errorf("%v before the hour: Retry-After = %q, want %q", tc.left, got, tc.want)
		}
	}
}

func TestRateLimit_BusyAndAbandonedCostNothing(t *testing.T) {
	h := testHandler(&config.Config{Server: &config.ServerConfig{PerIPRequestsPerHour: 1, GlobalRequestsPerHour: 3, MaxTrackedRateKeys: 100}}, discardLogger())
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hold") != "" {
			entered <- struct{}{}
			<-release
		}
		w.WriteHeader(http.StatusOK)
	})
	mw := h.rateLimit(inAnalysisSlot(h, inner))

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

func TestRateLimit_CacheHitIsFree(t *testing.T) {
	h, _ := contractHandler(t, true)
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	h.cache = cache
	h.limiter = newRateLimiter(2, 2, 100)
	mw := h.rateLimit(http.HandlerFunc(h.analyze))

	do := func() *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		mw.ServeHTTP(rr, newAnalyzeRequest("golden-pkg", "tok"))
		return rr
	}
	first := do()
	if first.Code != http.StatusOK {
		t.Fatalf("first request (miss): status %d, want 200", first.Code)
	}
	for i := 1; i <= 5; i++ {
		rr := do()
		if rr.Code != http.StatusOK {
			t.Fatalf("cache hit %d: status %d, want 200 (hits must not count)", i, rr.Code)
		}
		if got := rr.Header().Get("X-PC-Cache"); got != "hit" {
			t.Fatalf("request %d: X-PC-Cache = %q, want hit", i+1, got)
		}
		if !bytes.Equal(rr.Body.Bytes(), first.Body.Bytes()) {
			t.Fatalf("cache hit %d: body differs from the stored analysis:\nfirst: %s\nhit:   %s", i, first.Body.String(), rr.Body.String())
		}
	}
}
