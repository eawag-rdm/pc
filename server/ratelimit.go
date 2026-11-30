package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// rateScope names the counter that refused a request, for the rate_limited
// slog event (§8).
type rateScope string

const (
	scopeGlobal rateScope = "global"
	scopeIP     rateScope = "ip"
)

// globalKey names the global counter in the rate_limited event. It can never
// collide with an IP key (IP keys are addresses).
const globalKey = "@global"

// overflowKey is the counter shared by every client first seen after maxKeys
// clients are tracked in the current window.
const overflowKey = "@overflow"

// cacheHitRefundFactor caps refunded cache hits per client and window at this
// many times perIPRequestsPerHour; past it a hit counts like any request.
const cacheHitRefundFactor = 100

// rateLimiter is the fixed hourly window from §4: one counter per client key
// plus one global counter, all reset together when the clock hour changes. A
// limit of 0 disables its scope. The token is never a key.
type rateLimiter struct {
	mu        sync.Mutex
	window    time.Time      // current clock hour
	perIP     map[string]int // charged requests; a key leaves at 0
	hits      map[string]int // refunded cache hits
	global    int
	perIPMax  int
	globalMax int
	maxKeys   int

	// trustedProxies holds the [server] trustedProxies CIDRs; X-Real-IP is
	// honoured only from these peers, so the empty list trusts none. server.New
	// installs them after construction.
	trustedProxies []netip.Prefix

	// now is injectable so tests can drive the clock across hour boundaries.
	now func() time.Time
}

// rateCharge is what take charged for one request, so a refund undoes exactly
// that even if the table changed in between.
type rateCharge struct {
	window time.Time
	bucket string // per-IP counter charged; "" once refunded
}

// rateChargeKey is the context key for the request's *rateCharge.
const rateChargeKey contextKey = "rate_charge"

// rateChargeFrom returns the charge rateLimit stored on r, or nil.
func rateChargeFrom(r *http.Request) *rateCharge {
	c, _ := r.Context().Value(rateChargeKey).(*rateCharge)
	return c
}

func newRateLimiter(perIPMax, globalMax, maxKeys int) *rateLimiter {
	return &rateLimiter{
		perIP:     make(map[string]int),
		hits:      make(map[string]int),
		perIPMax:  perIPMax,
		globalMax: globalMax,
		maxKeys:   maxKeys,
		now:       time.Now,
	}
}

// rollLocked starts a new window when the clock hour has changed. It returns
// the time left until the next window. Caller holds rl.mu.
func (rl *rateLimiter) rollLocked() time.Duration {
	now := rl.now()
	if w := now.Truncate(time.Hour); !w.Equal(rl.window) {
		rl.window, rl.global = w, 0
		clear(rl.perIP)
		clear(rl.hits)
	}
	return rl.window.Add(time.Hour).Sub(now)
}

// bucket returns key, or overflowKey when key is not in m and m already holds
// maxKeys client keys (the overflow counter is not one of them).
func bucket(m map[string]int, key string, maxKeys int) string {
	if _, ok := m[key]; ok || key == overflowKey {
		return key
	}
	n := len(m)
	if _, ok := m[overflowKey]; ok {
		n--
	}
	if n >= maxKeys {
		return overflowKey
	}
	return key
}

// take charges one request to key and to the global counter, unless one of
// them is full. A refused request is charged nothing and gets a nil charge;
// scope then names the full counter, and count and limit are its state.
// retryAfter is the time until the next window.
func (rl *rateLimiter) take(key string) (c *rateCharge, scope rateScope, count, limit int, retryAfter time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	retryAfter = rl.rollLocked()
	key = bucket(rl.perIP, key, rl.maxKeys)
	if n := rl.perIP[key]; rl.perIPMax > 0 && n >= rl.perIPMax {
		return nil, scopeIP, n, rl.perIPMax, retryAfter
	}
	if rl.globalMax > 0 && rl.global >= rl.globalMax {
		return nil, scopeGlobal, rl.global, rl.globalMax, retryAfter
	}
	rl.perIP[key]++
	rl.global++
	return &rateCharge{window: rl.window, bucket: key}, "", 0, 0, retryAfter
}

// refund undoes c, for a request that got no analysis. It does nothing for a
// nil limiter or charge, a charge already refunded, or a charge from an
// earlier window (those counters are gone).
func (rl *rateLimiter) refund(c *rateCharge) {
	if rl == nil {
		return
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.refundLocked(c)
}

// refundCacheHit refunds a request answered from the result cache, unless its
// counter already had cacheHitRefundFactor × perIPMax hits refunded in this
// window. With no per-IP limit every hit is refunded.
func (rl *rateLimiter) refundCacheHit(c *rateCharge) {
	if rl == nil {
		return
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if c == nil || c.bucket == "" || !c.window.Equal(rl.window) {
		return
	}
	if rl.perIPMax > 0 {
		hk := bucket(rl.hits, c.bucket, rl.maxKeys)
		if rl.hits[hk] >= cacheHitRefundFactor*rl.perIPMax {
			return
		}
		rl.hits[hk]++
	}
	rl.refundLocked(c)
}

// refundLocked is refund's body. Caller holds rl.mu.
func (rl *rateLimiter) refundLocked(c *rateCharge) {
	if c == nil || c.bucket == "" || !c.window.Equal(rl.window) {
		return
	}
	if rl.perIP[c.bucket]--; rl.perIP[c.bucket] <= 0 {
		delete(rl.perIP, c.bucket)
	}
	if rl.global > 0 {
		rl.global--
	}
	c.bucket = ""
}

// clientIPKey returns the rate-limit key for a request: the /64 prefix for IPv6
// or the full address for IPv4. The source address is X-Real-IP only when the
// connection's RemoteAddr is within a trusted proxy CIDR; otherwise it is
// RemoteAddr, so a spoofed X-Real-IP from an untrusted peer is ignored (§4).
func (rl *rateLimiter) clientIPKey(r *http.Request) string {
	ip := rl.clientIP(r)
	return ipKey(ip)
}

// clientIP resolves the effective client IP for r per the proxy-trust policy.
// This derivation is the rate limiter's alone: the client allow-list gate
// deliberately does not use it, because a header is spoofable by any client
// reaching a proxy that does not overwrite it - the gate matches the connection
// peer instead.
func (rl *rateLimiter) clientIP(r *http.Request) net.IP {
	remoteIP := hostIP(r.RemoteAddr)

	if containsAddr(rl.trustedProxies, remoteIP) {
		if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
			if parsed := net.ParseIP(realIP); parsed != nil {
				return parsed
			}
		}
	}
	return remoteIP
}

// containsAddr reports whether ip falls inside one of prefixes - the matcher
// behind both [server] CIDR lists. The stored prefixes are always unmapped
// (parsePrefixList refuses IPv4-mapped ones), so the address is unmapped before
// the sweep: an unmapped IPv4 address matches only IPv4 prefixes and never a
// wide IPv6 one such as ::/0, whereas a mapped address would do the reverse.
// That is the matching the pre-netip implementation had. An address that is
// neither 4 nor 16 bytes - nil included - matches nothing.
func containsAddr(prefixes []netip.Prefix, ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// hostIP extracts the IP from a "host:port" RemoteAddr (or a bare host),
// returning nil if it cannot be parsed.
func hostIP(remoteAddr string) net.IP {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	return net.ParseIP(strings.TrimSpace(host))
}

// ipKey renders an IP as a rate-limit key. IPv6 addresses are keyed on their
// /64 prefix so a single client cannot trivially rotate through its /64 to
// evade the per-IP cap (§4). IPv4 addresses are keyed on the full address. A
// nil/unparseable IP yields a stable sentinel so such requests still share one
// bucket rather than minting unbounded keys.
func ipKey(ip net.IP) string {
	if ip == nil {
		return "@unknown"
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	// IPv6: mask to the /64 network prefix.
	masked := ip.Mask(net.CIDRMask(64, 128))
	return masked.String() + "/64"
}

// hashIPKey returns a non-reversible, truncated identifier for a rate-limit key,
// for logging (§8): a request_id-correlated abuse signal that is not the raw IP
// and never the token. It is the first 12 hex chars of SHA-256(key).
func hashIPKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])[:12]
}
