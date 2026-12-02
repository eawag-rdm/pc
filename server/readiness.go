package server

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/sources"
)

// readinessTTL is how long a /ready probe result is cached. Load balancers
// and Docker healthchecks poll /ready frequently; caching bounds the upstream
// load (one CKAN round-trip + one stat per TTL) without making readiness stale.
const readinessTTL = 5 * time.Second

// readinessProbeTimeout caps a single CKAN reachability probe so a hung CKAN
// cannot block the /ready handler past the cache refresh.
const readinessProbeTimeout = 5 * time.Second

// readinessChecker computes and caches the server's readiness: CKAN API
// reachable AND the storage mount readable.
type readinessChecker struct {
	mu        sync.Mutex
	ready     bool
	checkedAt time.Time
	hasResult bool
	// inFlight is set while a single goroutine is running the (unlocked) probe
	// on behalf of all callers.
	inFlight bool

	// ttl is the cache lifetime; now is the injectable clock.
	ttl time.Duration
	now func() time.Time

	// probe performs one (uncached) readiness evaluation. It is a field so tests
	// can substitute a deterministic probe.
	probe func(ctx context.Context) bool
}

// newReadinessChecker builds the production readiness checker for the given
// handler: it probes the configured CKAN URL and storage mount.
func newReadinessChecker(h *handler) *readinessChecker {
	rc := &readinessChecker{
		ttl: readinessTTL,
		now: time.Now,
	}
	rc.probe = func(ctx context.Context) bool {
		return probeCKAN(ctx, h.ckan) && probeStorage(h.ckanSettings().StoragePath)
	}
	return rc
}

// isReady returns the cached verdict while fresh. One caller probes without the
// lock, others get the last verdict; the probe uses context.Background(), so a
// poller hanging up cannot cache ready=false.
func (rc *readinessChecker) isReady() bool {
	rc.mu.Lock()
	now := rc.now()
	fresh := rc.hasResult && now.Sub(rc.checkedAt) < rc.ttl
	if fresh || rc.inFlight {
		// Either the cache is fresh, or another goroutine is already refreshing
		// it. In both cases return the last known verdict without blocking.
		ready := rc.ready
		rc.mu.Unlock()
		return ready
	}

	// We are the elected prober: run the probe with the lock released so other
	// /ready callers are never serialized behind it.
	rc.inFlight = true
	rc.mu.Unlock()

	verdict := rc.probe(context.Background())

	rc.mu.Lock()
	rc.ready = verdict
	rc.checkedAt = rc.now()
	rc.hasResult = true
	rc.inFlight = false
	rc.mu.Unlock()
	return verdict
}

// probeCKAN reports whether the CKAN Action API is reachable (sources.Ping),
// bounded by readinessProbeTimeout. No client (no CKAN URL) is not reachable.
func probeCKAN(ctx context.Context, c *sources.CKANClient) bool {
	if c == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, readinessProbeTimeout)
	defer cancel()
	return c.Ping(ctx)
}

// probeStorage reports whether the configured CKAN storage mount is readable.
// An empty path is treated as not ready (the server cannot read resource
// files). The path must exist, be a directory, and be listable.
func probeStorage(storagePath string) bool {
	if storagePath == "" {
		return false
	}
	info, err := os.Stat(storagePath)
	if err != nil || !info.IsDir() {
		return false
	}
	// Confirm the directory is actually readable (a stale NFS mount can stat but
	// fail to open).
	f, err := os.Open(storagePath)
	if err != nil {
		return false
	}
	defer f.Close()
	if _, err := f.ReadDir(1); err != nil && !errors.Is(err, io.EOF) {
		// An empty but readable directory returns io.EOF, which is fine.
		return false
	}
	return true
}

// ckanSettings returns the [collector.CkanCollector] settings, or the zero
// value (no URL, no storage path: not ready) when there are none.
func (h *handler) ckanSettings() config.CKANConfig {
	if h.pcConfig == nil || h.pcConfig.CKAN == nil {
		return config.CKANConfig{}
	}
	return *h.pcConfig.CKAN
}
