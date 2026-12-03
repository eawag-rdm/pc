package server

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/testkit"
)

func newTestCache(t *testing.T, maxEntries int, maxAge time.Duration) *resultCache {
	t.Helper()
	c, err := newResultCache(t.TempDir(), maxEntries, maxAge)
	if err != nil {
		t.Fatalf("newResultCache: %v", err)
	}
	return c
}

// What it takes to be a storable, servable entry: the filename is built from the
// parsed metadata_modified, and the body is served unparsed, so it has to be the
// JSON object a formatter produces.
const (
	modifiedFixture = "2026-01-01T10:00:00"
	bodyFixture     = `{"result":"x"}`
)

func TestResultCache_StaleReplacement(t *testing.T) {
	c := newTestCache(t, 10, 0)
	const (
		before  = "2026-01-01T10:00:00"
		after   = "2026-01-02T11:00:00"
		newest  = `{"result":"new"}`
		sibling = `{"result":"sibling"}`
	)
	for _, e := range []struct{ id, modified, body string }{
		{"pkg-a", before, sibling}, {"pkg", before, `{"result":"old"}`}, {"pkg", after, newest},
	} {
		if err := c.put(e.id, e.modified, []byte(e.body)); err != nil {
			t.Fatalf("put: %v", err)
		}
	}

	if left, err := os.ReadDir(c.dir); err != nil || len(left) != 2 {
		t.Errorf("each package must be left with one entry, found %d (err %v)", len(left), err)
	}
	if _, ok := c.get("pkg", before); ok {
		t.Error("the superseded entry must not be servable")
	}
	if body, ok := c.get("pkg", after); !ok || string(body) != newest {
		t.Errorf("the new entry must be served byte for byte, got ok=%v body=%q", ok, body)
	}
	if body, ok := c.get("pkg-a", before); !ok || string(body) != sibling {
		t.Errorf("a package whose id starts with another's must survive its re-analysis, got ok=%v body=%q", ok, body)
	}
}

func TestResultCache_ReservedEntriesName(t *testing.T) {
	dir := t.TempDir()
	entries := filepath.Join(dir, entriesDirName)
	testkit.WriteFile(t, entries, []byte("operator data"))

	if c, err := newResultCache(dir, 10, 0); err == nil || c != nil {
		t.Fatalf("a file under the reserved name must fail the start, got cache %v, err %v", c, err)
	}
	if raw, err := os.ReadFile(entries); err != nil || string(raw) != "operator data" {
		t.Errorf("the file must survive untouched, got %q (err %v)", raw, err)
	}
}

func TestResultCache_CreatesMissingParents(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "var", "lib", "pc", "cache")

	c, err := newResultCache(dir, 10, 0)
	if err != nil {
		t.Fatalf("a missing nested cache dir must be created: %v", err)
	}
	if err := c.put("pkg-a", modifiedFixture, []byte(bodyFixture)); err != nil {
		t.Fatalf("put on a fresh deploy: %v", err)
	}
}

func TestResultCache_TTLExpiry(t *testing.T) {
	c := newTestCache(t, 10, time.Hour)
	if err := c.put("pkg", modifiedFixture, []byte(bodyFixture)); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(c.entryPath("pkg", modifiedFixture), base, base); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		age  time.Duration
		want bool
	}{{time.Hour, true}, {2 * time.Hour, false}} {
		c.now = func() time.Time { return base.Add(tc.age) }
		if _, ok := c.get("pkg", modifiedFixture); ok != tc.want {
			t.Errorf("entry aged %v: served = %v, want %v", tc.age, ok, tc.want)
		}
		if got := c.has("pkg"); got != tc.want {
			t.Errorf("entry aged %v: has = %v, want %v", tc.age, got, tc.want)
		}
	}
}

func TestResultCache_Eviction(t *testing.T) {
	c := newTestCache(t, 2, 0)
	for i, id := range []string{"pkg-a", "pkg-b", "pkg-c"} {
		if err := c.put(id, modifiedFixture, []byte(bodyFixture)); err != nil {
			t.Fatal(err)
		}
		// Backdate mtimes so eviction order is deterministic despite
		// sub-second put spacing.
		mod := time.Now().Add(time.Duration(i-10) * time.Minute)
		if err := os.Chtimes(c.entryPath(id, modifiedFixture), mod, mod); err != nil {
			t.Fatal(err)
		}
		c.prune()
	}

	if _, ok := c.get("pkg-a", modifiedFixture); ok {
		t.Error("oldest entry should have been evicted")
	}
	for _, id := range []string{"pkg-b", "pkg-c"} {
		if _, ok := c.get(id, modifiedFixture); !ok {
			t.Errorf("entry %s should have survived eviction", id)
		}
	}
}

func TestResultCache_UncacheableTimestamp(t *testing.T) {
	c := newTestCache(t, 10, 0)
	for _, modified := range []string{"", "yesterday afternoon"} {
		if err := c.put("pkg", modified, []byte(bodyFixture)); !errors.Is(err, errUncacheableTimestamp) {
			t.Errorf("put with metadata_modified %q = %v, want errUncacheableTimestamp", modified, err)
		}
		if _, ok := c.get("pkg", modified); ok {
			t.Errorf("metadata_modified %q must never hit", modified)
		}
	}
	if entries, err := os.ReadDir(c.dir); err != nil || len(entries) != 0 {
		t.Errorf("an uncacheable metadata_modified created %d entries (err %v)", len(entries), err)
	}
}

func TestResultCache_TimestampSpellingsHit(t *testing.T) {
	c := newTestCache(t, 10, 0)
	if err := c.put("my-pkg", "2025-02-19T12:35:21.757747", []byte(`{"result":"x"}`)); err != nil {
		t.Fatalf("put: %v", err)
	}
	body, ok := c.get("my-pkg", "2025-02-19T12:35:21.757Z")
	if !ok || string(body) != `{"result":"x"}` {
		t.Fatalf("the probe's spelling must hit the stored entry, got ok=%v body=%q", ok, body)
	}
	if _, ok := c.get("my-pkg", "2025-02-19T12:35:21.758Z"); ok {
		t.Error("a different instant must still miss")
	}

	// The reverse: what was stored is already canonical, so only the get side can
	// still bridge to the document's own spelling.
	if err := c.put("rev-pkg", "2025-02-19T12:35:21.757Z", []byte(`{"result":"y"}`)); err != nil {
		t.Fatalf("put: %v", err)
	}
	body, ok = c.get("rev-pkg", "2025-02-19T12:35:21.757747")
	if !ok || string(body) != `{"result":"y"}` {
		t.Fatalf("the document's spelling must hit the entry stored from the probe's, got ok=%v body=%q", ok, body)
	}
}
