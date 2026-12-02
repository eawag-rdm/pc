package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// resultCache is the on-disk cache of successful analyze bodies per package,
// wiped at every start. It owns only <dir>/entries (one server per dir); writes
// use temp file + rename, so reads see a whole file or none. Methods are nil-safe.
type resultCache struct {
	dir        string        // <resultCacheDir>/entries, owned wholesale by the cache
	maxEntries int           // evict oldest (mtime) beyond this; <= 0 disables the bound
	maxAge     time.Duration // entries older than this are misses; 0 disables the TTL

	// now is injectable so tests can drive TTL expiry.
	now func() time.Time
}

// entriesDirName is the cache-owned subdirectory of the configured cache dir.
const entriesDirName = "entries"

// clearEntriesDir removes and recreates entriesDir, so a restart is a full
// cache invalidation (config and binary changes both require one).
func clearEntriesDir(entriesDir string) error {
	// Lstat, not Stat: a symlink parked under the reserved name must neither be
	// followed nor unlinked. A failing Lstat (not-exist, unreadable parent) falls
	// through - RemoveAll/MkdirAll then produce the actionable error.
	if fi, err := os.Lstat(entriesDir); err == nil && !fi.Mode().IsDir() {
		return fmt.Errorf("cannot clear result cache entries dir %s: not a directory (the name %q is reserved for the result cache; move it aside)", entriesDir, entriesDirName)
	}
	err := os.RemoveAll(entriesDir)
	if err == nil {
		err = os.MkdirAll(entriesDir, 0o700)
	}
	if err != nil {
		return fmt.Errorf("cannot clear result cache entries dir %s: %v (check write access; read-only mount or changed ownership?)", entriesDir, err)
	}
	return nil
}

// newResultCache builds a cache under dir, clearing the entries of the previous
// run first. An empty dir disables caching (returns nil, no error).
func newResultCache(dir string, maxEntries int, maxAge time.Duration) (*resultCache, error) {
	if dir == "" {
		return nil, nil
	}
	entriesDir := filepath.Join(dir, entriesDirName)
	if err := clearEntriesDir(entriesDir); err != nil {
		return nil, err
	}
	return &resultCache{
		dir:        entriesDir,
		maxEntries: maxEntries,
		maxAge:     maxAge,
		now:        time.Now,
	}, nil
}

// entryPath maps a package id and metadata_modified to their file in the
// entries subdir, or "" when the pair can name no file.
func (c *resultCache) entryPath(packageID, metadataModified string) string {
	if !packageIDPattern.MatchString(packageID) {
		return ""
	}
	canonical, ok := normalizeModifiedTimestamp(metadataModified)
	if !ok {
		return ""
	}
	return filepath.Join(c.dir, packageID+"."+modifiedTimestampToken(canonical)+".json")
}

// normalizeModifiedTimestamp canonicalizes a CKAN metadata_modified string to
// millisecond-precision UTC, so package_search and package_show values compare
// equal.
func normalizeModifiedTimestamp(s string) (string, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		// The isoformat side carries no zone at all; CKAN writes it in UTC,
		// which is also what a zone-less layout yields.
		t, err = time.Parse("2006-01-02T15:04:05.999999999", s)
		if err != nil {
			return "", false
		}
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z07:00"), true
}

// modifiedTimestampToken reduces a canonical timestamp to the token an entry
// filename carries, keeping its alphanumeric bytes and dropping every other one
// - that is what keeps the name path-safe, whatever it is handed.
func modifiedTimestampToken(canonical string) string {
	token := make([]byte, 0, len(canonical))
	for i := 0; i < len(canonical); i++ {
		switch b := canonical[i]; {
		case b >= '0' && b <= '9', b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z':
			token = append(token, b)
		}
	}
	return string(token)
}

// isEntryFile reports whether a name in the entries dir is an entry of the
// package whose filename prefix ("<id>.") is given.
func isEntryFile(name, prefix string) bool {
	return strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".json")
}

// has reports whether a live entry exists for packageID, without reading one.
func (c *resultCache) has(packageID string) bool {
	if c == nil {
		return false
	}
	dir, err := os.Open(c.dir)
	if err != nil {
		return false
	}
	dirEntries, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		return false
	}
	prefix := packageID + "."
	for _, de := range dirEntries {
		if de.IsDir() || !isEntryFile(de.Name(), prefix) {
			continue
		}
		// An entry past the TTL can never be served, so it must buy no probe.
		if c.maxAge > 0 {
			info, err := de.Info()
			if err != nil || c.now().Sub(info.ModTime()) > c.maxAge {
				continue
			}
		}
		return true
	}
	return false
}

// get returns the cached body for packageID if the entry stored for exactly
// this metadataModified exists and is within the TTL.
func (c *resultCache) get(packageID, metadataModified string) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	path := c.entryPath(packageID, metadataModified)
	if path == "" {
		return nil, false
	}
	if c.maxAge > 0 {
		info, err := os.Stat(path)
		if err != nil || c.now().Sub(info.ModTime()) > c.maxAge {
			return nil, false
		}
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	// An entry is served unparsed, so this is its whole validation: anything
	// that does not open a JSON object is torn or foreign, and a miss rewrites it.
	if len(body) == 0 || body[0] != '{' {
		return nil, false
	}
	return body, true
}

// errUncacheableTimestamp reports a metadata_modified that names no entry file
// - missing, or parsing as neither CKAN spelling.
var errUncacheableTimestamp = errors.New("metadata_modified is not cacheable")

// put stores body verbatim as the cached analysis for packageID and enforces
// the entry bound. Failures are returned for logging; caching is best-effort
// and must never fail the request.
func (c *resultCache) put(packageID, metadataModified string, body []byte) error {
	if c == nil {
		return nil
	}
	// The id is checked here rather than left to entryPath so that the two
	// reasons a path can come back empty stay apart.
	if !packageIDPattern.MatchString(packageID) {
		return fmt.Errorf("package id %q is not cacheable", packageID)
	}
	path := c.entryPath(packageID, metadataModified)
	if path == "" {
		return errUncacheableTimestamp
	}
	// Same-dir temp + rename: the entry is either the old file or the complete
	// new one, never a torn write.
	tmp, err := os.CreateTemp(c.dir, "put-*.tmp")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	c.removeSupersededEntries(packageID, filepath.Base(path))
	c.prune()
	return nil
}

// removeSupersededEntries deletes the package's other entry files - what it was
// cached as before this metadata_modified.
func (c *resultCache) removeSupersededEntries(packageID, keep string) {
	dirEntries, err := os.ReadDir(c.dir)
	if err != nil {
		return
	}
	prefix := packageID + "."
	for _, de := range dirEntries {
		name := de.Name()
		if de.IsDir() || name == keep || !isEntryFile(name, prefix) {
			continue
		}
		os.Remove(filepath.Join(c.dir, name))
	}
}

// prune enforces maxEntries by removing the oldest-modified entries. Called
// after each put; best-effort (an unreadable dir just skips pruning).
func (c *resultCache) prune() {
	if c.maxEntries <= 0 {
		return
	}
	dirEntries, err := os.ReadDir(c.dir)
	if err != nil {
		return
	}
	type fileAge struct {
		name string
		mod  time.Time
	}
	var files []fileAge
	for _, de := range dirEntries {
		// The subdir holds only our files, so a .json filter is enough - it
		// keeps a crashed put's leftover put-*.tmp from being counted or
		// evicted as an entry.
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		files = append(files, fileAge{name: de.Name(), mod: info.ModTime()})
	}
	if len(files) <= c.maxEntries {
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.Before(files[j].mod) })
	for _, f := range files[:len(files)-c.maxEntries] {
		os.Remove(filepath.Join(c.dir, f.name))
	}
}
