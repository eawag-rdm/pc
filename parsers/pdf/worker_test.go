package pdf

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSweepStaleCacheTemps(t *testing.T) {
	// A worker killed mid-compile strands its temp file; a young one may be a compile in flight.
	root := t.TempDir()
	version := filepath.Join(root, "wazero-v1.2.3-amd64-linux")
	require.NoError(t, os.MkdirAll(version, 0o755))

	write := func(name string, age time.Duration) string {
		path := filepath.Join(version, name)
		require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
		when := time.Now().Add(-age)
		require.NoError(t, os.Chtimes(path, when, when))
		return path
	}
	stale := write("module.123.tmp", 2*time.Hour)
	fresh := write("module.456.tmp", time.Minute)
	cached := write("0102030405060708", 2*time.Hour)

	sweepStaleCacheTemps(root)

	assert.NoFileExists(t, stale, "an abandoned temp file must be removed")
	assert.FileExists(t, fresh, "a temp file this young may still be a compile in flight")
	assert.FileExists(t, cached, "a cache entry is not a temp file")
}

func TestPDFErrFromWire(t *testing.T) {
	err := pdfErrFromWire(pdfErrRuntime, "wasm init failed")
	assert.ErrorIs(t, err, ErrRuntime)
	assert.EqualError(t, err, "pdf engine unavailable: wasm init failed")
}
