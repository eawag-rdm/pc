package pdf

import (
	"bytes"
	"encoding/gob"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSweepStaleCacheTemps(t *testing.T) {
	// wazero renames a compiled module into place, so a worker SIGKILLed
	// mid-compile strands the temp file it was writing and nothing else ever
	// removes it. A compile still running in another process must survive.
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

func TestPDFResultRoundTripsEveryErrorCode(t *testing.T) {
	// The wire is the only link between extraction and errors.Is: a code that lost its sentinel
	// would turn a timeout or page limit into a parse failure, so each code is checked here.
	for _, test := range []struct {
		name     string
		code     uint8
		detail   string
		sentinel error
		want     string
	}{
		{"ok", pdfErrNone, "", nil, ""},
		{"timeout", pdfErrTimeout, "", ErrTimeout, "pdf extraction timed out"},
		{"too many pages", pdfErrTooManyPages, "7 pages", ErrTooManyPages, "pdf has too many pages: 7 pages"},
		{"runtime", pdfErrRuntime, "wasm init failed", ErrRuntime, "pdf engine unavailable: wasm init failed"},
		{"other", pdfErrOther, "could not open document", nil, "could not open document"},
	} {
		t.Run(test.name, func(t *testing.T) {
			sent := pdfResult{
				Pages:        [][]byte{nil, []byte("page two")},
				Cut:          Cut{First: 2, Pages: 1},
				ExtractNanos: 42,
				ErrCode:      test.code,
				Detail:       test.detail,
			}
			var buf bytes.Buffer
			require.NoError(t, gob.NewEncoder(&buf).Encode(&sent))
			var got pdfResult
			require.NoError(t, gob.NewDecoder(&buf).Decode(&got))

			assert.Len(t, got.Pages, 2, "empty page placeholders must survive the wire")
			assert.Equal(t, "page two", string(got.Pages[1]))
			assert.Equal(t, Cut{First: 2, Pages: 1}, got.Cut)
			assert.Equal(t, int64(42), got.ExtractNanos)

			err := pdfErrFromWire(got.ErrCode, got.Detail)
			if test.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, test.want, "the cause must arrive as the worker wrote it")
			if test.sentinel != nil {
				assert.ErrorIs(t, err, test.sentinel, "a sentinel must stay matchable across the wire")
			}
		})
	}
}
