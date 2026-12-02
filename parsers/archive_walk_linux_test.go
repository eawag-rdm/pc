package parsers

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/bodgit/sevenzip"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failReads makes every later read of the open file at path fail as a broken
// disk would, with an *fs.PathError: a write-only descriptor takes the place
// of the reader's, so a read gets EBADF.
func failReads(t *testing.T, path string) {
	t.Helper()
	w, err := os.OpenFile(filepath.Join(t.TempDir(), "w"), os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	defer w.Close()
	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	replaced := 0
	for _, e := range entries {
		if target, err := os.Readlink("/proc/self/fd/" + e.Name()); err != nil || target != path {
			continue
		}
		fd, err := strconv.Atoi(e.Name())
		require.NoError(t, err)
		require.NoError(t, syscall.Dup3(int(w.Fd()), fd, syscall.O_CLOEXEC))
		replaced++
	}
	require.Equal(t, 1, replaced, "open descriptors of %s", path)
}

// TestArchiveMemberOpenErrorIsTransient: a member that cannot be opened
// because reading the archive failed is a read a retry may clear, so the
// result must not be cached.
func TestArchiveMemberOpenErrorIsTransient(t *testing.T) {
	for _, ext := range []string{".zip", ".7z"} {
		t.Run(ext, func(t *testing.T) {
			raw, err := os.ReadFile("../testdata/archives/ten_valid_files" + ext)
			require.NoError(t, err)
			path := filepath.Join(t.TempDir(), "open"+ext)
			require.NoError(t, os.WriteFile(path, raw, 0o600))

			// Opened here, so the reads can fail after the index is read and
			// before the first member is opened.
			u := newWalker(context.Background(), nil, archiveAt(path, "open"+ext), WalkRequest{Limits: testMemberLimits})
			yielded := 0
			u.yield = func(Member) bool { yielded++; return true }
			if ext == ".zip" {
				r, err := zip.OpenReader(path)
				require.NoError(t, err)
				defer r.Close()
				failReads(t, path)
				walkIndexed(u, r.File, config.ZipIndexEntry, zipMeta, nil)
			} else {
				r, err := sevenzip.OpenReader(path)
				require.NoError(t, err)
				defer r.Close()
				failReads(t, path)
				walkIndexed(u, r.File, config.SevenZipIndexEntry, sevenZipMeta, func(f *sevenzip.File) int { return f.Stream })
			}

			assert.Zero(t, yielded)
			skips := u.skips
			assert.Len(t, skips, 10)
			for _, s := range skips {
				assert.Equal(t, model.ReasonUnreadable, s.Reason, s.Member)
				assert.True(t, s.Transient, s.Member)
			}
		})
	}
}
