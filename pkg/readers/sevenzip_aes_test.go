package readers

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bodgit/sevenzip"
	"github.com/eawag-rdm/pc/pkg/structs"
	"github.com/stretchr/testify/assert"
)

// withDeadline runs fn in a goroutine and returns its result, failing the test
// if it takes longer than d, so a regression into an endless derivation or
// parse fails instead of hanging the suite (the goroutine is left behind). fn
// must not assert: assert on the result, in the test goroutine.
func withDeadline[T any](t *testing.T, d time.Duration, fn func() T) T {
	t.Helper()
	done := make(chan T, 1)
	go func() { done <- fn() }()
	select {
	case r := <-done:
		return r
	case <-time.After(d):
		t.Fatalf("did not return within %v", d)
		panic("unreachable")
	}
}

// encryptedScan is what the paths under test return for one archive.
type encryptedScan struct {
	files []structs.File
	err   error
	got   map[string][]byte
	skips []structs.Message
}

func scanEncrypted(path string) encryptedScan {
	var r encryptedScan
	r.files, _, r.err = Read7ZipFileListWithDisplayName(path, "enc.7z", 10)
	r.got, r.skips = scan7z(path, 0)
	return r
}

// aesProps declares an AES coder with the given key-derivation cycles, no salt
// and a 16-byte IV.
func aesProps(cycles byte) []byte {
	return append([]byte{0x40 | cycles, 0x0f}, make([]byte, 16)...)
}

var sevenZipAES = []byte{0x06, 0xf1, 0x07, 0x01}

func TestSevenZipEncrypted(t *testing.T) {
	packed := make([]byte, 384) // never decrypted
	for _, cycles := range []byte{19, 62} {
		t.Run(fmt.Sprintf("member cycles %d", cycles), func(t *testing.T) {
			path := writeSevenZip(t, packed, sevenZipHeader(uint64(len(packed)), sevenZipAES, aesProps(cycles), uint64(len(sevenZipText))))
			r := withDeadline(t, 500*time.Millisecond, func() encryptedScan { return scanEncrypted(path) })
			assert.NoError(t, r.err) // the names are not encrypted
			assert.Len(t, r.files, 1)
			assert.Empty(t, r.got)
			if assert.Len(t, r.skips, 1) {
				assert.Equal(t, "Skipped content scan of archive member: member is encrypted.", r.skips[0].Content)
				assert.False(t, r.skips[0].Transient)
				assert.Equal(t, "a.txt", r.skips[0].Source.(structs.File).Name)
			}
		})
		t.Run(fmt.Sprintf("header cycles %d", cycles), func(t *testing.T) {
			next := append([]byte{0x17}, sevenZipStreams(0, uint64(len(packed)), sevenZipAES, aesProps(cycles), 64)...)
			path := writeSevenZip(t, packed, next)
			r := withDeadline(t, 500*time.Millisecond, func() encryptedScan { return scanEncrypted(path) })
			assert.True(t, errors.Is(r.err, sevenzip.ErrPasswordRequired), "got %v", r.err)
			assert.False(t, IsTransientReadError(r.err))
			assert.Empty(t, r.got)
			if assert.Len(t, r.skips, 1) {
				assert.Equal(t, "Skipped content scan of archive: archive is encrypted.", r.skips[0].Content)
				assert.False(t, r.skips[0].Transient)
			}
		})
	}
}
