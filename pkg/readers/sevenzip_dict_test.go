package readers

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bodgit/sevenzip"
	"github.com/eawag-rdm/pc/pkg/structs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The archives below are built by hand: one folder with one coder, whose
// dictionary property is the only thing that varies. A refused coder is never
// fed data, so the LZMA streams are placeholders; LZMA2 uses an uncompressed
// chunk, which decodes.

var (
	sevenZipLZMA  = []byte{0x03, 0x01, 0x01}
	sevenZipLZMA2 = []byte{0x21}
	sevenZipText  = []byte(strings.Repeat("hello secret world\n", 20))
)

// sevenZipNumber encodes v as a 7z variable-length number.
func sevenZipNumber(v uint64) []byte {
	for l := 0; l < 8; l++ {
		if hi := v >> (8 * l); hi < 1<<(7-l) {
			b := []byte{byte(0xff<<(8-l)) | byte(hi)}
			for i := 0; i < l; i++ {
				b = append(b, byte(v>>(8*i)))
			}
			return b
		}
	}
	return binary.LittleEndian.AppendUint64([]byte{0xff}, v)
}

// sevenZipStreams is a StreamsInfo of one pack stream and one single-coder folder.
func sevenZipStreams(packPos, packSize uint64, id, props []byte, unpack uint64) []byte {
	var h bytes.Buffer
	h.WriteByte(0x06) // PackInfo
	h.Write(sevenZipNumber(packPos))
	h.Write(sevenZipNumber(1))
	h.WriteByte(0x09) // Size
	h.Write(sevenZipNumber(packSize))
	h.Write([]byte{0x00, 0x07, 0x0b}) // End, UnpackInfo, Folder
	h.Write(sevenZipNumber(1))
	h.WriteByte(0x00) // not external
	h.Write(sevenZipNumber(1))
	h.WriteByte(byte(len(id)) | 0x20) // simple coder with properties
	h.Write(id)
	h.Write(sevenZipNumber(uint64(len(props))))
	h.Write(props)
	h.WriteByte(0x0c) // CodersUnpackSize
	h.Write(sevenZipNumber(unpack))
	h.Write([]byte{0x00, 0x00}) // End UnpackInfo, End StreamsInfo
	return h.Bytes()
}

// sevenZipHeader is a plain header for one file "a.txt".
func sevenZipHeader(packSize uint64, id, props []byte, unpack uint64) []byte {
	var names bytes.Buffer
	names.WriteByte(0x00) // not external
	for _, r := range "a.txt" {
		names.Write([]byte{byte(r), 0})
	}
	names.Write([]byte{0, 0})
	var h bytes.Buffer
	h.Write([]byte{0x01, 0x04}) // Header, MainStreamsInfo
	h.Write(sevenZipStreams(0, packSize, id, props, unpack))
	h.WriteByte(0x05) // FilesInfo
	h.Write(sevenZipNumber(1))
	h.WriteByte(0x11) // Name
	h.Write(sevenZipNumber(uint64(names.Len())))
	h.Write(names.Bytes())
	h.Write([]byte{0x00, 0x00})
	return h.Bytes()
}

// writeSevenZip writes signature header, packed body and next header.
func writeSevenZip(t *testing.T, body, next []byte) string {
	t.Helper()
	start := binary.LittleEndian.AppendUint64(nil, uint64(len(body)))
	start = binary.LittleEndian.AppendUint64(start, uint64(len(next)))
	start = binary.LittleEndian.AppendUint32(start, crc32.ChecksumIEEE(next))
	out := []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4}
	out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(start))
	out = append(append(append(out, start...), body...), next...)
	path := filepath.Join(t.TempDir(), "dict.7z")
	require.NoError(t, os.WriteFile(path, out, 0o600))
	return path
}

// lzma2Archive holds "a.txt" as one uncompressed LZMA2 chunk under the given
// dictionary property.
func lzma2Archive(t *testing.T, prop byte) string {
	body := append([]byte{0x01, byte((len(sevenZipText) - 1) >> 8), byte(len(sevenZipText) - 1)}, sevenZipText...)
	body = append(body, 0x00)
	return writeSevenZip(t, body, sevenZipHeader(uint64(len(body)), sevenZipLZMA2, []byte{prop}, uint64(len(sevenZipText))))
}

func lzmaProps(dict uint32) []byte {
	return binary.LittleEndian.AppendUint32([]byte{0x5d}, dict)
}

// setDictionaryLimit sets the process-wide limit for one test.
func setDictionaryLimit(t *testing.T, n uint64) {
	prev := sevenzip.MaxDictionarySize()
	sevenzip.SetMaxDictionarySize(n)
	t.Cleanup(func() { sevenzip.SetMaxDictionarySize(prev) })
}

// assertHeapFlat runs fn and fails if the heap grew by 64 MiB or more.
func assertHeapFlat(t *testing.T, fn func()) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	assert.Less(t, after.HeapSys, before.HeapSys+64<<20, "heap grew while refusing the dictionary")
}

// scan7z drains a 7z through the content iterator, with the iterator's total
// archive memory limit equal to the dictionary limit (as analysis.Run sets it);
// 0 keeps the default test limits.
func scan7z(path string, limit uint64) (map[string][]byte, []structs.Message) {
	limits := testMemberLimits
	if limit != 0 {
		limits.MaxTotalMemory = int64(limit)
	}
	u := InitArchiveIterator(context.Background(), path, "dict.7z", limits, nil)
	defer u.Close()
	return drainMembers(u), u.SkipMessages()
}

func assertMemberRefused(t *testing.T, path string, limit uint64) {
	t.Helper()
	got, skips := scan7z(path, limit)
	assert.Empty(t, got)
	require.Len(t, skips, 1)
	assert.Equal(t, fmt.Sprintf("Skipped content scan of archive member: 7z dictionary exceeds the total archive memory limit (%d bytes).", limit), skips[0].Reason)
	assert.False(t, skips[0].Transient)
	assert.Equal(t, "a.txt", skips[0].Source.(structs.File).Name)
}

func assertMemberAccepted(t *testing.T, path string, limit uint64) {
	t.Helper()
	got, skips := scan7z(path, limit)
	assert.Empty(t, skips)
	assert.Equal(t, sevenZipText, got["a.txt"])
}

// encodedHeaderArchive has an LZMA-encoded header with the given properties.
func encodedHeaderArchive(t *testing.T, props []byte) string {
	packed := []byte("placeholder, never decoded")
	next := append([]byte{0x17}, sevenZipStreams(0, uint64(len(packed)), sevenZipLZMA, props, 64)...)
	return writeSevenZip(t, packed, next)
}

// lzmaMemberArchive holds "a.txt" under one LZMA coder with the given properties.
func lzmaMemberArchive(t *testing.T, props []byte) string {
	packed := []byte("placeholder, never decoded")
	return writeSevenZip(t, packed, sevenZipHeader(uint64(len(packed)), sevenZipLZMA, props, uint64(len(sevenZipText))))
}

func TestSevenZipDictionaryLimit_LZMA2Member(t *testing.T) {
	const limit = 100 << 20
	setDictionaryLimit(t, limit)
	path := lzma2Archive(t, 39) // 3 GiB

	assertHeapFlat(t, func() {
		// The member's dictionary is not needed to list the names.
		files, truncated, err := Read7ZipFileListWithDisplayName(path, "dict.7z", 10)
		require.NoError(t, err)
		assert.False(t, truncated)
		require.Len(t, files, 1)
		assert.Equal(t, "a.txt", files[0].Name)

		assertMemberRefused(t, path, limit)
	})
}

func TestSevenZipDictionaryLimit_Unset(t *testing.T) {
	setDictionaryLimit(t, 0)
	assertMemberAccepted(t, lzma2Archive(t, 18), 0) // 2 MiB
}

func TestSevenZipDictionaryLimit_Boundary(t *testing.T) {
	for _, c := range []struct {
		name  string
		prop  byte
		limit uint64
		ok    bool
	}{
		{"2MiB below", 18, 2<<20 - 1, false},
		{"2MiB equal", 18, 2 << 20, true},
		{"3MiB below", 19, 3<<20 - 1, false}, // odd property: the p&1 term
		{"3MiB equal", 19, 3 << 20, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			setDictionaryLimit(t, c.limit)
			path := lzma2Archive(t, c.prop)
			if c.ok {
				assertMemberAccepted(t, path, c.limit)
			} else {
				assertMemberRefused(t, path, c.limit)
			}
		})
	}
}

// TestSevenZipDictionaryLimit_LZMA2OutOfFormula: above 40 the decoder does not
// use the formula (rejects, or falls back to 8 MiB from 104 on).
func TestSevenZipDictionaryLimit_LZMA2OutOfFormula(t *testing.T) {
	const limit = 100 << 20
	setDictionaryLimit(t, limit)
	assertMemberRefused(t, lzma2Archive(t, 104), limit)
}

func TestSevenZipDictionaryLimit_EncodedHeader(t *testing.T) {
	const limit = 100 << 20
	for _, c := range []struct {
		name  string
		props []byte
	}{
		{"1GiB", lzmaProps(1 << 30)},
		{"no properties", []byte{}}, // the decoder would take the dictionary from the unpack size
	} {
		t.Run(c.name, func(t *testing.T) {
			setDictionaryLimit(t, limit)
			path := encodedHeaderArchive(t, c.props)

			assertHeapFlat(t, func() {
				_, _, err := Read7ZipFileListWithDisplayName(path, "dict.7z", 10)
				require.True(t, errors.Is(err, sevenzip.ErrDictionaryTooLarge), "got %v", err)
				assert.False(t, IsTransientReadError(err))

				got, skips := scan7z(path, limit)
				assert.Empty(t, got)
				require.Len(t, skips, 1)
				assert.Equal(t, fmt.Sprintf("Skipped content scan of archive: 7z dictionary exceeds the total archive memory limit (%d bytes).", limit), skips[0].Reason)
				assert.False(t, skips[0].Transient)
				assert.Equal(t, "dict.7z", skips[0].Source.(structs.File).Name)
			})
		})
	}
}

func TestSevenZipDictionaryLimit_LZMAMember(t *testing.T) {
	const limit = 100 << 20
	for _, c := range []struct {
		name  string
		props []byte
	}{
		// Small content: the decoder would clamp the dictionary to it, the check does not.
		{"1GiB", lzmaProps(1 << 30)},
		{"no properties", []byte{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			setDictionaryLimit(t, limit)
			path := lzmaMemberArchive(t, c.props)
			assertHeapFlat(t, func() { assertMemberRefused(t, path, limit) })
		})
	}
}

// lzma2PairArchive holds "a.txt" in one folder of two chained LZMA2 coders,
// each an uncompressed chunk: coder 0 reads the pack stream, coder 1 its output.
func lzma2PairArchive(t *testing.T, prop0, prop1 byte) string {
	chunk := func(b []byte) []byte {
		return append(append([]byte{0x01, byte((len(b) - 1) >> 8), byte(len(b) - 1)}, b...), 0x00)
	}
	inner := chunk(sevenZipText)
	body := chunk(inner)
	n := sevenZipNumber
	var h bytes.Buffer
	h.Write([]byte{0x01, 0x04, 0x06}) // Header, MainStreamsInfo, PackInfo
	h.Write(concat(n(0), n(1), []byte{0x09}, n(uint64(len(body))), []byte{0x00}))
	h.Write([]byte{0x07, 0x0b, 0x01, 0x00, 0x02})                     // UnpackInfo, Folder, 1 folder, not external, 2 coders
	h.Write([]byte{0x21, 0x21, 0x01, prop0, 0x21, 0x21, 0x01, prop1}) // LZMA2 coders with one property byte
	h.Write([]byte{0x01, 0x00})                                       // bind pair: input 1 <- output 0
	h.Write(concat([]byte{0x0c}, n(uint64(len(inner))), n(uint64(len(sevenZipText))), []byte{0x00, 0x00}))
	files := sevenZipHeader(0, sevenZipLZMA2, []byte{0}, 0)
	h.Write(files[bytes.IndexByte(files, 0x05):]) // FilesInfo of the single-coder header
	return writeSevenZip(t, body, h.Bytes())
}

// The limit holds for the sum over a folder's coders, each built with its own
// dictionary.
func TestSevenZipDictionaryLimit_FolderSum(t *testing.T) {
	const limit = 4 << 20
	setDictionaryLimit(t, limit)
	path := lzma2PairArchive(t, 18, 18) // 2 MiB each
	assertMemberAccepted(t, path, limit)

	setDictionaryLimit(t, limit-1)
	assertHeapFlat(t, func() { assertMemberRefused(t, path, limit-1) })
}
