package readers

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/bodgit/sevenzip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeSevenZipSized is writeSevenZip with the next-header size declared as
// size instead of len(next).
func writeSevenZipSized(t *testing.T, body, next []byte, size uint64) string {
	t.Helper()
	start := binary.LittleEndian.AppendUint64(nil, uint64(len(body)))
	start = binary.LittleEndian.AppendUint64(start, size)
	start = binary.LittleEndian.AppendUint32(start, crc32.ChecksumIEEE(next))
	out := []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4}
	out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(start))
	out = append(append(append(out, start...), body...), next...)
	path := filepath.Join(t.TempDir(), "hdr.7z")
	require.NoError(t, os.WriteFile(path, out, 0o600))
	return path
}

// Each limit has a row just over it, refused as too large, and a row at it,
// which must not be. Without a check the over row fails with another error or
// none, and stays small enough not to exhaust memory.
func TestSevenZipHeaderCounts(t *testing.T) {
	const (
		count  = 1 << 17  // maxHeaderCount
		coders = 64       // maxCoders
		props  = 1 << 10  // maxCoderProperties
		size   = 16 << 20 // maxHeaderSize
	)
	n := sevenZipNumber
	rep := bytes.Repeat
	unpack := []byte{0x01, 0x04, 0x07, 0x0b} // Header, MainStreamsInfo, UnpackInfo, Folder
	copyFolder := []byte{0x01, 0x01, 0x00}   // one simple coder, id 0x00 (copy)
	// complexCoder is a coder with id 0x00 and the given stream counts.
	complexCoder := func(in, out uint64) []byte { return bytes.Join([][]byte{{0x11, 0x00}, n(in), n(out)}, nil) }
	// Folders of 64 coders: one simple coder and 63 without streams.
	wideFolders := func(k int) []byte {
		return bytes.Join([][]byte{n(uint64(k)), {0x00}, rep(bytes.Join([][]byte{n(64), {0x01, 0x00}, rep(complexCoder(0, 0), 63)}, nil), k)}, nil)
	}
	// Folders of one coder with 64 inputs, each a packed stream.
	inFolders := func(k int) []byte {
		f := bytes.Join([][]byte{n(1), complexCoder(64, 1)}, nil)
		for i := uint64(0); i < 64; i++ {
			f = append(f, n(i)...)
		}
		return bytes.Join([][]byte{n(uint64(k)), {0x00}, rep(f, k)}, nil)
	}
	// Folders of one coder with 63 inputs and 64 outputs, bound in pairs.
	outFolders := func(k int) []byte {
		f := bytes.Join([][]byte{n(1), complexCoder(63, 64)}, nil)
		for i := uint64(0); i < 63; i++ {
			f = append(f, bytes.Join([][]byte{n(i), n(i + 1)}, nil)...)
		}
		return bytes.Join([][]byte{n(uint64(k)), {0x00}, rep(f, k)}, nil)
	}
	// Two copy folders whose substream counts are a and b.
	substreams := func(a, b uint64) []byte {
		return bytes.Join([][]byte{unpack, n(2), {0x00}, copyFolder, copyFolder,
			{0x0c, 0x00, 0x00, 0x00, 0x08, 0x0d}, n(a), n(b), {0x00}}, nil)
	}
	// k copy folders, a SubStreamsInfo of one stream per folder and no CRCs
	// (the reader indexes the digests per file), and f non-empty files.
	work := func(k, f int) []byte {
		return bytes.Join([][]byte{unpack, n(uint64(k)), {0x00}, rep(copyFolder, k),
			{0x0c}, make([]byte, k), {0x00, 0x08, 0x0a, 0x00}, make([]byte, (k+7)/8),
			{0x00, 0x00, 0x05}, n(uint64(f)), {0x00, 0x00}}, nil)
	}
	// Eight files; EmptyStream given once per mask.
	emptyStreams := func(masks ...byte) []byte {
		h := bytes.Join([][]byte{{0x01, 0x05}, n(8)}, nil)
		for _, m := range masks {
			h = append(h, 0x0e, 0x01, m)
		}
		return bytes.Join([][]byte{h, {0x0f, 0x01, 0x00, 0x00, 0x00}}, nil)
	}
	// Eight empty files and k empty Dummy properties.
	dummies := func(k int) []byte {
		return bytes.Join([][]byte{{0x01, 0x05}, n(8), {0x0e, 0x01, 0xff}, rep([]byte{0x19, 0x00}, k), {0x00, 0x00}}, nil)
	}
	// An encoded header: the plain header {Header, End} stored by a copy
	// coder whose folder declares the given unpack size.
	encoded := func(unpack uint64) []byte {
		return bytes.Join([][]byte{{0x17, 0x06}, n(0), n(1), {0x09}, n(2),
			{0x00, 0x07, 0x0b}, n(1), {0x00}, n(1), {0x01, 0x00, 0x0c}, n(unpack), {0x00, 0x00}}, nil)
	}
	// One file, its names block holding two names and then a name too long
	// for bufio.Scanner: upstream collects names until the scanner fails.
	names := bytes.Join([][]byte{{'a', 0, 0, 0, 'b', 0, 0, 0}, rep([]byte{'c', 0}, 70_000)}, nil)
	plainEnd := []byte{0x01, 0x00}

	type row struct {
		name     string
		header   []byte
		body     []byte
		size     uint64 // declared next-header size; 0 means len(header)
		tooLarge bool
		want     string // for other rows: "" any outcome, "ok" no error, else a substring of the error
	}
	rows := []row{
		{name: "pack streams over", header: bytes.Join([][]byte{{0x01, 0x04, 0x06}, n(0), n(count + 1)}, nil), tooLarge: true},
		{name: "pack streams at", header: bytes.Join([][]byte{{0x01, 0x04, 0x06}, n(0), n(count)}, nil)},
		{name: "folders over", header: bytes.Join([][]byte{unpack, n(count + 1), {0x00}}, nil), tooLarge: true},
		{name: "folders at", header: bytes.Join([][]byte{unpack, n(count), {0x00}}, nil)},
		{name: "coders over", header: bytes.Join([][]byte{unpack, n(1), {0x00}, n(coders + 1)}, nil), tooLarge: true},
		{name: "coders at", header: bytes.Join([][]byte{unpack, n(1), {0x00}, n(coders)}, nil)},
		{name: "coder in over", header: bytes.Join([][]byte{unpack, n(1), {0x00}, n(1), complexCoder(coders+1, 1)}, nil), tooLarge: true},
		{name: "coder in at", header: bytes.Join([][]byte{unpack, n(1), {0x00}, n(1), complexCoder(coders, 1)}, nil)},
		{name: "coder out over", header: bytes.Join([][]byte{unpack, n(1), {0x00}, n(1), complexCoder(1, coders+1)}, nil), tooLarge: true},
		{name: "coder out at", header: bytes.Join([][]byte{unpack, n(1), {0x00}, n(1), complexCoder(1, coders)}, nil)},
		{name: "coder properties over", header: bytes.Join([][]byte{unpack, n(1), {0x00}, n(1), {0x21, 0x00}, n(props + 1)}, nil), tooLarge: true},
		{name: "coder properties at", header: bytes.Join([][]byte{unpack, n(1), {0x00}, n(1), {0x21, 0x00}, n(props), make([]byte, props)}, nil)},
		// Each folder within the limits, their sum of coders, inputs or
		// outputs not; the other two sums stay small.
		{name: "summed coders over", header: bytes.Join([][]byte{unpack, wideFolders(count/64 + 1)}, nil), tooLarge: true},
		{name: "summed coders at", header: bytes.Join([][]byte{unpack, wideFolders(count / 64)}, nil)},
		{name: "summed inputs over", header: bytes.Join([][]byte{unpack, inFolders(count/64 + 1)}, nil), tooLarge: true},
		{name: "summed inputs at", header: bytes.Join([][]byte{unpack, inFolders(count / 64)}, nil)},
		{name: "summed outputs over", header: bytes.Join([][]byte{unpack, outFolders(count/64 + 1)}, nil), tooLarge: true},
		{name: "summed outputs at", header: bytes.Join([][]byte{unpack, outFolders(count / 64)}, nil)},
		{name: "unpack streams summed over", header: substreams(count/2, count/2+1), tooLarge: true},
		{name: "unpack streams summed at", header: substreams(count/2, count/2)},
		// The second term wraps the sum back to 1.
		{name: "unpack streams wrapped", header: bytes.Join([][]byte{unpack, n(2), {0x00}, copyFolder, copyFolder,
			{0x0c, 0x00, 0x00, 0x00, 0x08, 0x0d}, n(2), n(math.MaxUint64), {0x09}, n(0), {0x00}}, nil), tooLarge: true},
		{name: "files over", header: bytes.Join([][]byte{{0x01, 0x05}, n(count + 1), {0x00, 0x00}}, nil), tooLarge: true},
		{name: "files at", header: bytes.Join([][]byte{{0x01, 0x05}, n(count), {0x0e}, n(count / 8), rep([]byte{0xff}, count/8), {0x00, 0x00}}, nil), want: "ok"},
		// Non-solid, one folder per file, with SubStreamsInfo so that opening
		// looks up each file's folder: a walk over the folders per file
		// (files × folders) misses the deadline.
		{name: "files times folders", header: work(100000, 100000), want: "ok"},
		{name: "files property repeated", header: emptyStreams(0x00, 0xff), want: "header property repeated"},
		{name: "files property once", header: emptyStreams(0xff), want: "ok"},
		// 7-Zip may pad with Dummy more than once, up to maxDummies (64).
		{name: "dummy at", header: dummies(64), want: "ok"},
		{name: "dummy over", header: dummies(65), want: "header property repeated"},
		{name: "plain header size over", header: plainEnd, size: size + 1, tooLarge: true},
		{name: "plain header size at", header: plainEnd, size: size, want: "ok"},
		{name: "encoded header size over", header: encoded(size + 1), body: plainEnd, tooLarge: true},
		{name: "encoded header size at", header: encoded(size), body: plainEnd, want: "ok"},
		// No coders: f.out - 1 would wrap.
		{name: "no coders", header: bytes.Join([][]byte{unpack, n(1), {0x00}, n(0)}, nil), want: "inconsistent header counts"},
		// One bind pair, no inputs: f.in - 1 would wrap.
		{name: "fewer inputs than bind pairs", header: bytes.Join([][]byte{unpack, n(1), {0x00}, n(1), complexCoder(0, 2), n(0), n(0)}, nil),
			want: "inconsistent header counts"},
		{name: "names past the count", header: bytes.Join([][]byte{{0x01, 0x05}, n(1), {0x11}, n(uint64(len(names) + 1)), {0x00}, names, {0x00, 0x00}}, nil),
			want: "wrong number of filenames"},
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			size := c.size
			if size == 0 {
				size = uint64(len(c.header))
			}
			path := writeSevenZipSized(t, c.body, c.header, size)
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			err := withDeadline(t, 2*time.Second, func() (err error) {
				// A regression may panic in the parser; fail the row, not the binary.
				defer func() {
					if p := recover(); p != nil {
						err = fmt.Errorf("panic: %v", p)
					}
				}()
				r, err := sevenzip.OpenReader(path, sevenzip.Options{})
				if r != nil {
					r.Close()
				}
				return err
			})
			runtime.ReadMemStats(&after)
			assert.Equal(t, c.tooLarge, errors.Is(err, sevenzip.ErrHeaderTooLarge), "got %v", err)
			switch c.want {
			case "":
			case "ok":
				assert.NoError(t, err)
			default:
				if assert.Error(t, err) {
					assert.Contains(t, err.Error(), c.want)
				}
			}
			assert.Less(t, after.HeapSys, before.HeapSys+64<<20, "heap grew while refusing the header")
		})
	}
}
