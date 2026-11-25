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

// concat joins header fragments.
func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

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
	complexCoder := func(in, out uint64) []byte { return concat([]byte{0x11, 0x00}, n(in), n(out)) }
	// Folders of 64 coders: one simple coder and 63 without streams.
	wideFolders := func(k int) []byte {
		return concat(n(uint64(k)), []byte{0x00}, rep(concat(n(64), []byte{0x01, 0x00}, rep(complexCoder(0, 0), 63)), k))
	}
	// Folders of one coder with 64 inputs, each a packed stream.
	inFolders := func(k int) []byte {
		f := concat(n(1), complexCoder(64, 1))
		for i := uint64(0); i < 64; i++ {
			f = append(f, n(i)...)
		}
		return concat(n(uint64(k)), []byte{0x00}, rep(f, k))
	}
	// Folders of one coder with 63 inputs and 64 outputs, bound in pairs.
	outFolders := func(k int) []byte {
		f := concat(n(1), complexCoder(63, 64))
		for i := uint64(0); i < 63; i++ {
			f = append(f, concat(n(i), n(i+1))...)
		}
		return concat(n(uint64(k)), []byte{0x00}, rep(f, k))
	}
	// Two copy folders whose substream counts are a and b.
	substreams := func(a, b uint64) []byte {
		return concat(unpack, n(2), []byte{0x00}, copyFolder, copyFolder,
			[]byte{0x0c, 0x00, 0x00, 0x00, 0x08, 0x0d}, n(a), n(b), []byte{0x00})
	}
	// k copy folders and f non-empty files: files × folders.
	work := func(k, f int) []byte {
		return concat(unpack, n(uint64(k)), []byte{0x00}, rep(copyFolder, k),
			[]byte{0x0c}, make([]byte, k), []byte{0x00, 0x00, 0x05}, n(uint64(f)), []byte{0x00, 0x00})
	}
	// Eight files; EmptyStream given once per mask.
	emptyStreams := func(masks ...byte) []byte {
		h := concat([]byte{0x01, 0x05}, n(8))
		for _, m := range masks {
			h = append(h, 0x0e, 0x01, m)
		}
		return concat(h, []byte{0x0f, 0x01, 0x00, 0x00, 0x00})
	}
	// Eight empty files and k empty Dummy properties.
	dummies := func(k int) []byte {
		return concat([]byte{0x01, 0x05}, n(8), []byte{0x0e, 0x01, 0xff}, rep([]byte{0x19, 0x00}, k), []byte{0x00, 0x00})
	}
	// An encoded header: the plain header {Header, End} stored by a copy
	// coder whose folder declares the given unpack size.
	encoded := func(unpack uint64) []byte {
		return concat([]byte{0x17, 0x06}, n(0), n(1), []byte{0x09}, n(2),
			[]byte{0x00, 0x07, 0x0b}, n(1), []byte{0x00}, n(1), []byte{0x01, 0x00, 0x0c}, n(unpack), []byte{0x00, 0x00})
	}
	// One file, its names block holding two names and then a name too long
	// for bufio.Scanner: upstream collects names until the scanner fails.
	names := concat([]byte{'a', 0, 0, 0, 'b', 0, 0, 0}, rep([]byte{'c', 0}, 70_000))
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
		{name: "pack streams over", header: concat([]byte{0x01, 0x04, 0x06}, n(0), n(count+1)), tooLarge: true},
		{name: "pack streams at", header: concat([]byte{0x01, 0x04, 0x06}, n(0), n(count))},
		{name: "folders over", header: concat(unpack, n(count+1), []byte{0x00}), tooLarge: true},
		{name: "folders at", header: concat(unpack, n(count), []byte{0x00})},
		{name: "coders over", header: concat(unpack, n(1), []byte{0x00}, n(coders+1)), tooLarge: true},
		{name: "coders at", header: concat(unpack, n(1), []byte{0x00}, n(coders))},
		{name: "coder in over", header: concat(unpack, n(1), []byte{0x00}, n(1), complexCoder(coders+1, 1)), tooLarge: true},
		{name: "coder in at", header: concat(unpack, n(1), []byte{0x00}, n(1), complexCoder(coders, 1))},
		{name: "coder out over", header: concat(unpack, n(1), []byte{0x00}, n(1), complexCoder(1, coders+1)), tooLarge: true},
		{name: "coder out at", header: concat(unpack, n(1), []byte{0x00}, n(1), complexCoder(1, coders))},
		{name: "coder properties over", header: concat(unpack, n(1), []byte{0x00}, n(1), []byte{0x21, 0x00}, n(props+1)), tooLarge: true},
		{name: "coder properties at", header: concat(unpack, n(1), []byte{0x00}, n(1), []byte{0x21, 0x00}, n(props), make([]byte, props))},
		// Each folder within the limits, their sum of coders, inputs or
		// outputs not; the other two sums stay small.
		{name: "summed coders over", header: concat(unpack, wideFolders(count/64+1)), tooLarge: true},
		{name: "summed coders at", header: concat(unpack, wideFolders(count/64))},
		{name: "summed inputs over", header: concat(unpack, inFolders(count/64+1)), tooLarge: true},
		{name: "summed inputs at", header: concat(unpack, inFolders(count/64))},
		{name: "summed outputs over", header: concat(unpack, outFolders(count/64+1)), tooLarge: true},
		{name: "summed outputs at", header: concat(unpack, outFolders(count/64))},
		{name: "unpack streams summed over", header: substreams(count/2, count/2+1), tooLarge: true},
		{name: "unpack streams summed at", header: substreams(count/2, count/2)},
		// The second term wraps the sum back to 1.
		{name: "unpack streams wrapped", header: concat(unpack, n(2), []byte{0x00}, copyFolder, copyFolder,
			[]byte{0x0c, 0x00, 0x00, 0x00, 0x08, 0x0d}, n(2), n(math.MaxUint64), []byte{0x09}, n(0), []byte{0x00}), tooLarge: true},
		{name: "files over", header: concat([]byte{0x01, 0x05}, n(count+1), []byte{0x00, 0x00}), tooLarge: true},
		{name: "files at", header: concat([]byte{0x01, 0x05}, n(count), []byte{0x0e}, n(count/8), rep([]byte{0xff}, count/8), []byte{0x00, 0x00}), want: "ok"},
		// 2^28 + 2, the smallest product over the cap within the count cap
		// (2^28 + 1 = 17 × 15,790,321).
		{name: "files times folders over", header: work(3078, 87211), tooLarge: true},
		{name: "files times folders at", header: work(1<<14, 1<<14), want: "ok"},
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
		{name: "no coders", header: concat(unpack, n(1), []byte{0x00}, n(0)), want: "inconsistent header counts"},
		// One bind pair, no inputs: f.in - 1 would wrap.
		{name: "fewer inputs than bind pairs", header: concat(unpack, n(1), []byte{0x00}, n(1), complexCoder(0, 2), n(0), n(0)),
			want: "inconsistent header counts"},
		{name: "names past the count", header: concat([]byte{0x01, 0x05}, n(1), []byte{0x11}, n(uint64(len(names)+1)), []byte{0x00}, names, []byte{0x00, 0x00}),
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
				r, err := sevenzip.OpenReader(path)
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
