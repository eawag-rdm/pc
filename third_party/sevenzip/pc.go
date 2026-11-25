// Local addition by pc, not part of upstream bodgit/sevenzip: limits pc adds for
// untrusted archives, wired in by the hooks marked "pc:" in struct.go, types.go
// and reader.go.
//
// Dictionary: an LZMA or LZMA2 coder allocates the dictionary its properties
// declare (up to 3 GiB) before reading any data, so a tiny archive could
// exhaust memory. pc sets a process-wide limit; FolderReader refuses a folder
// whose coders together declare more, before building any of them: a folder
// may chain up to 64 coders, each allocating its own dictionary.
//
// Password: an AES coder derives its key in 1<<cycles SHA-256 rounds, cycles
// read from the header (up to 62), before reading any data. Without a password
// the key is useless, so coderReader refuses the coder instead.
//
// Header counts: the header parser sizes slices by counts read from the header
// before reading the entries, so a few bytes could reserve gigabytes. The
// parser checks each count, and each sum of counts, against the limits below.
// readNames stops at the first name past the declared count instead of
// collecting every name the block holds. An encoded header decodes to the size
// its folder declares, so init refuses a header above maxHeaderSize before
// reading or decoding it. A FilesInfo property may appear only once, idDummy
// padding at most maxDummies times: each repeat would redo work proportional to
// the file count, or cost a loop turn per two header bytes.

package sevenzip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync/atomic"
)

// ErrPasswordRequired is returned for an encrypted folder when no password was
// given.
var ErrPasswordRequired = errors.New("sevenzip: encrypted, no password given")

// ErrHeaderTooLarge is returned when a header count or the header size exceeds
// pc's limits.
var ErrHeaderTooLarge = errors.New("sevenzip: header exceeds the parser's limits")

// errHeaderCounts is returned when header counts contradict each other in a
// way that would wrap a subtraction.
var errHeaderCounts = errors.New("sevenzip: inconsistent header counts")

// errHeaderRepeated is returned for a FilesInfo property given twice, or Dummy
// given more than maxDummies times.
var errHeaderRepeated = errors.New("sevenzip: header property repeated")

// Header limits. pc scans at most 1,000 members per archive by default, so
// maxHeaderCount sits far above any archive it scans while bounding what a
// header can make the parser allocate. Above it the name checks, which cover the
// whole member list, are given up too; that is accepted. 7-Zip itself allows at
// most 64 coders per folder; real coders have at most a few dozen property
// bytes.
const (
	maxHeaderCount     = 1 << 17  // files, folders, pack streams, unpack streams, and their sums
	maxCoders          = 64       // coders per folder, in/out streams per coder
	maxCoderProperties = 1 << 10  // property bytes per coder
	maxDummies         = 64       // Dummy properties per FilesInfo; 7-Zip writes a handful for alignment
	maxHeaderSize      = 16 << 20 // bytes of header, plain or decoded; 131,072 entries with 40-character names need about 13 MB
)

func checkCount(n, limit uint64) error {
	if n > limit {
		return fmt.Errorf("%w: %d, limit %d", ErrHeaderTooLarge, n, limit)
	}

	return nil
}

// ErrDictionaryTooLarge is returned when the coders of a folder together
// declare dictionaries larger than the limit set with SetMaxDictionarySize.
var ErrDictionaryTooLarge = errors.New("sevenzip: dictionary size exceeds limit")

//nolint:gochecknoglobals
var maxDictionarySize atomic.Uint64

// SetMaxDictionarySize sets the process-wide limit on the dictionary size an
// LZMA or LZMA2 coder may declare; 0 means no limit.
func SetMaxDictionarySize(n uint64) {
	maxDictionarySize.Store(n)
}

// MaxDictionarySize returns the limit set with SetMaxDictionarySize.
func MaxDictionarySize() uint64 {
	return maxDictionarySize.Load()
}

// declaredDictionarySize returns the dictionary size an LZMA or LZMA2 coder
// declares, by the same formulas as internal/lzma and internal/lzma2, and 0 for
// every other coder. Properties 7-Zip never writes (LZMA: not 5 bytes; LZMA2:
// not 1 byte, or above 40) return math.MaxUint64: for some of them the decoders
// take the size from elsewhere (the unpack size, or a default).
func declaredDictionarySize(id, properties []byte) uint64 {
	switch string(id) {
	case "\x03\x01\x01": // LZMA
		if len(properties) != 5 {
			return math.MaxUint64
		}

		return uint64(binary.LittleEndian.Uint32(properties[1:5]))
	case "\x21": // LZMA2
		if len(properties) != 1 || properties[0] > 40 {
			return math.MaxUint64
		}

		p := properties[0]

		return (2 | uint64(p&1)) << (p/2 + 11)
	}

	return 0
}

// checkDictionarySize checks the dictionary sizes the folder's coders declare,
// summed and saturating at math.MaxUint64, against the limit.
func checkDictionarySize(f *folder) error {
	limit := maxDictionarySize.Load()
	if limit == 0 {
		return nil
	}

	var size uint64

	for _, c := range f.coder {
		d := declaredDictionarySize(c.id, c.properties)
		if size+d < size {
			size = math.MaxUint64
		} else {
			size += d
		}
	}

	if size > limit {
		return fmt.Errorf("%w: declared %d bytes, limit %d bytes", ErrDictionaryTooLarge, size, limit)
	}

	return nil
}
