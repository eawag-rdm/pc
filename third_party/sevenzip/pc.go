// Local addition by pc, not part of upstream bodgit/sevenzip: limits pc adds for
// untrusted archives, wired in by the hooks marked "pc:" in struct.go.
//
// Dictionary: an LZMA or LZMA2 coder allocates the dictionary its properties
// declare (up to 3 GiB) before reading any data, so a tiny archive could
// exhaust memory. pc sets a process-wide limit; coderReader refuses a coder
// above it.
//
// Password: an AES coder derives its key in 1<<cycles SHA-256 rounds, cycles
// read from the header (up to 62), before reading any data. Without a password
// the key is useless, so coderReader refuses the coder instead.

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

// ErrDictionaryTooLarge is returned when a coder declares a dictionary larger
// than the limit set with SetMaxDictionarySize.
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

func checkDictionarySize(id, properties []byte) error {
	limit := maxDictionarySize.Load()
	if limit == 0 {
		return nil
	}

	if size := declaredDictionarySize(id, properties); size > limit {
		return fmt.Errorf("%w: declared %d bytes, limit %d bytes", ErrDictionaryTooLarge, size, limit)
	}

	return nil
}
