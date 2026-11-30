package readers

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The archives below are built by hand: one folder with one coder. LZMA2 uses
// an uncompressed chunk, which decodes.

var (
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
func sevenZipStreams(packSize uint64, id, props []byte, unpack uint64) []byte {
	var h bytes.Buffer
	h.Write([]byte{0x06, 0x00}) // PackInfo, PackPos 0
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
	h.Write(sevenZipStreams(packSize, id, props, unpack))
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
	path := filepath.Join(t.TempDir(), "built.7z")
	require.NoError(t, os.WriteFile(path, out, 0o600))
	return path
}

// lzma2Archive holds "a.txt" as one uncompressed LZMA2 chunk.
func lzma2Archive(t *testing.T) string {
	t.Helper()
	body := append([]byte{0x01, byte((len(sevenZipText) - 1) >> 8), byte(len(sevenZipText) - 1)}, sevenZipText...)
	body = append(body, 0x00)
	return writeSevenZip(t, body, sevenZipHeader(uint64(len(body)), sevenZipLZMA2, []byte{0}, uint64(len(sevenZipText))))
}
