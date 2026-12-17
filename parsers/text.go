package parsers

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers/pdf"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// textExtensions are the names that make a file text whatever its bytes.
var textExtensions = map[string]bool{
	".txt": true, ".log": true, ".md": true, ".csv": true, ".json": true,
	".xml": true, ".html": true, ".css": true, ".js": true, ".py": true,
	".go": true, ".java": true, ".cpp": true, ".c": true, ".h": true,
	".sql": true, ".yml": true, ".yaml": true, ".toml": true, ".ini": true,
	".conf": true, ".config": true, ".properties": true, ".sh": true,
	".bat": true, ".ps1": true, ".rb": true, ".php": true, ".pl": true,
}

// IsText reports whether a top-level file named name is text. As in an
// archive, a sample that holds the PDF magic and is not sniffed as text is a PDF.
func IsText(name string, sample func() ([]byte, error)) (bool, error) {
	if hasTextExtension(name) {
		return true, nil
	}
	b, err := sample()
	if err != nil {
		return false, err
	}
	return isTextSample(b) && !isPDFSample(b), nil
}

func hasTextExtension(name string) bool {
	return textExtensions[strings.ToLower(filepath.Ext(name))]
}

// isTextSample classifies a file by its first bytes: empty or UTF-16 is text, a NUL byte is
// binary, and otherwise a text content type or at least config.PrintablePercent
// percent printable bytes (bytes of 0x80 and up count, so UTF-8 text passes) make it text.
func isTextSample(b []byte) bool {
	if len(b) == 0 || StartsUTF16(b) {
		return true
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	if strings.HasPrefix(http.DetectContentType(b), "text/") {
		return true
	}
	printable := 0
	for _, c := range b {
		if (c >= 32 && c <= 126) || c == '\t' || c == '\n' || c == '\r' || c >= 128 {
			printable++
		}
	}
	return printable*100 >= len(b)*config.PrintablePercent
}

// isPDFSample reports a sample holding the PDF magic that is not sniffed as
// text: a PDF, wherever its header sits in the sample, and not a text file
// that merely mentions the magic.
func isPDFSample(b []byte) bool {
	return pdf.HasMagic(b) && !strings.HasPrefix(http.DetectContentType(b), "text/")
}

// StartsUTF16 reports text that starts with a UTF-16 byte order mark, FF FE or FE FF; it is
// read as UTF-8 through UTF8Text or UTF16Decoder. FF FE 00 00 is UTF-32's mark and stays out.
func StartsUTF16(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	if b[0] == 0xFE && b[1] == 0xFF {
		return true
	}
	return b[0] == 0xFF && b[1] == 0xFE && (len(b) < 4 || b[2] != 0 || b[3] != 0)
}

// utf16Decoding decodes UTF-16 by its byte order mark; broken units become U+FFFD.
var utf16Decoding = unicode.UTF16(unicode.LittleEndian, unicode.ExpectBOM)

// UTF8Text is text as UTF-8: decoded when it starts with a UTF-16 byte order mark, else text itself.
func UTF8Text(text []byte) []byte {
	if !StartsUTF16(text) {
		return text
	}
	decoded, _, _ := transform.Append(utf16Decoding.NewDecoder(), make([]byte, 0, utf8Size(int64(len(text)))), text)
	return decoded
}

// UTF16Decoder reads r, UTF-16 text from its byte order mark on, as UTF-8.
func UTF16Decoder(r io.Reader) io.Reader {
	return utf16Decoding.NewDecoder().Reader(r)
}

// utf8Size is the most UTF-8 bytes n bytes of UTF-16, byte order mark first, decode to:
// 3 for each 2-byte unit after the mark, and for an odd last byte.
func utf8Size(n int64) int64 {
	return 3 * ((n - 1) / 2)
}

// FileStartsUTF16 reads the first bytes of f and reports whether they are a UTF-16 byte order mark.
func FileStartsUTF16(f *os.File) (bool, error) {
	var mark [4]byte // what StartsUTF16 reads
	n, err := f.Read(mark[:])
	if err != nil && err != io.EOF {
		return false, err
	}
	return StartsUTF16(mark[:n]), nil
}

// ReadText reads the top-level text file at path whole, as UTF-8, held in pool until the caller
// releases held: its bytes, and for UTF-16 text their decoding too. text is nil when it was not
// read: causes holds the ReasonPool note, or nothing when ctx was cancelled; err a read failure.
func ReadText(ctx context.Context, pool *MemoryPool, path string) (text []byte, held Reservation, causes []model.Cause, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, Reservation{}, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, Reservation{}, nil, err
	}
	utf16, err := FileStartsUTF16(f)
	if err != nil {
		return nil, Reservation{}, nil, err
	}
	need := info.Size()
	if utf16 {
		need += utf8Size(info.Size())
	}
	held, causes, ok := ReserveFile(ctx, pool, need)
	if !ok {
		return nil, held, causes, nil
	}
	data := make([]byte, info.Size())
	n, err := f.ReadAt(data, 0)
	if err != nil && err != io.EOF {
		held.Release()
		return nil, Reservation{}, nil, err
	}
	return UTF8Text(data[:n]), held, nil, nil
}
