package parsers

import (
	"bytes"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/parsers/pdf"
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

// isTextSample classifies a file by its first bytes: empty is text, a NUL byte is
// binary, and otherwise a text content type or at least config.PrintablePercent
// percent printable bytes (bytes of 0x80 and up count, so UTF-8 text passes) make it text.
func isTextSample(b []byte) bool {
	if len(b) == 0 {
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
