package parsers

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// ooxmlKind reports the OOXML container kind for a path or member name
// ("xlsx", "docx", or ""). Case-insensitive.
func ooxmlKind(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".xlsx":
		return "xlsx"
	case ".docx":
		return "docx"
	}
	return ""
}

// ooxmlLimits bounds xlsx/docx extraction. Like pdfLimits it fails closed:
// non-positive limits mean nothing is extracted.
type ooxmlLimits struct {
	MaxDeclared int64 // declared size of the parts (xlsx: every entry, docx: the parts read); ContainerBudget/3 in a scan
	MaxText     int64 // extracted text; that declared size in a scan
}

// errOOXMLDeclaredSize rejects a container whose zip index declares more data
// than its limits allow (checked before any decompression).
var errOOXMLDeclaredSize = errors.New("ooxml container declares too much data")

// errOOXMLNotZip marks input that does not open as a zip container at all
// (e.g. a text file misnamed .xlsx); callers fall back to their generic flow.
var errOOXMLNotZip = errors.New("not a zip container")

// ooxmlZipReader opens the container and returns the declared size of its parts (every
// entry of an xlsx, the parts a docx reader reads), refused over MaxDeclared before any
// decompression; sound because archive/zip hard-stops at declared sizes.
func ooxmlZipReader(r io.ReaderAt, size int64, kind string, limits ooxmlLimits) (*zip.Reader, int64, error) {
	zr, err := zip.NewReader(io.NewSectionReader(r, 0, size), size)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", errOOXMLNotZip, err)
	}
	var sum uint64
	for _, f := range zr.File {
		if kind == "docx" {
			if _, read := docxPart(f.Name); !read {
				continue
			}
		}
		declared := f.UncompressedSize64
		sum += declared
		if declared > 0 && (sum < declared || limits.MaxDeclared <= 0 || sum > uint64(limits.MaxDeclared)) {
			return nil, 0, fmt.Errorf("%w: declared total exceeds %d bytes", errOOXMLDeclaredSize, limits.MaxDeclared)
		}
	}
	return zr, int64(sum), nil
}
