// Package office extracts the text of docx and xlsx documents.
package office

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// Kind reports the OOXML container kind for a path or member name
// ("xlsx", "docx", or ""). Case-insensitive.
func Kind(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".xlsx":
		return "xlsx"
	case ".docx":
		return "docx"
	}
	return ""
}

// Limits bounds xlsx/docx extraction. Like pdf.Limits it fails closed:
// non-positive limits mean nothing is extracted.
type Limits struct {
	MaxDeclared int64 // declared size of the parts (xlsx: every entry, docx: the parts read); ContainerBudget/OOXMLCopies in a scan
	MaxText     int64 // extracted text; that declared size in a scan
}

// ErrDeclaredSize rejects a container whose zip index declares more data
// than its limits allow (checked before any decompression).
var ErrDeclaredSize = errors.New("ooxml container declares too much data")

// ErrNotZip marks input that does not open as a zip container at all
// (e.g. a text file misnamed .xlsx); callers fall back to their generic flow.
var ErrNotZip = errors.New("not a zip container")

// Open opens the container and returns the declared size of its parts (every
// entry of an xlsx, the parts a docx reader reads), refused over MaxDeclared before any
// decompression; sound because archive/zip hard-stops at declared sizes.
func Open(r io.ReaderAt, size int64, kind string, limits Limits) (*zip.Reader, int64, error) {
	zr, err := zip.NewReader(io.NewSectionReader(r, 0, size), size)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrNotZip, err)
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
			return nil, 0, fmt.Errorf("%w: declared total exceeds %d bytes", ErrDeclaredSize, limits.MaxDeclared)
		}
	}
	return zr, int64(sum), nil
}

// Read reads an opened xlsx or docx container.
func Read(zr *zip.Reader, limits Limits, kind string) (content [][]byte, truncated, incomplete bool, err error) {
	if kind == "xlsx" {
		return readXLSXZip(zr, limits)
	}
	return readDOCXZip(zr, limits)
}
