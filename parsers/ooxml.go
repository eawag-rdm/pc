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

// errOOXMLDeclaredSize rejects a container whose zip index declares more data
// than the archive limits allow (checked before any decompression).
var errOOXMLDeclaredSize = errors.New("ooxml container declares too much data")

// errOOXMLNotZip marks input that does not open as a zip container at all
// (e.g. a text file misnamed .xlsx); callers fall back to their generic flow.
var errOOXMLNotZip = errors.New("not a zip container")

// ooxmlZipReader opens the container and enforces the declared-size gate:
// no single entry may declare more than MaxMemberSize and the summed declared
// sizes must stay within MaxTotalMemory (XML compresses 5-10x, so the member
// knob alone would false-reject ordinary documents). Field reads only, zero
// decompression; sound because archive/zip hard-stops at declared sizes.
func ooxmlZipReader(r io.ReaderAt, size int64, limits ArchiveLimits) (*zip.Reader, error) {
	zr, err := zip.NewReader(io.NewSectionReader(r, 0, size), size)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errOOXMLNotZip, err)
	}
	var sum uint64
	for i := range zr.File {
		declared := zr.File[i].UncompressedSize64
		if declared == 0 {
			continue
		}
		if limits.MaxMemberSize <= 0 || declared > uint64(limits.MaxMemberSize) {
			return nil, fmt.Errorf("%w: entry %q declares %d bytes (member limit %d)", errOOXMLDeclaredSize, zr.File[i].Name, declared, limits.MaxMemberSize)
		}
		sum += declared
		if sum < declared || limits.MaxTotalMemory <= 0 || sum > uint64(limits.MaxTotalMemory) {
			return nil, fmt.Errorf("%w: declared total exceeds %d bytes", errOOXMLDeclaredSize, limits.MaxTotalMemory)
		}
	}
	return zr, nil
}
