package readers

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"

	"github.com/eawag-rdm/pc/pkg/structs"
	"github.com/thedatashed/xlsxreader"
)

// Buffer pool to reduce memory allocations
var bufferPool = sync.Pool{
	New: func() interface{} {
		return bytes.NewBuffer(make([]byte, 0, 8192)) // 8KB initial capacity
	},
}

// ReadXLSX extracts per-sheet text from an xlsx container. The declared-size
// gate runs before any parsing; the text this function returns stops at
// limits.MaxMemberSize, keeping the byte prefix of the crossing cell that
// fits (truncated = true, the partial content is still returned for
// scanning).
//
// xlsxreader pre-allocates from the sharedStrings count attribute, so a
// count past the memory limit is rejected first.
func ReadXLSX(r io.ReaderAt, size int64, limits ArchiveLimits) (content [][]byte, truncated bool, err error) {
	zr, err := ooxmlZipReader(r, size, limits)
	if err != nil {
		return nil, false, err
	}
	if err := checkSharedStringsCount(zr, limits.MaxTotalMemory); err != nil {
		return nil, false, err
	}
	xl, err := xlsxreader.NewReaderZip(zr)
	if err != nil {
		return nil, false, err
	}
	// NOTE: *XlsxFile has no Close; each ReadRows spawns a producer goroutine
	// whose only exit is draining its channel to EOF. Never break out of the
	// row loop - on cap hit we stop APPENDING but keep DRAINING the current
	// sheet (bounded by the per-entry gate), and open no further sheets.
	textCap := limits.MaxMemberSize
	var total int64

	content = make([][]byte, 0, len(xl.Sheets))
	for _, sheet := range xl.Sheets {
		if truncated {
			break // sheet not yet opened: no goroutine to drain
		}
		sheetBuffer := bufferPool.Get().(*bytes.Buffer)
		sheetBuffer.Reset()

		for row := range xl.ReadRows(sheet) {
			if truncated {
				continue // drain so the producer goroutine exits
			}
			rowBuffer := bufferPool.Get().(*bytes.Buffer)
			rowBuffer.Reset()

			for _, cell := range row.Cells {
				if cell.Type == "string" && len(cell.Value) > 0 {
					// +2: this cell's ' ' and the row's '\n'.
					if room := textCap - total - int64(rowBuffer.Len()) - 2; int64(len(cell.Value)) > room {
						if room > 0 {
							rowBuffer.WriteString(cell.Value[:room])
							rowBuffer.WriteByte(' ')
						}
						truncated = true
						break
					}
					rowBuffer.WriteString(cell.Value)
					rowBuffer.WriteByte(' ')
				}
			}

			if rowBuffer.Len() > 0 {
				rowBuffer.WriteByte('\n')
				sheetBuffer.Write(rowBuffer.Bytes())
				total += int64(rowBuffer.Len())
			}

			bufferPool.Put(rowBuffer)
		}

		if sheetBuffer.Len() > 0 {
			// Copy BEFORE returning the buffer to the pool (aliasing).
			sheetContent := make([]byte, sheetBuffer.Len())
			copy(sheetContent, sheetBuffer.Bytes())
			content = append(content, sheetContent)
		}

		bufferPool.Put(sheetBuffer)
	}

	return content, truncated, nil
}

// checkSharedStringsCount rejects a sharedStrings count attribute that would
// make xlsxreader pre-allocate past maxMemory: negative, or above
// maxMemory/16. Part lookup and attribute parsing mirror the library;
// anything it tolerates (no part, no attribute, unparsable value) passes.
func checkSharedStringsCount(zr *zip.Reader, maxMemory int64) error {
	var part *zip.File
	for _, f := range zr.File {
		if f.Name == "xl/sharedStrings.xml" || f.Name == "xl/SharedStrings.xml" {
			part = f
			break
		}
	}
	if part == nil {
		return nil
	}
	rc, err := part.Open()
	if err != nil {
		return nil // the library reports it
	}
	defer rc.Close()

	dec := xml.NewDecoder(rc)
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil // the library reports it
		}
		root, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		count := 0
		for _, attr := range root.Attr {
			if attr.Name.Local != "count" {
				continue
			}
			n, err := strconv.Atoi(attr.Value)
			if err != nil {
				return nil // library falls back to an empty slice
			}
			count = n
		}
		// 16 bytes per pre-allocated element; not tied to the file's size,
		// because writers such as XlsxWriter count every write.
		if count < 0 || int64(count) > maxMemory/16 {
			return fmt.Errorf("xlsx sharedStrings count %d would pre-allocate more than the %d-byte memory limit", count, maxMemory)
		}
		return nil
	}
}

// ReadXLSXFile is the path-based wrapper around ReadXLSX; the *os.File keeps
// the container streaming from disk exactly as before. The truncated flag is
// forwarded (the dormant secret-scan consumer will want it on reactivation).
func ReadXLSXFile(file structs.File, limits ArchiveLimits) ([][]byte, bool, error) {
	f, err := os.Open(file.Path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	return ReadXLSX(f, fi.Size(), limits)
}
