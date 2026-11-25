package readers

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"sync/atomic"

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
// Decompression stops once the workbook reads more than its parts declare,
// and at most one sheet per zip entry is opened (truncated = true). Memory
// and time are therefore bounded by the declared sizes the gate admits, that
// is by MaxTotalMemory, not by the size of the file.
// A row or sheet the library reports as unparseable yields no cells;
// incomplete = true reports it and reading continues. Errors the library
// swallows inside a sheet (malformed XML, a failed read between rows) still
// end that sheet without a signal. A transient read error (see
// IsTransientReadError) is returned as err instead.
func ReadXLSX(r io.ReaderAt, size int64, limits ArchiveLimits) (content [][]byte, truncated bool, incomplete bool, err error) {
	zr, err := ooxmlZipReader(r, size, limits)
	if err != nil {
		return nil, false, false, err
	}
	return readXLSXZip(zr, limits)
}

// readXLSXZip is ReadXLSX after the declared-size gate, so the archive
// iterator can reuse the container it opened for its own budget.
func readXLSXZip(zr *zip.Reader, limits ArchiveLimits) (content [][]byte, truncated bool, incomplete bool, err error) {
	if err := checkSharedStringsCount(zr, limits.MaxTotalMemory); err != nil {
		return nil, false, false, err
	}
	budget := installReadBudget(zr, declaredTotal(zr))
	xl, err := xlsxreader.NewReaderZip(zr)
	if err != nil {
		return nil, false, false, err
	}
	// NOTE: *XlsxFile has no Close; each ReadRows spawns a producer goroutine
	// whose only exit is draining its channel to EOF. Never break out of the
	// row loop - on cap hit we stop APPENDING but keep DRAINING the current
	// sheet (bounded by the per-entry gate), and open no further sheets.
	textCap := limits.MaxMemberSize
	var total int64
	var opened int

	content = make([][]byte, 0, len(xl.Sheets))
	for _, sheet := range xl.Sheets {
		// No workbook has more worksheets than zip entries: further ones re-read.
		if opened == len(zr.File) {
			truncated = true
		}
		if truncated {
			break // sheet not yet opened: no goroutine to drain
		}
		opened++
		sheetBuffer := bufferPool.Get().(*bytes.Buffer)
		sheetBuffer.Reset()

		for row := range xl.ReadRows(sheet) {
			if truncated {
				continue // drain so the producer goroutine exits
			}
			if row.Error != nil && !errors.Is(row.Error, errXLSXReadBudget) {
				if IsTransientReadError(row.Error) {
					err, truncated = row.Error, true // drain, open no further sheet
					continue
				}
				incomplete = true // a budget stop is reported as truncated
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
		if budget.exceeded() {
			truncated = true // library swallowed the read error; sheet ended early
		}

		if sheetBuffer.Len() > 0 {
			// Copy BEFORE returning the buffer to the pool (aliasing).
			sheetContent := make([]byte, sheetBuffer.Len())
			copy(sheetContent, sheetBuffer.Bytes())
			content = append(content, sheetContent)
		}

		bufferPool.Put(sheetBuffer)
	}
	if err != nil {
		return nil, false, false, err
	}

	return content, truncated, incomplete, nil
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
		if count < 0 {
			return fmt.Errorf("xlsx sharedStrings count %d is negative", count)
		}
		if int64(count) > maxMemory/16 {
			return fmt.Errorf("%w: xlsx sharedStrings count %d would pre-allocate more than the %d-byte memory limit", ErrOOXMLDeclaredSize, count, maxMemory)
		}
		return nil
	}
}

// declaredTotal sums the declared uncompressed sizes of all entries; the
// declared-size gate already bounds the sum by MaxTotalMemory.
func declaredTotal(zr *zip.Reader) int64 {
	var sum uint64
	for _, f := range zr.File {
		sum += f.UncompressedSize64
	}
	return int64(sum)
}

// errXLSXReadBudget stops decompression once a workbook has read more than
// its parts declare (a worksheet part re-read through many sheet entries).
var errXLSXReadBudget = errors.New("xlsx read more decompressed data than its parts declare")

// readBudget charges every decompressed byte of one readXLSXZip call; reads
// happen on the library's producer goroutines, hence atomic.
type readBudget struct {
	used  atomic.Int64
	limit int64
}

func (b *readBudget) exceeded() bool { return b.used.Load() > b.limit }

type budgetReader struct {
	io.ReadCloser
	b *readBudget
}

func (r *budgetReader) Read(p []byte) (int, error) {
	if r.b.exceeded() {
		return 0, errXLSXReadBudget
	}
	n, err := r.ReadCloser.Read(p)
	r.b.used.Add(int64(n))
	return n, err
}

// installReadBudget routes Store and Deflate entries of zr through one
// shared byte budget of limit decompressed bytes.
func installReadBudget(zr *zip.Reader, limit int64) *readBudget {
	b := &readBudget{limit: limit}
	zr.RegisterDecompressor(zip.Store, func(r io.Reader) io.ReadCloser {
		return &budgetReader{io.NopCloser(r), b}
	})
	zr.RegisterDecompressor(zip.Deflate, func(r io.Reader) io.ReadCloser {
		return &budgetReader{newFlateReader(r), b}
	})
	return b
}

// xlsxFlatePool mirrors archive/zip's pool, which a per-Reader Deflate
// registration bypasses.
var xlsxFlatePool sync.Pool

func newFlateReader(r io.Reader) io.ReadCloser {
	fr, ok := xlsxFlatePool.Get().(io.ReadCloser)
	if ok {
		fr.(flate.Resetter).Reset(r, nil)
	} else {
		fr = flate.NewReader(r)
	}
	return &pooledFlateReader{fr: fr}
}

type pooledFlateReader struct {
	mu sync.Mutex // guards Close and Read
	fr io.ReadCloser
}

func (r *pooledFlateReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fr == nil {
		return 0, errors.New("Read after Close")
	}
	return r.fr.Read(p)
}

func (r *pooledFlateReader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var err error
	if r.fr != nil {
		err = r.fr.Close()
		xlsxFlatePool.Put(r.fr)
		r.fr = nil
	}
	return err
}

// ReadXLSXFile is the path-based wrapper around ReadXLSX; the *os.File keeps
// the container streaming from disk exactly as before.
func ReadXLSXFile(file structs.File, limits ArchiveLimits) ([][]byte, bool, bool, error) {
	f, err := os.Open(file.Path)
	if err != nil {
		return nil, false, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, false, err
	}
	return ReadXLSX(f, fi.Size(), limits)
}
