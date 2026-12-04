package office

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/thedatashed/xlsxreader"
)

// Buffer pool to reduce memory allocations
var bufferPool = sync.Pool{
	New: func() interface{} {
		return bytes.NewBuffer(make([]byte, 0, 8192)) // 8KB initial capacity
	},
}

// readXLSXZip extracts per-sheet text from a gated xlsx: cut at MaxText (truncated, the prefix still
// returned), incomplete for an unparseable row or sheet, a transient read error returned as err.
func readXLSXZip(zr *zip.Reader, limits Limits) (content [][]byte, truncated bool, incomplete bool, err error) {
	if err := checkSharedStringsCount(zr, limits.MaxDeclared); err != nil {
		return nil, false, false, err
	}
	budget := installReadBudget(zr, declaredTotal(zr))
	xl, err := xlsxreader.NewReaderZip(zr)
	if err != nil {
		return nil, false, false, err
	}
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
		text, cut, rowsBroken, sheetErr := readSheet(xl, sheet, limits.MaxText-total)
		if sheetErr != nil {
			err = sheetErr
		}
		truncated = cut
		incomplete = incomplete || rowsBroken
		if budget.exceeded() {
			truncated = true // library swallowed the read error; sheet ended early
		}
		if len(text) > 0 {
			content = append(content, text)
			total += int64(len(text))
		}
	}
	if err != nil {
		return nil, false, false, err
	}

	return content, truncated, incomplete, nil
}

// readSheet reads one sheet's string cells as text, at most left bytes; the text is a copy, as the
// buffer goes back to the pool to be reused. It drains every row even once the text is cut: the
// producer goroutine of each ReadRows (*XlsxFile has no Close) exits only on a drained channel.
func readSheet(xl *xlsxreader.XlsxFile, sheet string, left int64) (text []byte, cut, incomplete bool, err error) {
	sheetBuffer := bufferPool.Get().(*bytes.Buffer)
	sheetBuffer.Reset()

	for row := range xl.ReadRows(sheet) {
		if cut {
			continue // drain so the producer goroutine exits
		}
		if row.Error != nil && !errors.Is(row.Error, errXLSXReadBudget) {
			if model.IsTransientRead(row.Error) {
				err, cut = row.Error, true // drain, open no further sheet
				continue
			}
			incomplete = true // a budget stop is reported as truncated
		}
		rowBuffer := bufferPool.Get().(*bytes.Buffer)
		rowBuffer.Reset()

		cut = writeRowText(rowBuffer, row.Cells, left-int64(sheetBuffer.Len()))

		if rowBuffer.Len() > 0 {
			rowBuffer.WriteByte('\n')
			sheetBuffer.Write(rowBuffer.Bytes())
		}

		bufferPool.Put(rowBuffer)
	}

	if sheetBuffer.Len() > 0 {
		text = make([]byte, sheetBuffer.Len())
		copy(text, sheetBuffer.Bytes())
	}
	bufferPool.Put(sheetBuffer)
	return text, cut, incomplete, err
}

// writeRowText writes a row's string cells to buf, each with a ' ', while they fit in left
// bytes; the first that does not is cut to fit and ends the row. Each cell keeps room for its
// own ' ' and the row's '\n'. It reports whether the text was cut.
func writeRowText(buf *bytes.Buffer, cells []xlsxreader.Cell, left int64) bool {
	for _, cell := range cells {
		if cell.Type == "string" && len(cell.Value) > 0 {
			if room := left - int64(buf.Len()) - 2; int64(len(cell.Value)) > room {
				if room > 0 {
					buf.WriteString(cell.Value[:room])
					buf.WriteByte(' ')
				}
				return true
			}
			buf.WriteString(cell.Value)
			buf.WriteByte(' ')
		}
	}
	return false
}

// checkSharedStringsCount rejects a sharedStrings count that would make xlsxreader pre-allocate
// past maxDeclared. Anything the library tolerates (no part, no attribute, unparsable value) passes.
func checkSharedStringsCount(zr *zip.Reader, maxDeclared int64) error {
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
		// Not tied to the file's size: writers such as XlsxWriter count every write.
		if count < 0 {
			return fmt.Errorf("xlsx sharedStrings count %d is negative", count)
		}
		if int64(count) > maxDeclared/config.SharedStringBytes {
			return fmt.Errorf("%w: xlsx sharedStrings count %d would pre-allocate more than the %d-byte declared-size limit", ErrDeclaredSize, count, maxDeclared)
		}
		return nil
	}
}

// declaredTotal sums the declared uncompressed sizes of all entries; the
// declared-size gate already bounds the sum by MaxDeclared.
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
