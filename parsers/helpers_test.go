package parsers

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers/pdf"
	"github.com/stretchr/testify/assert"
)

var benchMemberSink int

// TestMain asserts the lazy-init guarantee before any test runs, so -shuffle and -run cannot
// hide it: a run that never sees a PDF must never start the wasm runtime.
func TestMain(m *testing.M) {
	// The pool starts workers by re-executing this binary: the child must run a worker loop.
	pdf.RunWorker()
	if pdf.Started() {
		fmt.Fprintln(os.Stderr, "FAIL: PDF runtime initialized before any test ran - lazy-init guarantee broken (package-level init touched the pool)")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

var testMemberLimits = config.Limits{
	MaxFileSize:           10 * 1024 * 1024,
	MaxUnpackedSize:       100 * 1024 * 1024,
	MaxMemory:             1 << 30,
	MaxArchiveMemberCount: 1000,
	MaxPDFPages:           500,
	MaxPDFFileSize:        5 * 1024 * 1024,
}

// writeFlatePDF builds a single-page PDF whose content stream is
// FlateDecode-compressed, so the extracted text can vastly exceed the file's
// declared size (the shape the member text cap exists for).
func writeFlatePDF(t *testing.T, text string) []byte {
	t.Helper()
	raw := fmt.Sprintf("BT /F1 12 Tf 72 720 Td (%s) Tj ET", text)
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, err := zw.Write([]byte(raw))
	assert.NoError(t, err)
	assert.NoError(t, zw.Close())

	var buf bytes.Buffer
	offsets := []int{0}
	writeObj := func(body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%s\n", body)
	}
	buf.WriteString("%PDF-1.4\n")
	writeObj("1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj")
	writeObj("2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj")
	writeObj("3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj")
	offsets = append(offsets, buf.Len())
	fmt.Fprintf(&buf, "4 0 obj << /Length %d /Filter /FlateDecode >> stream\n", zbuf.Len())
	buf.Write(zbuf.Bytes())
	buf.WriteString("\nendstream endobj\n")
	writeObj("5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj")

	xrefStart := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(offsets))
	for _, off := range offsets[1:] {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer << /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xrefStart)
	return buf.Bytes()
}

// densePDF holds 180 KB of text on one page in a small member: past the
// 128 KiB read of a page. \xd0 is an em dash (3 bytes, fewer glyphs to lay out); a Tj string stops at 32767.
func densePDF(t *testing.T) []byte {
	return writeFlatePDF(t, strings.Repeat(strings.Repeat("\xd0", 20000)+") Tj (", 3))
}

// archiveAt is the archive File a walk test walks: a path and a name.
func archiveAt(path, name string) model.File {
	return model.File{Path: path, Name: name}
}

// testLimits is the generous limit set most walk tests run under, with the
// member size limit the test varies.
func testLimits(maxMemberSize int64) config.Limits {
	return config.Limits{MaxFileSize: maxMemberSize, MaxUnpackedSize: 100 * 1024 * 1024, MaxMemory: 1 << 30, MaxArchiveMemberCount: 1000}
}

// smallLimits are distinct small numbers, so every limit a sentence names
// shows which field it came from.
var smallLimits = config.Limits{
	MaxFileSize:           1000,
	MaxUnpackedSize:       3000,
	MaxMemory:             120000, // containers: 10000 declared bytes
	MaxArchiveMemberCount: 7,
	MaxPDFPages:           5,
	MaxPDFFileSize:        64 * 1024,
}

// poolLimits are testMemberLimits with a 4 KiB maxMemory and 10 PDF pages.
var poolLimits = func() config.Limits {
	l := testMemberLimits
	l.MaxMemory = 4096
	l.MaxPDFPages = 10
	return l
}()
