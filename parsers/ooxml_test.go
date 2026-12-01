package parsers

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
)

// ooxmlText runs the gate and the kind's reader ("xlsx" or "docx") in one call;
// a zero MaxText caps the text at the declared size, as a scan does.
func ooxmlText(kind string, r io.ReaderAt, size int64, limits ooxmlLimits) ([][]byte, bool, bool, error) {
	zr, declared, err := ooxmlZipReader(r, size, kind, limits)
	if err != nil {
		return nil, false, false, err
	}
	if limits.MaxText == 0 {
		limits.MaxText = declared
	}
	return readOOXMLZip(zr, limits, kind)
}

// testOOXMLLimits are generous limits for fixture tests.
var testOOXMLLimits = ooxmlLimits{MaxDeclared: 1 << 30}

func TestOOXMLGateRejectsDeclaredBomb(t *testing.T) {
	// Container with a huge declared entry and a corrupt tail: the gate must
	// reject on the index alone, before any decompression could hit the tail.
	var raw bytes.Buffer
	raw.WriteByte(0x00)
	assert.NoError(t, binary.Write(&raw, binary.LittleEndian, uint16(64)))
	assert.NoError(t, binary.Write(&raw, binary.LittleEndian, ^uint16(64)))
	raw.Write(make([]byte, 64))
	raw.Write([]byte{0x07, 0xff, 0xff, 0xff})

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateRaw(&zip.FileHeader{
		Name:               "xl/worksheets/sheet1.xml",
		Method:             zip.Deflate,
		UncompressedSize64: 1 << 40, // 1 TB declared
		CompressedSize64:   uint64(raw.Len()),
	})
	assert.NoError(t, err)
	_, err = w.Write(raw.Bytes())
	assert.NoError(t, err)
	assert.NoError(t, zw.Close())

	data := bytes.NewReader(buf.Bytes())
	_, _, _, err = ooxmlText("xlsx", data, int64(buf.Len()), ooxmlLimits{MaxDeclared: 100 << 20})
	assert.True(t, errors.Is(err, errOOXMLDeclaredSize), "expected declared-size rejection, got %v", err)
}

func TestOOXMLGateSumLimit(t *testing.T) {
	// Three 600-byte parts; a docx counts only the two its reader decompresses.
	data := testkit.Zip(t, testkit.Member{"word/document.xml", strings.Repeat("a", 600)},
		testkit.Member{"word/header1.xml", strings.Repeat("a", 600)}, testkit.Member{"word/media/a.xml", strings.Repeat("a", 600)})
	r := bytes.NewReader(data)
	for kind, sum := range map[string]int64{"xlsx": 1800, "docx": 1200} {
		_, declared, err := ooxmlZipReader(r, int64(len(data)), kind, ooxmlLimits{MaxDeclared: sum})
		assert.NoError(t, err, "%s at the limit", kind)
		assert.Equal(t, sum, declared, kind)
		_, _, err = ooxmlZipReader(r, int64(len(data)), kind, ooxmlLimits{MaxDeclared: sum - 1})
		assert.ErrorIs(t, err, errOOXMLDeclaredSize, "%s one byte under the sum", kind)
	}
}

func TestOOXMLNotZipSentinel(t *testing.T) {
	data := []byte("just,a,csv\nmisnamed,as,xlsx\n")
	_, _, _, err := ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
	assert.True(t, errors.Is(err, errOOXMLNotZip))
	_, _, _, err = ooxmlText("docx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
	assert.True(t, errors.Is(err, errOOXMLNotZip))
}

// buildAmplifiedXLSX rebuilds the fixture with one 2 KB shared string
// referenced by 200 cells: every zip entry stays small (passes the gate) but
// the EXTRACTED text is ~400 KB - the shared-string amplification the text
// cap exists for.
func buildAmplifiedXLSX(t *testing.T) []byte {
	t.Helper()
	src, err := zip.OpenReader("../testdata/test.xlsx")
	assert.NoError(t, err)
	defer src.Close()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range src.File {
		if f.Name == "xl/worksheets/sheet1.xml" || f.Name == "xl/sharedStrings.xml" {
			continue
		}
		w, err := zw.Create(f.Name)
		assert.NoError(t, err)
		rc, err := f.Open()
		assert.NoError(t, err)
		_, err = io.Copy(w, rc)
		rc.Close()
		assert.NoError(t, err)
	}

	big := strings.Repeat("A", 2048)
	w, err := zw.Create("xl/sharedStrings.xml")
	assert.NoError(t, err)
	_, err = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1" uniqueCount="1"><si><t>` + big + `</t></si></sst>`))
	assert.NoError(t, err)

	var sheet bytes.Buffer
	sheet.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
	for i := 1; i <= 200; i++ {
		fmt.Fprintf(&sheet, `<row r="%d"><c r="A%d" t="s"><v>0</v></c></row>`, i, i)
	}
	sheet.WriteString(`</sheetData></worksheet>`)
	w, err = zw.Create("xl/worksheets/sheet1.xml")
	assert.NoError(t, err)
	_, err = w.Write(sheet.Bytes())
	assert.NoError(t, err)
	assert.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestReadXLSXTruncationNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	data := buildAmplifiedXLSX(t)

	// The extracted text (~400 KB) busts the cap at the declared size -> truncation
	// with partial content and NO leaked producer goroutine (drain, not break).
	content, truncated, _, err := ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
	assert.NoError(t, err)
	assert.True(t, truncated, "amplified fixture must truncate at the text cap")
	assert.NotEmpty(t, content, "partial content must still be returned")
	total := 0
	for _, c := range content {
		total += len(c)
	}
	assert.Greater(t, total, 0)
	assert.Less(t, total, 64*1024, "content must stop near the cap, not extract everything")

	// Producers exit by drain; allow brief scheduling before comparing.
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		runtime.Gosched()
		time.Sleep(10 * time.Millisecond)
	}
	assert.LessOrEqual(t, runtime.NumGoroutine(), before, "truncation must not leak the sheet producer goroutine")
}
