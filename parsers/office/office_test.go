package office

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
)

// text runs the gate and the kind's reader ("xlsx" or "docx") in one call;
// a zero MaxText caps the text at the declared size, as a scan does.
func text(kind string, r io.ReaderAt, size int64, limits Limits) ([][]byte, bool, bool, error) {
	zr, declared, err := Open(r, size, kind, limits)
	if err != nil {
		return nil, false, false, err
	}
	if limits.MaxText == 0 {
		limits.MaxText = declared
	}
	return Read(zr, limits, kind)
}

// testLimits are generous limits for fixture tests.
var testLimits = Limits{MaxDeclared: 1 << 30}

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
	_, _, _, err = text("xlsx", data, int64(buf.Len()), Limits{MaxDeclared: 100 << 20})
	assert.True(t, errors.Is(err, ErrDeclaredSize), "expected declared-size rejection, got %v", err)
}

func TestOOXMLGateSumLimit(t *testing.T) {
	// Three 600-byte parts; a docx counts only the two its reader decompresses.
	data := testkit.Zip(t, testkit.Member{"word/document.xml", strings.Repeat("a", 600)},
		testkit.Member{"word/header1.xml", strings.Repeat("a", 600)}, testkit.Member{"word/media/a.xml", strings.Repeat("a", 600)})
	r := bytes.NewReader(data)
	for kind, sum := range map[string]int64{"xlsx": 1800, "docx": 1200} {
		_, declared, err := Open(r, int64(len(data)), kind, Limits{MaxDeclared: sum})
		assert.NoError(t, err, "%s at the limit", kind)
		assert.Equal(t, sum, declared, kind)
		_, _, err = Open(r, int64(len(data)), kind, Limits{MaxDeclared: sum - 1})
		assert.ErrorIs(t, err, ErrDeclaredSize, "%s one byte under the sum", kind)
	}
}

func TestOOXMLNotZipSentinel(t *testing.T) {
	data := []byte("just,a,csv\nmisnamed,as,xlsx\n")
	_, _, _, err := text("xlsx", bytes.NewReader(data), int64(len(data)), testLimits)
	assert.True(t, errors.Is(err, ErrNotZip))
	_, _, _, err = text("docx", bytes.NewReader(data), int64(len(data)), testLimits)
	assert.True(t, errors.Is(err, ErrNotZip))
}

func TestReadXLSXTruncationNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	data := testkit.AmplifiedXLSX(t, "../../testdata/test.xlsx")

	// The extracted text (~400 KB) busts the cap at the declared size -> truncation
	// with partial content and NO leaked producer goroutine (drain, not break).
	content, truncated, _, err := text("xlsx", bytes.NewReader(data), int64(len(data)), testLimits)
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
