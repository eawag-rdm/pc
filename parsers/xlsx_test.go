package parsers

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadXLSXFile(t *testing.T) {
	data, err := os.ReadFile("../testdata/test.xlsx")
	require.NoError(t, err)
	content, _, _, err := ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
	if err != nil {
		t.Fatalf("Failed to read XLSX file: %v", err)
	}
	expectedContent := [][]byte{[]byte("row1 column2 \nrow2 \n")}

	assert.Equal(t, expectedContent, content)
}

// buildXLSX assembles an in-memory xlsx whose entries use method, with one
// worksheet part per sheetData ("" writes an empty part) and nEntries
// workbook sheet entries cycling over those parts (nEntries > len(sheetData)
// re-reads parts); sst == "" omits sharedStrings.
func buildXLSX(t *testing.T, method uint16, sst string, sheetData []string, nEntries int) []byte {
	t.Helper()
	const ns = `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`
	parts := map[string]string{"xl/styles.xml": `<styleSheet ` + ns + `/>`}
	var wb, rels strings.Builder
	wb.WriteString(`<workbook ` + ns + ` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>`)
	rels.WriteString(`<Relationships>`)
	for i, data := range sheetData {
		fmt.Fprintf(&rels, `<Relationship Id="rId%d" Target="worksheets/sheet%d.xml"/>`, i, i)
		if data != "" {
			data = `<worksheet ` + ns + `><sheetData>` + data + `</sheetData></worksheet>`
		}
		parts[fmt.Sprintf("xl/worksheets/sheet%d.xml", i)] = data
	}
	for i := 0; i < nEntries; i++ {
		fmt.Fprintf(&wb, `<sheet name="S%d" r:id="rId%d"/>`, i, i%len(sheetData))
	}
	wb.WriteString(`</sheets></workbook>`)
	rels.WriteString(`</Relationships>`)
	parts["xl/workbook.xml"] = wb.String()
	parts["xl/_rels/workbook.xml.rels"] = rels.String()
	if sst != "" {
		parts["xl/sharedStrings.xml"] = sst
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range slices.Sorted(maps.Keys(parts)) {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		require.NoError(t, err)
		_, err = w.Write([]byte(parts[name]))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestReadXLSXCrossingCellPrefix(t *testing.T) {
	// Row: 200 a, 200 a, 250 B -> full text 201+201+251+1 = 654 bytes.
	sst := `<sst><si><t>` + strings.Repeat("a", 200) + `</t></si><si><t>` + strings.Repeat("B", 250) + `</t></si></sst>`
	data := buildXLSX(t, zip.Deflate, sst, []string{`<row r="1"><c t="s"><v>0</v></c><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row>`}, 1)
	read := func(textCap int64) ([][]byte, bool) {
		content, truncated, _, err := ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)),
			ooxmlLimits{MaxPartBytes: textCap, MaxTotalBytes: 1 << 20})
		require.NoError(t, err)
		return content, truncated
	}

	content, truncated := read(600)
	assert.True(t, truncated)
	require.Len(t, content, 1)
	assert.Len(t, content[0], 600, "content must fill the cap exactly")
	// 600 - 402 (two a-cells) - 2 separators = 196 B kept.
	assert.Contains(t, string(content[0]), strings.Repeat("B", 196)+" \n")
	assert.NotContains(t, string(content[0]), strings.Repeat("B", 197))

	content, truncated = read(654)
	assert.False(t, truncated, "text that exactly fits the cap is not truncated")
	require.Len(t, content, 1)
	assert.Len(t, content[0], 654)
}

func TestReadXLSXSharedStringsCount(t *testing.T) {
	// A 1600-byte memory limit admits this ~640-byte container and bounds
	// count at 1600/16 = 100, so nothing large is allocated either way.
	small := ooxmlLimits{MaxPartBytes: 1600, MaxTotalBytes: 1600}
	rows := []string{`<row r="1"><c t="s"><v>0</v></c></row><row r="2"><c t="s"><v>1</v></c></row>`}
	read := func(count string, limits ooxmlLimits) ([][]byte, error) {
		sst := `<sst count="` + count + `" uniqueCount="2"><si><t>yes</t></si><si><t>no</t></si></sst>`
		data := buildXLSX(t, zip.Deflate, sst, rows, 1)
		content, _, _, err := ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)), limits)
		return content, err
	}
	want := [][]byte{[]byte("yes \nno \n")}

	_, err := read("-1", small)
	assert.Error(t, err, "negative count must be rejected")
	assert.NotErrorIs(t, err, errOOXMLDeclaredSize, "a negative count is malformed, not too large")
	_, err = read("101", small)
	assert.ErrorIs(t, err, errOOXMLDeclaredSize, "count past MaxTotalBytes/16 is refused as declaring too much")
	content, err := read("100", small)
	require.NoError(t, err)
	assert.Equal(t, want, content)
	content, err = read("notanumber", small)
	require.NoError(t, err, "unparsable count is tolerated like the library does")
	assert.Equal(t, want, content)

	// XlsxWriter counts every write: count far above both the items and
	// what the file's size could reference is ordinary.
	content, err = read("20001", testOOXMLLimits)
	require.NoError(t, err)
	assert.Equal(t, want, content)

	// The part is also found under its other accepted spelling; the rename
	// keeps the name's length, so the zip stays valid.
	sst := `<sst count="101" uniqueCount="2"><si><t>yes</t></si><si><t>no</t></si></sst>`
	data := bytes.ReplaceAll(buildXLSX(t, zip.Deflate, sst, rows, 1), []byte("xl/sharedStrings.xml"), []byte("xl/SharedStrings.xml"))
	_, _, _, err = ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)), small)
	assert.ErrorIs(t, err, errOOXMLDeclaredSize, "count in xl/SharedStrings.xml is checked too")
}

func TestReadXLSXRepeatedSheetBudget(t *testing.T) {
	// Stored (uncompressed) entries: three workbook entries re-read one part
	// of empty rows the library never emits; only the byte budget stops it.
	data := buildXLSX(t, zip.Store, "", []string{strings.Repeat("<row/>", 2000)}, 3)
	_, truncated, _, err := ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
	require.NoError(t, err)
	assert.True(t, truncated, "re-reading a stored part past the read budget must truncate")
}

func TestReadXLSXBudgetAfterText(t *testing.T) {
	// The first pass reads every part once, within budget, and keeps its
	// text. The re-read's first Read (<= 4 KB, the decoder's buffer) ends
	// before the text row at ~6 KB and the next Read is refused, so exactly
	// one sheet of text comes back.
	part := strings.Repeat("<row/>", 1000) + `<row r="1"><c t="inlineStr"><is><t>first</t></is></c></row>`
	data := buildXLSX(t, zip.Deflate, "", []string{part}, 3)
	content, truncated, _, err := ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
	require.NoError(t, err)
	assert.True(t, truncated)
	assert.Equal(t, [][]byte{[]byte("first \n")}, content)
}

func TestReadXLSXBudgetInsideRow(t *testing.T) {
	// One ~38 KB row: the re-read's refused Read lands inside it, so the
	// budget stop arrives as that row's error and must not count as incomplete.
	part := `<row r="1">` + strings.Repeat(`<c t="inlineStr"><is><t>x</t></is></c>`, 1000) + `</row>`
	data := buildXLSX(t, zip.Deflate, "", []string{part}, 2)
	_, truncated, incomplete, err := ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
	require.NoError(t, err)
	assert.True(t, truncated)
	assert.False(t, incomplete, "a budget stop is reported as truncated only")
}

func TestReadXLSXSheetCap(t *testing.T) {
	// 50 entries resolve to one empty part: no bytes to charge, so only the
	// sheet cap (one sheet per zip entry, 4 here) stops them.
	data := buildXLSX(t, zip.Deflate, "", []string{""}, 50)
	_, truncated, _, err := ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
	require.NoError(t, err)
	assert.True(t, truncated, "sheet entries beyond the zip entry count must truncate")
}

func TestReadXLSXReadBudgetNoFalsePositive(t *testing.T) {
	// Every part is read once: exactly the declared total.
	sst := `<sst count="2" uniqueCount="2"><si><t>alpha</t></si><si><t>beta</t></si></sst>`
	data := buildXLSX(t, zip.Deflate, sst, []string{
		`<row r="1"><c t="s"><v>0</v></c></row>`,
		`<row r="1"><c t="s"><v>1</v></c></row>`,
	}, 2)
	content, truncated, _, err := ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
	require.NoError(t, err)
	assert.False(t, truncated)
	assert.Equal(t, [][]byte{[]byte("alpha \n"), []byte("beta \n")}, content)
}

func TestReadXLSXRowErrorIncomplete(t *testing.T) {
	sst := `<sst><si><t>alpha</t></si></sst>`
	good1 := `<row r="1"><c r="A1" t="s"><v>0</v></c></row>`
	bad := `<row r="2"><c r="A2" t="s"><v>99</v></c><c r="B2" t="inlineStr"><is><t>secret</t></is></c></row>`
	good3 := `<row r="3"><c r="A3" t="inlineStr"><is><t>gamma</t></is></c></row>`

	data := buildXLSX(t, zip.Deflate, sst, []string{good1 + bad + good3}, 1)
	content, truncated, incomplete, err := ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
	require.NoError(t, err)
	assert.True(t, incomplete, "a row the library cannot parse must be reported")
	assert.False(t, truncated)
	assert.Equal(t, [][]byte{[]byte("alpha \ngamma \n")}, content)

	data = buildXLSX(t, zip.Deflate, sst, []string{good1 + good3}, 1)
	_, _, incomplete, err = ooxmlText("xlsx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
	require.NoError(t, err)
	assert.False(t, incomplete)
}

// failAtReader fails the ReadAt that starts at off, as a disk error would.
type failAtReader struct {
	*bytes.Reader
	off int64
}

func (r failAtReader) ReadAt(p []byte, off int64) (int, error) {
	if off == r.off {
		return 0, &fs.PathError{Op: "read", Path: "x", Err: syscall.EIO}
	}
	return r.Reader.ReadAt(p, off)
}

func TestReadXLSXSheetReadErrorIsTransient(t *testing.T) {
	data := buildXLSX(t, zip.Deflate, "", []string{`<row r="1"><c t="inlineStr"><is><t>alpha</t></is></c></row>`}, 1)
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	f := zr.File[len(zr.File)-1] // buildXLSX sorts names: the sheet part is last
	require.Equal(t, "xl/worksheets/sheet0.xml", f.Name)
	dataOff, err := f.DataOffset()
	require.NoError(t, err)
	hdrOff := dataOff - 30 - int64(len(f.Name)) - int64(len(f.Extra)) // local file header

	content, truncated, incomplete, err := ooxmlText("xlsx", failAtReader{bytes.NewReader(data), hdrOff}, int64(len(data)), testOOXMLLimits)
	require.Error(t, err)
	assert.True(t, IsTransientReadError(err), "got %v", err)
	assert.Nil(t, content)
	assert.False(t, truncated)
	assert.False(t, incomplete)
}
