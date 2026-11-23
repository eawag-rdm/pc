package readers

import (
	"archive/zip"
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/pkg/structs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadXLSXFile(t *testing.T) {
	xlsxFile := structs.File{Path: "../../testdata/test.xlsx", Name: "test.xlsx", Size: 0, Suffix: ".xlsx"}
	content, _, err := ReadXLSXFile(xlsxFile, testOOXMLLimits)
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
		content, truncated, err := ReadXLSX(bytes.NewReader(data), int64(len(data)),
			ArchiveLimits{MaxMemberSize: textCap, MaxTotalMemory: 1 << 20})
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
