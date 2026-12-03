package office

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadXLSXFile(t *testing.T) {
	data, err := os.ReadFile("../../testdata/test.xlsx")
	require.NoError(t, err)
	content, _, _, err := text("xlsx", bytes.NewReader(data), int64(len(data)), testLimits)
	require.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("row1 column2 \nrow2 \n")}, content)
}

func TestReadXLSXCrossingCellPrefix(t *testing.T) {
	// Row: 200 a, 200 a, 250 B -> full text 201+201+251+1 = 654 bytes.
	sst := `<sst><si><t>` + strings.Repeat("a", 200) + `</t></si><si><t>` + strings.Repeat("B", 250) + `</t></si></sst>`
	data := testkit.XLSX(t, zip.Deflate, sst, []string{`<row r="1"><c t="s"><v>0</v></c><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row>`}, 1)
	read := func(textCap int64) ([][]byte, bool) {
		content, truncated, _, err := text("xlsx", bytes.NewReader(data), int64(len(data)),
			Limits{MaxDeclared: 1 << 20, MaxText: textCap})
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
	// XlsxWriter counts every write, so a count far above the items it holds is ordinary.
	sst := `<sst count="20001" uniqueCount="2"><si><t>yes</t></si><si><t>no</t></si></sst>`
	data := testkit.XLSX(t, zip.Deflate, sst, []string{`<row r="1"><c t="s"><v>0</v></c></row><row r="2"><c t="s"><v>1</v></c></row>`}, 1)
	content, _, _, err := text("xlsx", bytes.NewReader(data), int64(len(data)), testLimits)
	require.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("yes \nno \n")}, content)
}

func TestReadXLSXReadBudgetNoFalsePositive(t *testing.T) {
	sst := `<sst count="2" uniqueCount="2"><si><t>alpha</t></si><si><t>beta</t></si></sst>`
	data := testkit.XLSX(t, zip.Deflate, sst, []string{
		`<row r="1"><c t="s"><v>0</v></c></row>`,
		`<row r="1"><c t="s"><v>1</v></c></row>`,
	}, 2)
	content, truncated, _, err := text("xlsx", bytes.NewReader(data), int64(len(data)), testLimits)
	require.NoError(t, err)
	assert.False(t, truncated)
	assert.Equal(t, [][]byte{[]byte("alpha \n"), []byte("beta \n")}, content)
}

func TestReadXLSXRowErrorIncomplete(t *testing.T) {
	sst := `<sst><si><t>alpha</t></si></sst>`
	good1 := `<row r="1"><c r="A1" t="s"><v>0</v></c></row>`
	bad := `<row r="2"><c r="A2" t="s"><v>99</v></c><c r="B2" t="inlineStr"><is><t>secret</t></is></c></row>`
	good3 := `<row r="3"><c r="A3" t="inlineStr"><is><t>gamma</t></is></c></row>`

	data := testkit.XLSX(t, zip.Deflate, sst, []string{good1 + bad + good3}, 1)
	content, truncated, incomplete, err := text("xlsx", bytes.NewReader(data), int64(len(data)), testLimits)
	require.NoError(t, err)
	assert.True(t, incomplete, "a row the library cannot parse must be reported")
	assert.False(t, truncated)
	assert.Equal(t, [][]byte{[]byte("alpha \ngamma \n")}, content)

	data = testkit.XLSX(t, zip.Deflate, sst, []string{good1 + good3}, 1)
	_, _, incomplete, err = text("xlsx", bytes.NewReader(data), int64(len(data)), testLimits)
	require.NoError(t, err)
	assert.False(t, incomplete)
}

// text opens and reads an xlsx or docx; a zero MaxText caps the text at the
// declared size, as a scan does.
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

func TestReadXLSXTruncationNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	data := testkit.AmplifiedXLSX(t, "../../testdata/test.xlsx")

	content, truncated, _, err := text("xlsx", bytes.NewReader(data), int64(len(data)), testLimits)
	assert.NoError(t, err)
	assert.True(t, truncated)
	assert.NotEmpty(t, content, "partial content must still be returned")

	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		runtime.Gosched()
		time.Sleep(10 * time.Millisecond)
	}
	assert.LessOrEqual(t, runtime.NumGoroutine(), before, "truncation must not leak the sheet producer goroutine")
}
