package parsers

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers/pdf"
	"github.com/eawag-rdm/pc/testkit"
)

func TestReadPDFTextCapPerPage(t *testing.T) {
	long := "word " + strings.Repeat("filler ", 50)
	data := testkit.PDF("intro", long, "secret on page three", long)
	limits := pdf.Limits{MaxFileBytes: 5 * 1024 * 1024, MaxPages: 500, MaxPageText: 24, Timeout: 30 * time.Second}
	pages, cut, err := pdf.Read(context.Background(), nil, data, limits)
	require.NoError(t, err)
	assert.Equal(t, pdf.Cut{First: 2, Pages: 2}, cut)
	s, _ := pdfTextSkip(totalTextLen(pages), cut, limits)
	assert.Equal(t, model.Cause{Reason: model.ReasonPDFPagesTruncated, Limit: 24, Page: 2, More: 1}, s)
	require.Len(t, pages, 4)
	assert.Len(t, pages[1], 24, "the long page is read up to the cap")
	assert.Contains(t, string(pages[2]), "secret on page three", "the pages after a cut one are read")
}

// TestExtractTextReserves: a top-level container holds its 3.2 amount until the
// caller releases it (a PDF its full need first, then only its text's copies);
// one that fails after its reservation holds nothing.
func TestExtractTextReserves(t *testing.T) {
	docx, pdf := testkit.DOCXBody(`<w:p><w:r><w:t>password</w:t></w:r></w:p>`), testkit.PDF("pdf text")
	for _, c := range []struct {
		name string
		data []byte
		need int64
	}{
		{"a.docx", testkit.Zip(t, testkit.Member{testkit.DOCXDocument, docx}, testkit.Member{"docProps/app.xml", "<x/>"}), 3 * int64(len(docx))}, // docProps is not read
		{"a.pdf", pdf, 3 * int64(len("pdf text"))},
		{"bad.pdf", []byte("%PDF-1.4\nno body\n"), 0},
		{"dup.docx", testkit.Zip(t, testkit.Member{testkit.DOCXDocument, testkit.DOCXBody("")}, testkit.Member{testkit.DOCXDocument, testkit.DOCXBody("")}), 0},
	} {
		pool := NewMemoryPool(1 << 30)
		file := model.File{Path: testkit.WriteFile(t, filepath.Join(t.TempDir(), c.name), c.data), Name: c.name}
		_, held, _, ok := ExtractText(t.Context(), nil, file, poolLimits, pool)
		assert.True(t, ok, c.name)
		assert.Equal(t, c.need, pool.Used(), c.name)
		held.Release()
		assert.Zero(t, pool.Used(), c.name)
	}
	for name, c := range map[string]struct {
		data []byte
		need int64
	}{"a.pdf": {pdf, poolLimits.PDFNeed(int64(len(pdf)))}, "a.docx": {testkit.Zip(t, testkit.Member{testkit.DOCXDocument, docx}), 3 * int64(len(docx))}} {
		file := model.File{Path: testkit.WriteFile(t, filepath.Join(t.TempDir(), name), c.data), Name: name}
		text, held, skips, _ := ExtractText(t.Context(), nil, file, poolLimits, NewMemoryPool(c.need))
		held.Release()
		assert.True(t, len(text) > 0 && len(skips) == 0, "%s fits a pool of its need: %+v", name, skips)
		_, _, skips, _ = ExtractText(t.Context(), nil, file, poolLimits, NewMemoryPool(c.need-1))
		assert.Equal(t, []model.Cause{{Reason: model.ReasonPool, Limit: c.need - 1}}, skips, "%s reserves its whole need before it is read", name)
	}
}

func TestExtractTextPDFOverReaderInput(t *testing.T) {
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "huge.pdf"), []byte("%PDF-1.4\n"))
	require.NoError(t, os.Truncate(path, config.PDFInputMax+1<<20)) // sparse: nothing is read
	limits := smallLimits
	limits.MaxPDFFileSize = 1 << 30
	_, held, skips, ok := ExtractText(t.Context(), nil, model.File{Path: path, Name: "huge.pdf"}, limits, nil)
	held.Release()
	require.True(t, ok)
	assert.Equal(t, []model.Cause{{Reason: model.ReasonPDFInputMax, Limit: 512 << 20}}, skips)
}

// TestExtractTextCauses pins the causes of a top-level container that no
// other test reaches at file level.
func TestExtractTextCauses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dir.pdf")
	require.NoError(t, os.Mkdir(dir, 0o700))
	long := testkit.XLSX(t, zip.Deflate, `<sst><si><t>`+strings.Repeat("words ", 400)+`</t></si></sst>`,
		[]string{strings.Repeat(`<row><c t="s"><v>0</v></c></row>`, 20)}, 1)
	onePage := smallLimits
	onePage.MaxPDFPages, onePage.MaxPDFFileSize = 1, 1<<20
	for name, tt := range map[string]struct {
		file   model.File
		limits config.Limits
		want   model.Reason
	}{
		"a directory is unreadable on every retry": {model.File{Path: dir, Name: "dir.pdf"}, smallLimits, model.ReasonUnreadable},
		"xlsx text past its parts is cut":          {model.File{Path: testkit.WriteFile(t, filepath.Join(t.TempDir(), "long.xlsx"), long), Name: "long.xlsx"}, smallLimits, model.ReasonTextTruncated},
		"PDF text past its cap is cut":             {model.File{Path: testkit.WriteFile(t, filepath.Join(t.TempDir(), "long.pdf"), densePDF(t)), Name: "long.pdf"}, onePage, model.ReasonPDFTruncated},
	} {
		t.Run(name, func(t *testing.T) {
			_, held, skips, ok := ExtractText(t.Context(), nil, tt.file, tt.limits, nil)
			held.Release()
			require.True(t, ok)
			require.Len(t, skips, 1, "%+v", skips)
			assert.Equal(t, tt.want, skips[0].Reason)
			assert.False(t, skips[0].Transient)
		})
	}
}
