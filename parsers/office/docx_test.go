package office

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadDOCXFile(t *testing.T) {
	data, err := os.ReadFile("../../testdata/test.docx")
	require.NoError(t, err)
	content, _, _, err := text("docx", bytes.NewReader(data), int64(len(data)), testLimits)
	require.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("PAGE 1"), []byte("Table"), []byte("1")}, content)
}

const docxRelsPart = "word/_rels/document.xml.rels"

func docxRels(rels string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		rels + `</Relationships>`
}

// readDOCXBytes is text("docx") on data; an incomplete result fails the test.
func readDOCXBytes(t testing.TB, data []byte, limits Limits) ([][]byte, bool, error) {
	t.Helper()
	content, truncated, incomplete, err := text("docx", bytes.NewReader(data), int64(len(data)), limits)
	if incomplete {
		t.Error("unexpected incomplete result")
	}
	return content, truncated, err
}

func TestReadDOCXText(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"paragraphs and runs",
			`<w:p><w:r><w:t>one </w:t></w:r><w:r><w:t>run</w:t></w:r></w:p><w:p><w:r><w:t>two</w:t></w:r></w:p>`,
			[]string{"one run", "two"}},
		{"tab, br, cr",
			`<w:p><w:r><w:t>a</w:t><w:tab/><w:t>b</w:t><w:br/><w:t>c</w:t><w:cr/><w:t>d</w:t></w:r></w:p>`,
			[]string{"a\tb\nc\nd"}},
		{"tab stop definition adds nothing",
			`<w:p><w:pPr><w:tabs><w:tab w:val="left" w:pos="720"/></w:tabs></w:pPr><w:r><w:t>x</w:t></w:r></w:p>`,
			[]string{"x"}},
		{"empty paragraphs emit nothing", `<w:p/><w:p></w:p><w:p><w:r><w:t>x</w:t></w:r></w:p><w:p><w:r/></w:p>`, []string{"x"}},
		{"deleted text is its own block after the paragraph",
			`<w:p><w:r><w:t xml:space="preserve">top </w:t></w:r><w:del w:id="1"><w:r><w:delText>very </w:delText></w:r></w:del><w:r><w:t>secret</w:t></w:r></w:p>`,
			[]string{"top secret", "very "}},
		{"field instruction is its own block after the paragraph",
			`<w:p><w:r><w:t xml:space="preserve">contact </w:t></w:r><w:r><w:instrText> MERGEFIELD Name </w:instrText></w:r><w:r><w:t>john</w:t></w:r></w:p>`,
			[]string{"contact john", " MERGEFIELD Name "}},
		{"deleted field instruction", `<w:p><w:r><w:delInstrText>HYPERLINK x</w:delInstrText></w:r></w:p>`, []string{"HYPERLINK x"}},
		{"paragraph start and end both split: text box inside a paragraph",
			`<w:p><w:r><w:t xml:space="preserve">before </w:t></w:r><w:r><w:pict><w:txbxContent><w:p><w:r><w:t>box one</w:t></w:r></w:p><w:p><w:r><w:t>box two</w:t></w:r></w:p></w:txbxContent></w:pict></w:r><w:r><w:t xml:space="preserve"> after</w:t></w:r></w:p>`,
			[]string{"before ", "box one", "box two", " after"}},
		{"deleted text of two paragraphs stays apart",
			`<w:p><w:r><w:delText>one</w:delText></w:r></w:p><w:p><w:r><w:delText>two</w:delText></w:r></w:p>`,
			[]string{"one", "two"}},
		{"moved-from text is hidden text",
			`<w:p><w:moveTo><w:r><w:t xml:space="preserve">top </w:t></w:r></w:moveTo><w:r><w:t>pass</w:t></w:r><w:moveFrom><w:r><w:t>top</w:t></w:r></w:moveFrom><w:r><w:t>word</w:t></w:r></w:p>`,
			[]string{"top password", "top"}},
		{"elements nested inside t keep all its text: passqword",
			`<w:p><w:r><w:t>pa<x/>ss<y>q</y>word</w:t></w:r></w:p>`, []string{"passqword"}},
		{"text outside t is ignored", `<w:p><w:r><w:rPr><w:b/></w:rPr>stray<w:t>x</w:t>tail</w:r></w:p>`, []string{"x"}},
		{"any prefix: drawing text", `<a:p><a:r><a:t>drawing</a:t></a:r></a:p>`, []string{"drawing"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := testkit.Zip(t, testkit.Member{testkit.DOCXDocument, testkit.DOCXBody(tt.body)})
			content, truncated, err := readDOCXBytes(t, data, testLimits)
			assert.NoError(t, err)
			assert.False(t, truncated)
			got := make([]string, len(content))
			for i, c := range content {
				got[i] = string(c)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestReadDOCXLinkTargets(t *testing.T) {
	doc := testkit.Member{testkit.DOCXDocument, testkit.DOCXBody(`<w:p><w:r><w:t>text</w:t></w:r></w:p>`)}
	rels := testkit.Member{docxRelsPart, docxRels(
		`<Relationship Id="rId1" Type="t/styles" Target="styles.xml"/>` +
			`<Relationship Id="rId2" Type="t/hyperlink" Target="https://example.org/a?b=1&amp;c=2" TargetMode="External"/>` +
			`<Relationship Id="rId3" Type="t/hyperlink" Target="" TargetMode="External"/>` +
			`<Relationship Id="rId4" Type="t/hyperlink" Target="internal.xml" TargetMode="Internal"/>`)}

	content, _, err := readDOCXBytes(t, testkit.Zip(t, doc, rels), testLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("text"), []byte("https://example.org/a?b=1&c=2")}, content)
}

func TestReadDOCXOtherTextParts(t *testing.T) {
	for _, name := range []string{"word/footnotes.xml", "word/endnotes.xml", "word/comments.xml"} {
		t.Run(name, func(t *testing.T) {
			data := testkit.Zip(t, testkit.Member{testkit.DOCXDocument, testkit.DOCXPara("body")}, testkit.Member{name, testkit.DOCXPara("marker")})
			content, _, err := readDOCXBytes(t, data, testLimits)
			assert.NoError(t, err)
			assert.Equal(t, [][]byte{[]byte("body"), []byte("marker")}, content)
		})
	}
}

func TestReadDOCXPartOrderAndRels(t *testing.T) {
	link := func(target string) string {
		return docxRels(`<Relationship Id="rId1" Type="t/hyperlink" Target="` + target + `" TargetMode="External"/>`)
	}
	data := testkit.Zip(t,
		testkit.Member{"word/header1.xml", testkit.DOCXPara("header")},
		testkit.Member{"word/_rels/header1.xml.rels", link("https://header.example")},
		testkit.Member{"word/_rels/document.xml.rels", link("https://doc.example")},
		testkit.Member{testkit.DOCXDocument, testkit.DOCXPara("document")},
		testkit.Member{"word/_rels/styles.xml.rels", link("https://styles.example")},
		testkit.Member{"word/footer1.xml", testkit.DOCXPara("footer")},
	)
	content, _, err := readDOCXBytes(t, data, testLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("document"), []byte("header"), []byte("footer"),
		[]byte("https://header.example"), []byte("https://doc.example")}, content)
}

func TestReadDOCXPartsNotRead(t *testing.T) {
	// Each entry is malformed XML that would fail the container if it were read.
	members := []testkit.Member{{testkit.DOCXDocument, testkit.DOCXPara("document")}}
	for _, name := range []string{
		"word/styles.xml", "word/glossary/document.xml", "header1.xml", "word/header1.xml.bak", "word/_rels/header1.xml",
	} {
		members = append(members, testkit.Member{name, `<w:p><w:r><w:t>marker</w:t></w:r></w:p><`})
	}
	content, _, err := readDOCXBytes(t, testkit.Zip(t, members...), testLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("document")}, content)
}

func TestReadDOCXPartErrors(t *testing.T) {
	doc := testkit.Member{testkit.DOCXDocument, testkit.DOCXBody(`<w:p><w:r><w:t>text</w:t></w:r></w:p>`)}
	rels := testkit.Member{docxRelsPart, docxRels("")}
	tests := []struct {
		name    string
		members []testkit.Member
		want    error
	}{
		{"missing document", []testkit.Member{rels, {"Word/document.xml", doc[1]}}, errDOCXNoDocument},
		{"empty document", []testkit.Member{{testkit.DOCXDocument, ""}}, io.ErrUnexpectedEOF},
		{"duplicate header", []testkit.Member{doc, {"word/header1.xml", doc[1]}, {"word/header1.xml", doc[1]}}, errDOCXDuplicatePart},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content, truncated, err := readDOCXBytes(t, testkit.Zip(t, tt.members...), testLimits)
			assert.ErrorIs(t, err, tt.want)
			assert.Nil(t, content)
			assert.False(t, truncated)
		})
	}
}

func TestReadDOCXDamagedParts(t *testing.T) {
	doc := testkit.Member{testkit.DOCXDocument, testkit.DOCXPara("password")}
	tests := []struct {
		name       string
		members    []testkit.Member
		want       [][]byte
		incomplete bool
		wantErr    bool
	}{
		{"broken relationships part", []testkit.Member{doc, {docxRelsPart, `<Relationships><`}}, [][]byte{[]byte("password")}, true, false},
		{"later parts still read", []testkit.Member{doc, {"word/header1.xml", ""}, {"word/footer1.xml", testkit.DOCXPara("footer")}},
			[][]byte{[]byte("password"), []byte("footer")}, true, false},
		{"broken document part", []testkit.Member{{testkit.DOCXDocument, `<w:document><w:body><w:p><`}, {"word/header1.xml", testkit.DOCXPara("header")}}, nil, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := testkit.Zip(t, tt.members...)
			content, truncated, incomplete, err := text("docx", bytes.NewReader(data), int64(len(data)), testLimits)
			assert.Equal(t, tt.wantErr, err != nil, err)
			assert.Equal(t, tt.want, content)
			assert.False(t, truncated)
			assert.Equal(t, tt.incomplete, incomplete)
		})
	}
}

func TestReadDOCXTextCap(t *testing.T) {
	// Each input ends in malformed XML that would set incomplete if it were read.
	const open = `<w:document><w:body>`
	para := func(text string) string { return `<w:p><w:r><w:t>` + text + `</w:t></w:r></w:p>` }
	tests := []struct {
		name    string
		textCap int64
		doc     string
		rels    string
		want    []string
	}{
		{"relationships part not read after the cap", 9,
			open + para("aaaa") + para("bbbb") + para("cccc") + `</w:body></w:document>`, `<Relationships><`,
			[]string{"aaaa", "bbbb"}},
		{"stops at the first refused block although a later one fits", 9,
			open + para("aaaa") + para("bbbbbbbb") + para("c") + `</w:body></w:document>`, "",
			[]string{"aaaa"}},
		{"a block that fills the cap exactly is kept", 8,
			open + para("aaaa") + para("bbbb") + para("c") + `</w:body></w:document>`, "",
			[]string{"aaaa", "bbbb"}},
		{"refused at a paragraph end", 9,
			open + para("aaaa") + para("bbbbbbbb") + `<`, "",
			[]string{"aaaa"}},
		{"refused at a nested paragraph start", 9,
			open + para("aaaa") + `<w:p><w:r><w:t>bbbbbbbb</w:t></w:r><w:p><`, "",
			[]string{"aaaa"}},
		{"hidden block refused", 9,
			open + `<w:p><w:r><w:t>aaaa</w:t><w:delText>bbbbbbbb</w:delText></w:r></w:p><`, "",
			[]string{"aaaa"}},
		{"refused inside the relationships part", 9,
			open + para("aaaa") + `</w:body></w:document>`,
			`<Relationships><Relationship Target="bb" TargetMode="External"/><Relationship Target="cccccc" TargetMode="External"/><`,
			[]string{"aaaa", "bb"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			members := []testkit.Member{{testkit.DOCXDocument, string([]byte(tt.doc))}}
			if tt.rels != "" {
				members = append(members, testkit.Member{docxRelsPart, string([]byte(tt.rels))})
			}
			data := testkit.Zip(t, members...)
			zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			assert.NoError(t, err)

			content, truncated, incomplete, err := readDOCXZip(zr, Limits{MaxText: tt.textCap})
			assert.NoError(t, err)
			assert.True(t, truncated)
			assert.False(t, incomplete)
			got := make([]string, len(content))
			for i, c := range content {
				got[i] = string(c)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

var testLimits = Limits{MaxDeclared: 1 << 30}
