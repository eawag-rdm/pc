package parsers

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadDOCXFile(t *testing.T) {
	data, err := os.ReadFile("../testdata/test.docx")
	require.NoError(t, err)
	content, _, _, err := ooxmlText("docx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
	if err != nil {
		t.Fatalf("Failed to read XLSX file: %v", err)
	}

	expectedContent := [][]byte{[]byte("PAGE 1"), []byte("Table"), []byte("1")}
	for _, c := range content {
		fmt.Println(string(c))
	}
	assert.Equal(t, expectedContent, content)
}

const (
	docxDocPart  = "word/document.xml"
	docxRelsPart = "word/_rels/document.xml.rels"
)

// docxBody wraps body in a minimal w:document.
func docxBody(body string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` +
		body + `</w:body></w:document>`
}

// docxRels wraps relationship elements in a Relationships part.
func docxRels(rels string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		rels + `</Relationships>`
}

// readDOCXBytes is ooxmlText("docx") on in-memory data, for tests that expect every
// part to be read: an incomplete result fails the test.
func readDOCXBytes(t testing.TB, data []byte, limits ooxmlLimits) ([][]byte, bool, error) {
	t.Helper()
	content, truncated, incomplete, err := ooxmlText("docx", bytes.NewReader(data), int64(len(data)), limits)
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
		{"entities", `<w:p><w:r><w:t>&lt;x&gt; &amp; &#233;</w:t></w:r></w:p>`, []string{"<x> & é"}},
		{"tab stop definition adds nothing",
			`<w:p><w:pPr><w:tabs><w:tab w:val="left" w:pos="720"/></w:tabs></w:pPr><w:r><w:t>x</w:t></w:r></w:p>`,
			[]string{"x"}},
		{"empty paragraphs emit nothing", `<w:p/><w:p></w:p><w:p><w:r><w:t>x</w:t></w:r></w:p><w:p><w:r/></w:p>`, []string{"x"}},
		{"second paragraph of a table cell",
			`<w:tbl><w:tr><w:tc><w:p><w:r><w:t>c1</w:t></w:r></w:p><w:p><w:r><w:t>c2</w:t></w:r></w:p></w:tc></w:tr></w:tbl>`,
			[]string{"c1", "c2"}},
		{"nested table",
			`<w:tbl><w:tr><w:tc><w:tbl><w:tr><w:tc><w:p><w:r><w:t>inner</w:t></w:r></w:p></w:tc></w:tr></w:tbl><w:p/></w:tc></w:tr></w:tbl>`,
			[]string{"inner"}},
		{"insertion", `<w:p><w:ins w:id="1"><w:r><w:t>added</w:t></w:r></w:ins></w:p>`, []string{"added"}},
		{"content control",
			`<w:sdt><w:sdtContent><w:p><w:r><w:t>control</w:t></w:r></w:p></w:sdtContent></w:sdt>`,
			[]string{"control"}},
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := testkit.Zip(t, testkit.Member{docxDocPart, docxBody(tt.body)})
			content, truncated, err := readDOCXBytes(t, data, testOOXMLLimits)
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

func TestReadDOCXOtherPrefix(t *testing.T) {
	doc := `<x:document xmlns:x="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><x:body>` +
		`<x:p><x:r><x:t>word</x:t></x:r></x:p><a:p><a:r><a:t>drawing</a:t></a:r></a:p></x:body></x:document>`
	data := testkit.Zip(t, testkit.Member{docxDocPart, doc})
	content, _, err := readDOCXBytes(t, data, testOOXMLLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("word"), []byte("drawing")}, content)
}

// RawToken does not match tags, so input cut between elements ends cleanly;
// the open paragraph is still returned.
func TestReadDOCXUnclosedParagraph(t *testing.T) {
	data := testkit.Zip(t, testkit.Member{docxDocPart, `<w:document><w:body><w:p><w:r><w:t>x</w:t>`})
	content, _, err := readDOCXBytes(t, data, testOOXMLLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("x")}, content)
}

func TestReadDOCXLinkTargets(t *testing.T) {
	doc := testkit.Member{docxDocPart, docxBody(`<w:p><w:r><w:t>text</w:t></w:r></w:p>`)}
	rels := testkit.Member{docxRelsPart, docxRels(
		`<Relationship Id="rId1" Type="t/styles" Target="styles.xml"/>` +
			`<Relationship Id="rId2" Type="t/hyperlink" Target="https://example.org/a?b=1&amp;c=2" TargetMode="External"/>` +
			`<Relationship Id="rId3" Type="t/hyperlink" Target="" TargetMode="External"/>` +
			`<Relationship Id="rId4" Type="t/hyperlink" Target="internal.xml" TargetMode="Internal"/>`)}

	content, _, err := readDOCXBytes(t, testkit.Zip(t, doc, rels), testOOXMLLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("text"), []byte("https://example.org/a?b=1&c=2")}, content)

	content, _, err = readDOCXBytes(t, testkit.Zip(t, doc), testOOXMLLimits)
	assert.NoError(t, err, "a missing relationships part is fine")
	assert.Equal(t, [][]byte{[]byte("text")}, content)
}

// docxPara is a document part holding one paragraph per text.
func docxPara(texts ...string) string {
	var body strings.Builder
	for _, text := range texts {
		body.WriteString(`<w:p><w:r><w:t>` + text + `</w:t></w:r></w:p>`)
	}
	return docxBody(body.String())
}

func TestReadDOCXOtherTextParts(t *testing.T) {
	for _, name := range []string{"word/header1.xml", "word/footer2.xml", "word/footnotes.xml", "word/endnotes.xml", "word/comments.xml"} {
		t.Run(name, func(t *testing.T) {
			data := testkit.Zip(t, testkit.Member{docxDocPart, docxPara("body")}, testkit.Member{name, docxPara("marker")})
			content, _, err := readDOCXBytes(t, data, testOOXMLLimits)
			assert.NoError(t, err)
			assert.Equal(t, [][]byte{[]byte("body"), []byte("marker")}, content)
		})
	}
}

// The document comes first, the other text parts follow in zip order, link
// targets come last, in the zip order of their relationships parts. A
// relationships part is read when it is named after a part that would be
// read, whether or not that part exists.
func TestReadDOCXPartOrderAndRels(t *testing.T) {
	link := func(target string) string {
		return docxRels(`<Relationship Id="rId1" Type="t/hyperlink" Target="` + target + `" TargetMode="External"/>`)
	}
	data := testkit.Zip(t,
		testkit.Member{"word/header1.xml", docxPara("header")},
		testkit.Member{"word/_rels/header1.xml.rels", link("https://header.example")},
		testkit.Member{"word/_rels/document.xml.rels", link("https://doc.example")},
		testkit.Member{docxDocPart, docxPara("document")},
		testkit.Member{"word/_rels/styles.xml.rels", link("https://styles.example")},
		testkit.Member{"word/footer1.xml", docxPara("footer")},
	)
	content, _, err := readDOCXBytes(t, data, testOOXMLLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("document"), []byte("header"), []byte("footer"),
		[]byte("https://header.example"), []byte("https://doc.example")}, content)
}

// Entries that are not text parts are never opened: each is malformed XML
// that would fail the container if it were parsed.
func TestReadDOCXPartsNotRead(t *testing.T) {
	members := []testkit.Member{{docxDocPart, docxPara("document")}}
	for _, name := range []string{
		"word/styles.xml", "word/glossary/document.xml", "word/headers/x.xml", "word/Header1.xml",
		"header1.xml", "word/header1.xml.bak", "word/_rels/header1.xml", "word/_rels/headers/x.xml.rels",
	} {
		members = append(members, testkit.Member{name, `<w:p><w:r><w:t>marker</w:t></w:r></w:p><`})
	}
	content, _, err := readDOCXBytes(t, testkit.Zip(t, members...), testOOXMLLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("document")}, content)
}

// Once a block of one part is refused, no later part is opened.
func TestReadDOCXCapAcrossParts(t *testing.T) {
	data := testkit.Zip(t,
		testkit.Member{docxDocPart, docxPara("aaaa")},
		testkit.Member{"word/header1.xml", docxPara("bbbbbbbb")},
		testkit.Member{"word/footer1.xml", `<`},
	)
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	assert.NoError(t, err)
	content, truncated, _, err := readDOCXZip(zr, ooxmlLimits{MaxPartBytes: 9})
	assert.NoError(t, err)
	assert.True(t, truncated)
	assert.Equal(t, [][]byte{[]byte("aaaa")}, content)
}

func TestReadDOCXPartErrors(t *testing.T) {
	doc := testkit.Member{docxDocPart, docxBody(`<w:p><w:r><w:t>text</w:t></w:r></w:p>`)}
	rels := testkit.Member{docxRelsPart, docxRels("")}
	tests := []struct {
		name    string
		members []testkit.Member
		want    error
	}{
		{"duplicate document", []testkit.Member{doc, doc}, errDOCXDuplicatePart},
		{"duplicate rels", []testkit.Member{doc, rels, rels}, errDOCXDuplicatePart},
		{"missing document", []testkit.Member{rels, {"Word/document.xml", doc[1]}}, errDOCXNoDocument},
		{"empty document", []testkit.Member{{docxDocPart, ""}}, io.ErrUnexpectedEOF},
		{"character data only", []testkit.Member{{docxDocPart, "password"}}, io.ErrUnexpectedEOF},
		{"duplicate header", []testkit.Member{doc, {"word/header1.xml", doc[1]}, {"word/header1.xml", doc[1]}}, errDOCXDuplicatePart},
		{"duplicate header rels", []testkit.Member{doc, {"word/_rels/header1.xml.rels", rels[1]}, {"word/_rels/header1.xml.rels", rels[1]}}, errDOCXDuplicatePart},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content, truncated, err := readDOCXBytes(t, testkit.Zip(t, tt.members...), testOOXMLLimits)
			assert.ErrorIs(t, err, tt.want)
			assert.Nil(t, content)
			assert.False(t, truncated)
		})
	}
}

func TestReadDOCXMalformed(t *testing.T) {
	for _, doc := range []string{
		`<w:document><w:body><w:p><w:r><w:t>x</w:t></w:r`, // cut inside a tag
		docxBody(`<w:p><w:r><w:t>a & b</w:t></w:r></w:p>`),
	} {
		content, _, err := readDOCXBytes(t, testkit.Zip(t, testkit.Member{docxDocPart, doc}), testOOXMLLimits)
		assert.Error(t, err, doc)
		assert.Nil(t, content, doc)
	}
}

// Only the document part fails the container. Any other part that cannot be
// read is skipped and reported as incomplete; the rest is returned.
func TestReadDOCXDamagedParts(t *testing.T) {
	doc := testkit.Member{docxDocPart, docxPara("password")}
	tests := []struct {
		name       string
		members    []testkit.Member
		want       [][]byte
		incomplete bool
		wantErr    bool
	}{
		{"empty header", []testkit.Member{doc, {"word/header1.xml", ""}}, [][]byte{[]byte("password")}, true, false},
		{"empty footer", []testkit.Member{doc, {"word/footer1.xml", ""}}, [][]byte{[]byte("password")}, true, false},
		{"undefined entity in comments", []testkit.Member{doc, {"word/comments.xml", docxPara("a&nbsp;b")}}, [][]byte{[]byte("password")}, true, false},
		{"broken relationships part", []testkit.Member{doc, {docxRelsPart, `<Relationships><`}}, [][]byte{[]byte("password")}, true, false},
		{"later parts still read", []testkit.Member{doc, {"word/header1.xml", ""}, {"word/footer1.xml", docxPara("footer")}},
			[][]byte{[]byte("password"), []byte("footer")}, true, false},
		{"broken document part", []testkit.Member{{docxDocPart, `<w:document><w:body><w:p><`}, {"word/header1.xml", docxPara("header")}}, nil, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := testkit.Zip(t, tt.members...)
			content, truncated, incomplete, err := ooxmlText("docx", bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
			assert.Equal(t, tt.wantErr, err != nil, err)
			assert.Equal(t, tt.want, content)
			assert.False(t, truncated)
			assert.Equal(t, tt.incomplete, incomplete)
		})
	}
}

// A transient read error in a part other than the document fails the read; it
// is not reported as incomplete.
func TestReadDOCXAuxiliaryPartReadErrorIsTransient(t *testing.T) {
	data := testkit.Zip(t, testkit.Member{docxDocPart, docxPara("password")}, testkit.Member{"word/header1.xml", docxPara("header")})
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	f := zr.File[1]
	assert.Equal(t, "word/header1.xml", f.Name)
	dataOff, err := f.DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	hdrOff := dataOff - 30 - int64(len(f.Name)) - int64(len(f.Extra)) // local file header

	content, truncated, incomplete, err := ooxmlText("docx", failAtReader{bytes.NewReader(data), hdrOff}, int64(len(data)), testOOXMLLimits)
	assert.True(t, IsTransientReadError(err), "got %v", err)
	assert.Nil(t, content)
	assert.False(t, truncated)
	assert.False(t, incomplete)
}

// The cap counts whole blocks across all parts; once a block is refused,
// nothing more is read: each input ends in malformed XML (or a malformed
// relationships part) that would turn into an error if it were reached. The
// gate is bypassed, since its member limit is the same number.
func TestReadDOCXTextCap(t *testing.T) {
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
			members := []testkit.Member{{docxDocPart, string([]byte(tt.doc))}}
			if tt.rels != "" {
				members = append(members, testkit.Member{docxRelsPart, string([]byte(tt.rels))})
			}
			data := testkit.Zip(t, members...)
			zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			assert.NoError(t, err)

			content, truncated, _, err := readDOCXZip(zr, ooxmlLimits{MaxPartBytes: tt.textCap})
			assert.NoError(t, err)
			assert.True(t, truncated)
			got := make([]string, len(content))
			for i, c := range content {
				got[i] = string(c)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// About 1 MB of empty paragraphs: go-docx allocated 251 MB for this input.
// The test bounds total allocation, not the live heap: the streaming reader
// allocates about 17 MB in all, about 100 bytes of token garbage per element.
func TestReadDOCXEmptyParagraphsMemory(t *testing.T) {
	doc := docxBody(strings.Repeat(`<w:p/>`, 1<<20/len(`<w:p/>`)))
	data := testkit.Zip(t, testkit.Member{docxDocPart, doc})

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	content, truncated, err := readDOCXBytes(t, data, testOOXMLLimits)
	runtime.ReadMemStats(&after)

	assert.NoError(t, err)
	assert.False(t, truncated)
	assert.Empty(t, content)
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("allocated %d bytes", alloc)
	assert.Less(t, alloc, uint64(64<<20), "parsing empty paragraphs must not build a document tree")
}

// A docx member with a duplicate document part is acknowledged as unparsable
// and yields no text.
func TestOOXMLMemberDuplicateDOCXPart(t *testing.T) {
	doc := testkit.Member{docxDocPart, docxBody(`<w:p><w:r><w:t>password</w:t></w:r></w:p>`)}
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{{"dup.docx", string(testkit.Zip(t, doc, doc))}}...)

	nfi := newWalker(context.Background(), nil, archiveAt(path, "members.zip"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 10 * 1024 * 1024, MaxUnpackedSize: 100 * 1024 * 1024, MaxArchiveMemberCount: 1000}})
	assert.Empty(t, nfi.drain(nil), "the member must not be yielded")
	skips := nfi.skips
	if assert.Len(t, skips, 1) {
		assert.Equal(t, SkipOOXMLUnparsable, skips[0].Kind)
	}
}
