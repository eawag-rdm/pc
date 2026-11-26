package readers

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/pkg/structs"
	"github.com/stretchr/testify/assert"
)

func TestReadDOCXFile(t *testing.T) {
	xlsxFile := structs.File{Path: "../../testdata/test.docx", Name: "test.docx", Size: 0, Suffix: ".docx"}
	content, _, _, err := ReadDOCXFile(xlsxFile, testOOXMLLimits)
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

// buildDOCX writes a docx container in memory; members keep their order and
// may repeat a name.
func buildDOCX(t testing.TB, members ...zipMember) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		w, err := zw.Create(m.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(m.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// readDOCXBytes is ReadDOCX on in-memory data, for tests that expect every
// part to be read: an incomplete result fails the test.
func readDOCXBytes(t testing.TB, data []byte, limits ArchiveLimits) ([][]byte, bool, error) {
	t.Helper()
	content, truncated, incomplete, err := ReadDOCX(bytes.NewReader(data), int64(len(data)), limits)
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
			data := buildDOCX(t, zipMember{docxDocPart, []byte(docxBody(tt.body))})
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
	data := buildDOCX(t, zipMember{docxDocPart, []byte(doc)})
	content, _, err := readDOCXBytes(t, data, testOOXMLLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("word"), []byte("drawing")}, content)
}

// RawToken does not match tags, so input cut between elements ends cleanly;
// the open paragraph is still returned.
func TestReadDOCXUnclosedParagraph(t *testing.T) {
	data := buildDOCX(t, zipMember{docxDocPart, []byte(`<w:document><w:body><w:p><w:r><w:t>x</w:t>`)})
	content, _, err := readDOCXBytes(t, data, testOOXMLLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("x")}, content)
}

func TestReadDOCXLinkTargets(t *testing.T) {
	doc := zipMember{docxDocPart, []byte(docxBody(`<w:p><w:r><w:t>text</w:t></w:r></w:p>`))}
	rels := zipMember{docxRelsPart, []byte(docxRels(
		`<Relationship Id="rId1" Type="t/styles" Target="styles.xml"/>` +
			`<Relationship Id="rId2" Type="t/hyperlink" Target="https://example.org/a?b=1&amp;c=2" TargetMode="External"/>` +
			`<Relationship Id="rId3" Type="t/hyperlink" Target="" TargetMode="External"/>` +
			`<Relationship Id="rId4" Type="t/hyperlink" Target="internal.xml" TargetMode="Internal"/>`))}

	content, _, err := readDOCXBytes(t, buildDOCX(t, doc, rels), testOOXMLLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("text"), []byte("https://example.org/a?b=1&c=2")}, content)

	content, _, err = readDOCXBytes(t, buildDOCX(t, doc), testOOXMLLimits)
	assert.NoError(t, err, "a missing relationships part is fine")
	assert.Equal(t, [][]byte{[]byte("text")}, content)
}

// docxPara is a document part holding one paragraph per text.
func docxPara(texts ...string) []byte {
	var body strings.Builder
	for _, text := range texts {
		body.WriteString(`<w:p><w:r><w:t>` + text + `</w:t></w:r></w:p>`)
	}
	return []byte(docxBody(body.String()))
}

func TestReadDOCXOtherTextParts(t *testing.T) {
	for _, name := range []string{"word/header1.xml", "word/footer2.xml", "word/footnotes.xml", "word/endnotes.xml", "word/comments.xml"} {
		t.Run(name, func(t *testing.T) {
			data := buildDOCX(t, zipMember{docxDocPart, docxPara("body")}, zipMember{name, docxPara("marker")})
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
	link := func(target string) []byte {
		return []byte(docxRels(`<Relationship Id="rId1" Type="t/hyperlink" Target="` + target + `" TargetMode="External"/>`))
	}
	data := buildDOCX(t,
		zipMember{"word/header1.xml", docxPara("header")},
		zipMember{"word/_rels/header1.xml.rels", link("https://header.example")},
		zipMember{"word/_rels/document.xml.rels", link("https://doc.example")},
		zipMember{docxDocPart, docxPara("document")},
		zipMember{"word/_rels/styles.xml.rels", link("https://styles.example")},
		zipMember{"word/footer1.xml", docxPara("footer")},
	)
	content, _, err := readDOCXBytes(t, data, testOOXMLLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("document"), []byte("header"), []byte("footer"),
		[]byte("https://header.example"), []byte("https://doc.example")}, content)
}

// Entries that are not text parts are never opened: each is malformed XML
// that would fail the container if it were parsed.
func TestReadDOCXPartsNotRead(t *testing.T) {
	members := []zipMember{{docxDocPart, docxPara("document")}}
	for _, name := range []string{
		"word/styles.xml", "word/glossary/document.xml", "word/headers/x.xml", "word/Header1.xml",
		"header1.xml", "word/header1.xml.bak", "word/_rels/header1.xml", "word/_rels/headers/x.xml.rels",
	} {
		members = append(members, zipMember{name, []byte(`<w:p><w:r><w:t>marker</w:t></w:r></w:p><`)})
	}
	content, _, err := readDOCXBytes(t, buildDOCX(t, members...), testOOXMLLimits)
	assert.NoError(t, err)
	assert.Equal(t, [][]byte{[]byte("document")}, content)
}

// Once a block of one part is refused, no later part is opened.
func TestReadDOCXCapAcrossParts(t *testing.T) {
	data := buildDOCX(t,
		zipMember{docxDocPart, docxPara("aaaa")},
		zipMember{"word/header1.xml", docxPara("bbbbbbbb")},
		zipMember{"word/footer1.xml", []byte(`<`)},
	)
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	assert.NoError(t, err)
	content, truncated, _, err := readDOCXZip(zr, ArchiveLimits{MaxMemberSize: 9})
	assert.NoError(t, err)
	assert.True(t, truncated)
	assert.Equal(t, [][]byte{[]byte("aaaa")}, content)
}

func TestReadDOCXPartErrors(t *testing.T) {
	doc := zipMember{docxDocPart, []byte(docxBody(`<w:p><w:r><w:t>text</w:t></w:r></w:p>`))}
	rels := zipMember{docxRelsPart, []byte(docxRels(""))}
	tests := []struct {
		name    string
		members []zipMember
		want    error
	}{
		{"duplicate document", []zipMember{doc, doc}, errDOCXDuplicatePart},
		{"duplicate rels", []zipMember{doc, rels, rels}, errDOCXDuplicatePart},
		{"missing document", []zipMember{rels, {"Word/document.xml", doc.data}}, errDOCXNoDocument},
		{"empty document", []zipMember{{docxDocPart, nil}}, io.ErrUnexpectedEOF},
		{"character data only", []zipMember{{docxDocPart, []byte("password")}}, io.ErrUnexpectedEOF},
		{"duplicate header", []zipMember{doc, {"word/header1.xml", doc.data}, {"word/header1.xml", doc.data}}, errDOCXDuplicatePart},
		{"duplicate header rels", []zipMember{doc, {"word/_rels/header1.xml.rels", rels.data}, {"word/_rels/header1.xml.rels", rels.data}}, errDOCXDuplicatePart},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content, truncated, err := readDOCXBytes(t, buildDOCX(t, tt.members...), testOOXMLLimits)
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
		content, _, err := readDOCXBytes(t, buildDOCX(t, zipMember{docxDocPart, []byte(doc)}), testOOXMLLimits)
		assert.Error(t, err, doc)
		assert.Nil(t, content, doc)
	}
}

// Only the document part fails the container. Any other part that cannot be
// read is skipped and reported as incomplete; the rest is returned.
func TestReadDOCXDamagedParts(t *testing.T) {
	doc := zipMember{docxDocPart, docxPara("password")}
	tests := []struct {
		name       string
		members    []zipMember
		want       [][]byte
		incomplete bool
		wantErr    bool
	}{
		{"empty header", []zipMember{doc, {"word/header1.xml", nil}}, [][]byte{[]byte("password")}, true, false},
		{"empty footer", []zipMember{doc, {"word/footer1.xml", nil}}, [][]byte{[]byte("password")}, true, false},
		{"undefined entity in comments", []zipMember{doc, {"word/comments.xml", docxPara("a&nbsp;b")}}, [][]byte{[]byte("password")}, true, false},
		{"broken relationships part", []zipMember{doc, {docxRelsPart, []byte(`<Relationships><`)}}, [][]byte{[]byte("password")}, true, false},
		{"later parts still read", []zipMember{doc, {"word/header1.xml", nil}, {"word/footer1.xml", docxPara("footer")}},
			[][]byte{[]byte("password"), []byte("footer")}, true, false},
		{"broken document part", []zipMember{{docxDocPart, []byte(`<w:document><w:body><w:p><`)}, {"word/header1.xml", docxPara("header")}}, nil, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := buildDOCX(t, tt.members...)
			content, truncated, incomplete, err := ReadDOCX(bytes.NewReader(data), int64(len(data)), testOOXMLLimits)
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
	data := buildDOCX(t, zipMember{docxDocPart, docxPara("password")}, zipMember{"word/header1.xml", docxPara("header")})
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

	content, truncated, incomplete, err := ReadDOCX(failAtReader{bytes.NewReader(data), hdrOff}, int64(len(data)), testOOXMLLimits)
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
			members := []zipMember{{docxDocPart, []byte(tt.doc)}}
			if tt.rels != "" {
				members = append(members, zipMember{docxRelsPart, []byte(tt.rels)})
			}
			data := buildDOCX(t, members...)
			zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			assert.NoError(t, err)

			content, truncated, _, err := readDOCXZip(zr, ArchiveLimits{MaxMemberSize: tt.textCap})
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
	data := buildDOCX(t, zipMember{docxDocPart, []byte(doc)})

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
	doc := zipMember{docxDocPart, []byte(docxBody(`<w:p><w:r><w:t>password</w:t></w:r></w:p>`))}
	path := buildMemberZip(t, map[string][]byte{"dup.docx": buildDOCX(t, doc, doc)})

	nfi := InitArchiveIterator(context.Background(), path, "members.zip",
		ArchiveLimits{MaxMemberSize: 10 * 1024 * 1024, MaxTotalMemory: 100 * 1024 * 1024, MaxMemberCount: 1000}, nil)
	assert.False(t, nfi.HasFilesToUnpack(), "the member must not be yielded")
	skips := nfi.SkipMessages()
	if assert.Len(t, skips, 1) {
		assert.Equal(t, "Skipped content scan of archive member: container could not be parsed.", skips[0].Content)
	}
}
