package readers

import (
	"archive/zip"
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// BenchmarkReadDOCX parses a realistic document: 2,000 formatted paragraphs
// of two or three runs, one 20x5 table, and 20 relationships, half of them
// external hyperlinks.
func BenchmarkReadDOCX(b *testing.B) {
	var body strings.Builder
	words := "The sampling campaign covered twelve sites along the river, collected in spring and autumn. "
	for i := range 2000 {
		body.WriteString(`<w:p><w:pPr><w:pStyle w:val="Normal"/><w:spacing w:after="120"/></w:pPr>`)
		for r := range 2 + i%2 {
			fmt.Fprintf(&body, `<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">%s%d.%d </w:t></w:r>`, words, i, r)
		}
		body.WriteString(`</w:p>`)
		if i == 1000 {
			body.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="0" w:type="auto"/></w:tblPr>`)
			for row := range 20 {
				body.WriteString(`<w:tr>`)
				for col := range 5 {
					fmt.Fprintf(&body, `<w:tc><w:tcPr><w:tcW w:w="1870" w:type="dxa"/></w:tcPr><w:p><w:r><w:t>cell %d/%d</w:t></w:r></w:p></w:tc>`, row, col)
				}
				body.WriteString(`</w:tr>`)
			}
			body.WriteString(`</w:tbl>`)
		}
	}
	var rels strings.Builder
	rels.WriteString(`<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	for i := range 20 {
		if i%2 == 0 {
			fmt.Fprintf(&rels, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://data.example.org/dataset/%d" TargetMode="External"/>`, i, i)
		} else {
			fmt.Fprintf(&rels, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image%d.png"/>`, i, i)
		}
	}
	rels.WriteString(`</Relationships>`)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, part := range []struct{ name, data string }{
		{"word/document.xml", `<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` + body.String() + `</w:body></w:document>`},
		{"word/_rels/document.xml.rels", rels.String()},
	} {
		w, err := zw.Create(part.name)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := w.Write([]byte(part.data)); err != nil {
			b.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		b.Fatal(err)
	}
	data := buf.Bytes()
	limits := ArchiveLimits{MaxMemberSize: 100 * 1024 * 1024, MaxTotalMemory: 1024 * 1024 * 1024}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		content, _, _, err := ReadDOCX(bytes.NewReader(data), int64(len(data)), limits)
		if err != nil || len(content) == 0 {
			b.Fatalf("content %d, err %v", len(content), err)
		}
	}
}
