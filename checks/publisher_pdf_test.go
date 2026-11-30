package checks

import (
	"bytes"
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// testDOI is a made-up DOI under Elsevier's prefix.
const testDOI = "10.1016/j.test.2020.000001"

// paper is a synthetic PDF: head right after the header, tail right before
// %%EOF, and mid between two runs of gap filler bytes. The check parses
// nothing, so the bytes need not make a valid document.
func paper(head, mid, tail string, gap int) []byte {
	filler := bytes.Repeat([]byte("0 0 m\n"), gap/6+1)
	return slices.Concat([]byte("%PDF-1.7\n"+head), filler, []byte(mid), filler, []byte(tail+"\n%%EOF\n"))
}

// xmp is an XMP packet holding props.
func xmp(props string) string {
	return `<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF>` +
		`<rdf:Description rdf:about="">` + props + `</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>`
}

// docXMP is the document's own packet naming doi.
func docXMP(doi string, more ...string) string {
	return xmp(`<dc:format>application/pdf</dc:format><prism:doi>` + doi + `</prism:doi>` + strings.Join(more, ""))
}

// utf16 spells s as a UTF-16BE PDF string body, BOM first; octal writes every
// byte as an escape, the way some producers do.
func utf16(s string, octal bool) string {
	var b strings.Builder
	b.WriteString("\xfe\xff")
	if octal {
		b.Reset()
		b.WriteString(`\376\377`)
	}
	for _, c := range []byte(s) {
		if octal {
			b.WriteString(`\000` + string(c))
		} else {
			b.WriteString("\x00" + string(c))
		}
	}
	return b.String()
}

func publisherFinding(publisher, doi string) string {
	return "Looks like the publisher's version of an article (" + publisher + ", DOI " + doi +
		"). Check its licence before republishing; otherwise use the accepted manuscript or a DOI link."
}

func downloadFinding(publisher string) string {
	return "File name looks like a publisher's download (" + publisher +
		"). Check its licence before republishing; otherwise use the accepted manuscript or a DOI link."
}

// elsevierName is an Elsevier download name.
const elsevierName = "1-s2.0-S0043135420300336-main.pdf"

func publisherConfig() config.Config {
	return config.Config{Rules: []config.RuleSpec{{Name: "papers", Check: "IsNotPublisherPDF", Enabled: true}}}
}

// TestIsNotPublisherPDF pins what counts as the PDF's own metadata naming a
// listed publisher's DOI, and what does not.
func TestIsNotPublisherPDF(t *testing.T) {
	const far = 300 << 10 // a gap that puts mid out of both windows
	elsevier := publisherFinding("Elsevier", testDOI)
	figure := xmp(`<dc:format>image/tiff</dc:format><prism:doi>10.1038/s00000-020-00000-0</prism:doi>`)
	tests := []struct {
		name string
		file string // default paper.pdf
		data []byte
		want string // the finding, "" for none
	}{
		{name: "XMP at the start", data: paper(docXMP(testDOI), "", "", far), want: elsevier},
		{name: "XMP at the end", data: paper("", "", docXMP(testDOI), far), want: elsevier},
		{name: "XMP out of both windows", data: paper("", docXMP(testDOI), "", far)},
		{name: "small file read whole", data: paper("", docXMP(testDOI), "", 10), want: elsevier},
		{name: "packet cut by the head window, one in the tail", data: paper("<x:xmpmeta>", "", docXMP(testDOI), far), want: elsevier},
		{name: "name in capitals", file: "PAPER.PDF", data: paper(docXMP(testDOI), "", "", 10), want: elsevier},
		{name: "not named .pdf", file: "paper.txt", data: paper(docXMP(testDOI), "", "", 10)},
		{name: "download name alone", file: elsevierName, data: paper("", "", "", 10), want: downloadFinding("Elsevier")},
		{name: "download name and metadata give one finding", file: elsevierName, data: paper(docXMP(testDOI), "", "", 10), want: elsevier},
		{name: "a manuscript label does not clear a download name", file: elsevierName,
			data: paper(docXMP(testDOI, `<jav:journal_article_version>AM</jav:journal_article_version>`), "", "", 10), want: downloadFinding("Elsevier")},

		{name: "accepted manuscript", data: paper(docXMP(testDOI, `<jav:journal_article_version>AM</jav:journal_article_version>`), "", "", 10)},
		{name: "author's original as attribute", data: paper(docXMP(testDOI, `<rdf:Description jav:journal_article_version="AO"/>`), "", "", 10)},
		{name: "proof is the publisher's", data: paper(docXMP(testDOI, `<jav:journal_article_version>P</jav:journal_article_version>`), "", "", 10), want: elsevier},
		{name: "a label that only starts with AM", data: paper(docXMP(testDOI, `<jav:journal_article_version>AMx</jav:journal_article_version>`), "", "", 10), want: elsevier},
		{name: "a raw link's closing parenthesis", data: paper("/URI(https://crossmark.crossref.org/dialog/?doi="+testDOI+")/S/URI>>", "", "", 10), want: elsevier},
		{name: "manuscript label in the tail clears an Info DOI in the head",
			data: paper("<< /doi ("+testDOI+") >>", "", xmp(`<dc:format>application/pdf</dc:format><jav:journal_article_version>AM</jav:journal_article_version>`), far)},

		{name: "packet without a format", data: paper(xmp(`<prism:doi>`+testDOI+`</prism:doi>`), "", "", 10), want: elsevier},
		{name: "XMP outranks the Info dictionary", data: paper("<< /doi (10.1016/j.test.2020.000002) >>", "", docXMP(testDOI), far), want: elsevier},
		{name: "figure packet with a foreign DOI", data: paper(figure, "", "", 10)},
		{name: "figure packet before the document's", data: paper(figure+docXMP(testDOI), "", "", 10), want: elsevier},
		{name: "format as attribute", data: paper(xmp(`<rdf:Description dc:format="application/pdf" prism:doi="`+testDOI+`"/>`), "", "", 10), want: elsevier},
		{name: "DOI only in references and links",
			data: paper("<< /URI (https://doi.org/"+testDOI+") >> BT (10.1016/j.test.2020.000002) Tj ET", "", "", 10)},
		{name: "preprint prefix", data: paper(docXMP("10.1101/2020.01.01.000001"), "", "", 10)},
		{name: "ESSOAr preprint under Wiley's prefix", data: paper(docXMP("10.1002/essoar.10500001.1"), "", "", 10)},
		{name: "a version number is no prefix", data: paper(xmp(`<pdf:Producer>Tool 10.1016 build</pdf:Producer>`), "", "", 10)},
		{name: "empty suffix", data: paper(docXMP("10.1016/"), "", "", 10)},
		{name: "parentheses inside the DOI", data: paper(docXMP("10.1016/S0022-1694(00)00123-4"), "", "", 10),
			want: publisherFinding("Elsevier", "10.1016/S0022-1694(00)00123-4")},

		{name: "Crossmark link", data: paper("/URI (https://crossmark.crossref.org/dialog/?doi=10.1080/12345678.2019.0000001&domain=pdf)", "", "", 10),
			want: publisherFinding("Taylor & Francis", "10.1080/12345678.2019.0000001")},
		{name: "Crossmark link without slash, ending the string", data: paper("/URI (http://crossmark.crossref.org/dialog?doi=10.1080/12345678.2019.0000001)", "", "", 10),
			want: publisherFinding("Taylor & Francis", "10.1080/12345678.2019.0000001")},
		{name: "Crossmark link without a DOI query", data: paper("/URI (https://crossmark.crossref.org/dialog/10.1080/12345678.2019.0000001)", "", "", 10)},
		{name: "Crossmark link cut off by the end", data: []byte("%PDF-1.7\n/URI (https://crossmark.crossref.org/dialog/?doi=1")},

		{name: "Info /doi", data: paper("<< /doi("+testDOI+")/Title(x) >>", "", "", 10), want: elsevier},
		{name: "Info key that only starts like /doi", data: paper("<< /doiURL ("+testDOI+") >>", "", "", 10)},
		{name: "Wiley key", data: paper(`<< /WPS-ARTICLEDOI (10.1002/test.0001) /WPS-JOURNALDOI (10.1111/\(ISSN\)1234-5678) >>`, "", "", 10),
			want: publisherFinding("Wiley", "10.1002/test.0001")},
		{name: "Subject with escaped parentheses", data: paper(`/Subject (Test Journal, 10 \(2024\) e1. doi:10.1016/j.test.2024.e1)`, "", "", 10),
			want: publisherFinding("Elsevier", "10.1016/j.test.2024.e1")},
		{name: "Subject with an unbalanced escaped parenthesis", data: paper(`/Subject (Part 1\) doi:10.1016/j.test.2024.e1)`, "", "", 10),
			want: publisherFinding("Elsevier", "10.1016/j.test.2024.e1")},
		{name: "Subject ending in a prefix", data: paper(`/Subject (see 10.1016)`, "", "", 10)},
		{name: "Subject with nested parentheses", data: paper(`/Subject (A (nested) title, doi:10.1016/j.test.2024.e1)`, "", "", 10),
			want: publisherFinding("Elsevier", "10.1016/j.test.2024.e1")},
		{name: "Subject with an escaped newline after the DOI", data: paper(`/Subject (doi:10.1016/j.test.2024.e1\nmore)`, "", "", 10),
			want: publisherFinding("Elsevier", "10.1016/j.test.2024.e1")},
		{name: "Subject ending in a full stop", data: paper(`/Keywords (Journal. doi:10.1016/j.test.2024.e1.)`, "", "", 10),
			want: publisherFinding("Elsevier", "10.1016/j.test.2024.e1")},
		{name: "UTF-16 Subject", data: paper("/Subject ("+utf16("doi:10.1016/j.test.2024.e1", false)+")", "", "", 10),
			want: publisherFinding("Elsevier", "10.1016/j.test.2024.e1")},
		{name: "UTF-16 Subject in octal escapes", data: paper("/Subject ("+utf16("doi:10.1016/j.test.2024.e1", true)+")", "", "", 10),
			want: publisherFinding("Elsevier", "10.1016/j.test.2024.e1")},
		{name: "DOI past the Info string bound", data: paper("/Subject ("+strings.Repeat("x", maxInfoString)+" doi:"+testDOI+")", "", "", 10)},
		// The outer string's bound cuts the inner one's DOI after "10.1".
		{name: "Info key inside an unclosed string is the string's",
			data: paper("/doi (("+strings.Repeat("x", maxInfoString-len("(/doi(10.1")-1)+"/doi("+testDOI+")", "", "", 10)},
		{name: "a prefix inside a number", data: paper("/Subject (210.1016/j.test.2024.e1)", "", "", 10)},
		{name: "a prefix after a letter", data: paper(docXMP("x10.1016/j.test.2024.e1"), "", "", 10)},

		{name: "header after junk bytes", data: append([]byte("\x00\r\n"), paper(docXMP(testDOI), "", "", 10)...), want: elsevier},
		{name: "no header: a text file named .pdf", data: []byte("see https://crossmark.crossref.org/dialog/?doi=" + testDOI + "\n")},
		{name: "no header, with a download name", file: elsevierName, data: []byte(docXMP(testDOI)), want: downloadFinding("Elsevier")},
		{name: "header at offset 1024", data: append(bytes.Repeat([]byte(" "), 1024), paper(docXMP(testDOI), "", "", 10)...), want: elsevier},
		{name: "header at offset 1025", data: append(bytes.Repeat([]byte(" "), 1025), paper(docXMP(testDOI), "", "", 10)...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := tt.file
			if name == "" {
				name = "paper.pdf"
			}
			file := model.File{Path: testkit.WriteFile(t, filepath.Join(t.TempDir(), name), tt.data), Name: name}
			got := runRule(t, "IsNotPublisherPDF", publisherConfig(), ScopeFile, file)
			if tt.want == "" {
				if len(got) != 0 {
					t.Fatalf("got %v, want no finding", got)
				}
				return
			}
			if len(got) != 1 || got[0].Content != tt.want {
				t.Fatalf("got %v, want one finding %q", got, tt.want)
			}
			if src, _ := got[0].Source.(model.File); src != file || !slices.Equal(got[0].Rules, []string{"papers"}) {
				t.Errorf("finding is sourced at %v by %v, want %v by [papers]", got[0].Source, got[0].Rules, file)
			}
		})
	}
}

// TestIsNotPublisherPDFReadFailures pins that a file the check cannot read
// gives no finding but by its name: an unreadable one is logged, one that is
// no regular file is not read at all.
func TestIsNotPublisherPDFReadFailures(t *testing.T) {
	for _, tt := range []struct {
		name string
		path string
		file string // default paper.pdf
		want string // the finding, "" for none
		logs int
	}{
		{name: "missing", path: filepath.Join(t.TempDir(), "gone.pdf"), logs: 1},
		{name: "directory", path: t.TempDir(), logs: 0},
		{name: "missing, with a download name", path: filepath.Join(t.TempDir(), elsevierName), file: elsevierName,
			want: downloadFinding("Elsevier"), logs: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			def, rules, batch := bindTestRule(t, "IsNotPublisherPDF", publisherConfig(), ScopeFile)
			logger := &model.Logger{}
			batch.logger = logger
			name := tt.file
			if name == "" {
				name = "paper.pdf"
			}
			got := def.RunFile(context.Background(), model.File{Path: tt.path, Name: name}, ScopeFile, batch, rules)
			if tt.want == "" && len(got) != 0 || tt.want != "" && (len(got) != 1 || got[0].Content != tt.want) {
				t.Errorf("got %v, want %q", got, tt.want)
			}
			if logs := logger.Drain(); len(logs) != tt.logs {
				t.Errorf("got diagnostics %v, want %d", logs, tt.logs)
			}
		})
	}
}

// TestPublisherDownloadNames pins the download names that identify a
// publisher, and near misses that must not. The members sit in a container
// whose own bytes name a listed DOI: a member's Path is the container's, and
// reading it would report every member named .pdf.
func TestPublisherDownloadNames(t *testing.T) {
	container := model.File{Path: testkit.WriteFile(t, filepath.Join(t.TempDir(), "papers.zip"), paper(docXMP(testDOI), "", "", 10)), Name: "papers.zip"}
	for name, publisher := range map[string]string{
		elsevierName:                        "Elsevier",
		"papers/" + elsevierName:            "Elsevier",
		"1-S2.0-S004313542030033X-MAIN.PDF": "Elsevier",
		"s10661-020-08123-4.pdf":            "Springer Nature",
		"s41586-020-2649-2.pdf":             "Springer Nature",
		"S41598-020-58660-W.pdf":            "Springer Nature",
		"acs.est.9b01234.pdf":               "American Chemical Society",
		"acsomega.0c01234.pdf":              "American Chemical Society",
		"ACS.EST.9B01234.PDF":               "American Chemical Society",

		"paper.pdf":                                   "",
		"1-s2.0-S0043135420300336-mmc1.pdf":           "", // supplementary material
		"1-s2.0-S0043135420300336-main.txt":           "",
		"1-s2.0-S004313542030033-main.pdf":            "", // PII one short
		"1-s2.0-S00431354203003366-main.pdf":          "", // PII one long
		"1-s2x0-S0043135420300336-main.pdf":           "",
		"x1-s2.0-S0043135420300336-main.pdf":          "",
		"1-s2.0-S0043135420300336-main-v2.pdf":        "",
		"1-s2.0-S0043135420300336-main.pdf-notes.pdf": "",
		"xs10661-020-08123-4.pdf":                     "",
		"s10661-020-08123-4.pdf-notes.pdf":            "",
		"xacs.est.9b01234.pdf":                        "",
		"acs.est.9b01234.pdf-notes.pdf":               "",
		"s1066-020-08123-4.pdf":                       "",
		"s10661-120-08123-4.pdf":                      "",
		"s10661-020-081234-4.pdf":                     "",
		"s10661-020-08123-45.pdf":                     "",
		"s10661-020-08123.pdf":                        "",
		"acs.est.9b0123.pdf":                          "",
		"acs.est.9bb01234.pdf":                        "",
		"acs.9b01234.pdf":                             "",
		"es0517116.pdf":                               "",
		"fulltext.pdf":                                "",
		"10.1016_j.watres.2020.115498.pdf":            "",
		"Water Res - 2020 - Smith - A title.pdf":      "",
	} {
		t.Run(name, func(t *testing.T) {
			got := runRule(t, "IsNotPublisherPDF", publisherConfig(), ScopeArchiveFileList, model.NewMember(container, name, 1))
			if publisher == "" {
				if len(got) != 0 {
					t.Fatalf("got %v, want no finding", got)
				}
				return
			}
			if want := downloadFinding(publisher); len(got) != 1 || got[0].Content != want {
				t.Fatalf("got %v, want one finding %q", got, want)
			}
		})
	}
}

// TestPublisherDownloadNameAnywhere pins that a download name is reported the
// same at the top level and inside an archive.
func TestPublisherDownloadNameAnywhere(t *testing.T) {
	dir := t.TempDir()
	files := []model.File{
		{Path: testkit.WriteFile(t, filepath.Join(dir, elsevierName), []byte("%PDF-1.7\n")), Name: elsevierName},
		{Path: testkit.WriteZip(t, filepath.Join(dir, "papers.zip"), testkit.Member{"papers/" + elsevierName, "%PDF-1.7\n"}),
			Name: "papers.zip", IsArchive: true},
	}
	messages, _, _ := applyAllChecks(context.Background(), &model.Logger{}, compilePlan(t, publisherConfig()), files, nil)
	var found []model.Message
	for _, m := range messages {
		if slices.Equal(m.Rules, []string{"papers"}) {
			found = append(found, m)
		}
	}
	if len(found) != 2 {
		t.Fatalf("got %v, want one finding at the top level and one in the archive", found)
	}
	var archives []string
	for _, m := range found {
		if m.Content != downloadFinding("Elsevier") {
			t.Errorf("finding on %v is %q, want %q", m.Source, m.Content, downloadFinding("Elsevier"))
		}
		src, _ := m.Source.(model.File)
		archives = append(archives, src.ArchiveName)
	}
	if slices.Sort(archives); !slices.Equal(archives, []string{"", "papers.zip"}) {
		t.Errorf("findings are in archives %q, want one at the top level and one in papers.zip", archives)
	}
}

// TestIsNotPublisherPDFOptIn pins that the check runs only where a rule
// declares it, and that it takes no parameters.
func TestIsNotPublisherPDFOptIn(t *testing.T) {
	compile := func(rules ...config.RuleSpec) (*Plan, error) {
		cfg := config.Config{Rules: testkit.WithAnchors(rules, AnchoredChecks()), General: &config.GeneralConfig{}}
		return Compile(&cfg, NewRegistry())
	}
	planned := func(plan *Plan) bool {
		return slices.ContainsFunc(plan.scope(ScopeFile), func(e PlanEntry) bool { return e.Def.Name == "IsNotPublisherPDF" })
	}
	plan, err := compile()
	if err != nil {
		t.Fatal(err)
	}
	if planned(plan) {
		t.Error("IsNotPublisherPDF runs without a rule")
	}
	plan, err = compile(publisherConfig().Rules...)
	if err != nil {
		t.Fatal(err)
	}
	if !planned(plan) {
		t.Error("a declared IsNotPublisherPDF rule is not planned")
	}
	withParams := config.RuleSpec{Name: "papers", Check: "IsNotPublisherPDF", Enabled: true,
		Params: []map[string]interface{}{{"keywords": []string{"x"}}}}
	if _, err := compile(withParams); err == nil {
		t.Error("IsNotPublisherPDF accepts parameters")
	}
}

// BenchmarkIsNotPublisherPDF measures the check on a 20 MB paper, whose two
// windows it reads, on a file of another type, which it does not open, and on
// two windows of crafted Info keys.
func BenchmarkIsNotPublisherPDF(b *testing.B) {
	def, rules, batch := bindTestRule(b, "IsNotPublisherPDF", publisherConfig(), ScopeFile)
	dir := b.TempDir()
	data := paper("", "", docXMP(testDOI), 20<<20)
	for _, f := range []struct {
		name string
		data []byte
	}{{"paper.pdf", data}, {"data.csv", data}, {"crafted.pdf", craftedInfo()}} {
		file := model.File{Path: testkit.WriteFile(b, filepath.Join(dir, f.name), f.data), Name: f.name}
		b.Run(f.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				def.RunFile(context.Background(), file, ScopeFile, batch, rules)
			}
		})
	}
}

// craftedInfo is a PDF header and two windows of Info keys whose strings
// never close.
func craftedInfo() []byte {
	return append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte("/doi("), 2*pdfWindow/len("/doi("))...)
}

// TestPublisherDOICrafted pins that windows full of Info keys whose strings
// never close are decoded once, into one buffer.
func TestPublisherDOICrafted(t *testing.T) {
	ends := [][]byte{craftedInfo()}
	if allocs := testing.AllocsPerRun(5, func() { publisherDOI(ends) }); allocs != 0 {
		t.Errorf("got %v allocations, want none", allocs)
	}
}

// TestParseDOIBound pins the suffix bound that keeps a flood of crafted
// DOI-like bytes linear.
func TestParseDOIBound(t *testing.T) {
	doi := parseDOI([]byte("10.1016/" + strings.Repeat("x", 4*maxDOISuffix)))
	if want := len("10.1016/") + maxDOISuffix; len(doi) != want {
		t.Errorf("parsed %d bytes, want %d", len(doi), want)
	}
}

// TestPaperFixture guards the fixture itself: mid must sit out of both
// windows, or the window test proves nothing.
func TestPaperFixture(t *testing.T) {
	data := paper("", "MID", "", 300<<10)
	i := bytes.Index(data, []byte("MID"))
	if i < pdfWindow || len(data)-i < pdfWindow {
		t.Fatalf("mid at %d of %d is inside a window", i, len(data))
	}
}
