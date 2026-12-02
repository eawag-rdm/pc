package checks

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/testkit"
)

// TestMain hands over to the PDF worker loop when the binary was re-executed as a worker:
// extraction runs in a subprocess started from this test binary, which must not run the suite again.
func TestMain(m *testing.M) {
	parsers.HandlePDFWorkerSentinel()
	os.Exit(m.Run())
}

func writePDFFixture(t *testing.T, data []byte) model.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "doc.pdf")
	testkit.WriteFile(t, path, data)
	return model.File{Path: path, Name: "doc.pdf"}
}

// TestTopLevelPDFReportsLikeTextFile: a top-level PDF is reported like a text
// file with the same text - one finding per rule, each keyword quoted once, no
// page cited - however many pages the keywords are spread over.
func TestTopLevelPDFReportsLikeTextFile(t *testing.T) {
	text := findingsOf(t, "notes.txt", []byte("a Password here\nnothing\nPASSWORD again\nroot and password\n"))
	if len(text) != 1 {
		t.Fatalf("the text file: want one finding, got %q", text)
	}
	got := findingsOf(t, "notes.pdf", testkit.PDF("a Password here", "nothing", "PASSWORD again", "root and password"))
	if !slices.Equal(got, text) {
		t.Errorf("findings %q, want the text file's %q", got, text)
	}
}

func TestKeywordDetectedInPDF(t *testing.T) {
	file := writePDFFixture(t, testkit.PDF("clean first page", "the password lives here"))
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("keyword on page 2 must be found, got %v", msgs)
	}

	// Negative control.
	for _, m := range runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"zzz-not-present"}), ScopeFile, file) {
		if m.Kind == model.Finding {
			t.Errorf("no finding expected for absent keyword, got %v", m)
		}
	}
}

func TestPDFOverPageCountSkippedWhole(t *testing.T) {
	// Over the ceiling the whole document is skipped: the keyword on page 1
	// must NOT be reported either, and the ack must say so.
	file := writePDFFixture(t, testkit.PDF("password on page one", "page two", "page three"))
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFPages = 2

	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)
	foundKeyword, foundSkip := false, false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			foundKeyword = true
		}
		if m.Kind != model.Finding && strings.Contains(m.Content, "more pages than maxPDFPages") {
			foundSkip = true
			if m.Transient {
				t.Errorf("a page-count skip is deterministic and must stay cacheable, got %+v", m)
			}
		}
	}
	if foundKeyword {
		t.Errorf("no page may be scanned in an over-length PDF, got %v", msgs)
	}
	if !foundSkip {
		t.Errorf("expected page-count skip acknowledgement, got %v", msgs)
	}

	// At the ceiling the document scans normally.
	cfg.General.MaxPDFPages = 3
	found := false
	for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file) {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Error("a PDF exactly at the page ceiling must be scanned")
	}
}

func TestPDFOverSizeLimitSkipped(t *testing.T) {
	data := testkit.PDF("password inside a big pdf")
	file := writePDFFixture(t, data)
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFFileSize = int64(len(data)) - 1

	foundKeyword, foundSkip := false, false
	for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file) {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			foundKeyword = true
		}
		if m.Kind != model.Finding && strings.Contains(m.Content, "larger than maxPDFFileSize") {
			foundSkip = true
		}
	}
	if foundKeyword {
		t.Error("an over-size PDF must not be scanned")
	}
	if !foundSkip {
		t.Error("expected size skip acknowledgement")
	}
}

func TestPDFJunkPrefixStillParsed(t *testing.T) {
	// PDFium accepts the magic anywhere in the first 1024 bytes; a junk
	// prefix must not evade scanning.
	data := append([]byte("JUNKJUNK"), testkit.PDF("hidden password here")...)
	file := writePDFFixture(t, data)
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("junk-prefixed PDF must still be scanned, got %v", msgs)
	}
}

func TestMisnamedTextPDFFallsBack(t *testing.T) {
	// No PDF magic at all: the generic text flow must keep scanning it.
	file := writePDFFixture(t, []byte("plain text with a password inside\n"))
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("text file misnamed .pdf must still be keyword-scanned, got %v", msgs)
	}
}

// packageArchive writes members as package.<format> ("zip", "tar" or
// "tar.gz") and returns it as the archive the walk is handed.
func packageArchive(t *testing.T, format string, members ...testkit.Member) model.File {
	t.Helper()
	name := "package." + format
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), name), testkit.Archive(t, format, members...))
	return model.File{Path: path, Name: name, IsArchive: true}
}

func TestKeywordDetectedInArchivedPDF(t *testing.T) {
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			archive := packageArchive(t, format,
				testkit.Member{"docs/secret.pdf", string(testkit.PDF("clean cover page", "the password lives here"))},
				testkit.Member{"decoy.txt", "nothing to see here\n"},
			)
			msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, archive)
			found := false
			for _, m := range msgs {
				if m.Kind != model.Finding {
					continue
				}
				src, ok := m.Source.(model.File)
				if !ok {
					continue
				}
				if src.Name == "docs/secret.pdf" && strings.Contains(strings.ToLower(m.Content), "password") {
					found = true
					if src.ArchiveName == "" {
						t.Errorf("PDF finding must be attributed to the archive, got %+v", src)
					}
				}
			}
			if !found {
				t.Errorf("[%s] keyword in archived PDF must be detected, got %v", format, msgs)
			}

			none := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"zzz-not-present"}), ScopeArchiveMember, archive)
			for _, m := range none {
				if m.Kind == model.Finding {
					t.Errorf("[%s] no finding expected for absent keyword, got %v", format, m)
				}
			}
		})
	}
}

func TestArchivedPDFOverPageCountSkippedWhole(t *testing.T) {
	archive := packageArchive(t, "zip",
		testkit.Member{"long.pdf", string(testkit.PDF("password on page one", "page two"))},
	)
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFPages = 1

	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive)
	foundKeyword, foundSkip := false, false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(strings.ToLower(m.Content), "password") {
			foundKeyword = true
		}
		if m.Kind != model.Finding && strings.Contains(m.Content, "more pages than maxPDFPages") {
			foundSkip = true
		}
	}
	if foundKeyword {
		t.Errorf("no page may be scanned in an over-length PDF member, got %v", msgs)
	}
	if !foundSkip {
		t.Errorf("expected member page-count skip ack, got %v", msgs)
	}
}

func TestArchivedPDFOverSizeLimitSkipped(t *testing.T) {
	pdf := testkit.PDF("password in a big member")
	archive := packageArchive(t, "zip",
		testkit.Member{"big.pdf", string(pdf)},
		testkit.Member{"keep.txt", "still scanned\n"},
	)
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFFileSize = int64(len(pdf)) - 1

	foundKeyword, foundSkip := false, false
	for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive) {
		if m.Kind == model.Finding && strings.Contains(strings.ToLower(m.Content), "password") {
			foundKeyword = true
		}
		if m.Kind != model.Finding && strings.Contains(m.Content, "larger than maxPDFFileSize") {
			foundSkip = true
		}
	}
	if foundKeyword {
		t.Error("an over-size PDF member must not be scanned")
	}
	if !foundSkip {
		t.Error("expected member size skip acknowledgement")
	}
}

func TestArchivedMisnamedTextPDFStillScanned(t *testing.T) {
	archive := packageArchive(t, "zip",
		testkit.Member{"notes.pdf", "plain text with a password inside\n"},
	)
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, archive)
	found := false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(strings.ToLower(m.Content), "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("text member misnamed .pdf must still be keyword-scanned, got %v", msgs)
	}
}

func TestArchivedMalformedPDFEmitsMemberAck(t *testing.T) {
	junk := append([]byte("%PDF-1.4\n"), bytes.Repeat([]byte{0x13, 0x00, 0x42}, 2048)...)
	archive := packageArchive(t, "zip",
		testkit.Member{"broken.pdf", string(junk)},
		testkit.Member{"decoy.txt", "nothing to see here\n"},
	)
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, archive)
	found := false
	for _, m := range msgs {
		if m.Kind != model.Finding && strings.Contains(m.Content, "the PDF could not be read") {
			found = true
		}
	}
	if !found {
		t.Errorf("malformed PDF member must produce a parse skip ack, got %v", msgs)
	}
}

func TestPDFMagicWindowBoundary(t *testing.T) {
	// PDFium accepts the magic at offsets up to 1024 and rejects 1025, so the
	// routing window must be exactly 1028 bytes: narrower would be a prepend-
	// evasion hole, wider would send the engine files it cannot read.
	for _, tc := range []struct {
		offset     int
		viaPDFPath bool
	}{{1024, true}, {1025, false}} {
		t.Run(fmt.Sprintf("offset%d", tc.offset), func(t *testing.T) {
			data := append(bytes.Repeat([]byte{' '}, tc.offset), testkit.PDF("hidden password here")...)
			file := writePDFFixture(t, data)
			msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"endstream"}), ScopeFile, file)
			raw := false
			for _, m := range msgs {
				if m.Kind == model.Finding && strings.Contains(m.Content, "endstream") {
					raw = true
				}
			}
			if raw == tc.viaPDFPath {
				t.Errorf("magic at offset %d: extracted via PDF path=%v, want %v (msgs %v)", tc.offset, !raw, tc.viaPDFPath, msgs)
			}
		})
	}
}

func TestImageOnlyPDFEmitsSkipAck(t *testing.T) {
	// No extractable text: must not read as "scanned and clean".
	file := writePDFFixture(t, testkit.PDF("", ""))
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Kind != model.Finding && strings.Contains(m.Content, "the PDF has no text") {
			found = true
		}
	}
	if !found {
		t.Errorf("image-only PDF must be acknowledged, got %v", msgs)
	}
}

func TestUnreadablePDFEmitsSkipAck(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0 does not block root")
	}
	file := writePDFFixture(t, testkit.PDF("some text"))
	if err := os.Chmod(file.Path, 0); err != nil {
		t.Fatal(err)
	}
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Kind != model.Finding && m.Transient && strings.Contains(m.Content, "could not be read") {
			found = true
		}
	}
	if !found {
		t.Errorf("unreadable PDF must produce a transient read skip ack, got %v", msgs)
	}
}

func TestMalformedPDFEmitsSkipAck(t *testing.T) {
	junk := append([]byte("%PDF-1.4\n"), bytes.Repeat([]byte{0x13, 0x00, 0x42}, 2048)...)
	file := writePDFFixture(t, junk)
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Kind != model.Finding && strings.Contains(m.Content, "the PDF could not be read") {
			found = true
		}
	}
	if !found {
		t.Errorf("malformed PDF must produce a parse skip ack, got %v", msgs)
	}
}

func TestCancelledScanOfPDFReportsNothing(t *testing.T) {
	file := writePDFFixture(t, testkit.PDF("the password lives here"))
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile)

	found := false
	for _, m := range def.RunFile(context.Background(), file, ScopeFile, batch, rules) {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Fatal("control: a live scan must find the keyword in the PDF")
	}

	// The same file for a request that dies mid-scan: the first Err() call is
	// the gate before the whole-document read, the second readPDF's own pre-
	// pool gate, the third the one it makes holding a worker.
	ctx := &errAfter{Context: context.Background(), limit: 2}
	for _, m := range def.RunFile(ctx, file, ScopeFile, batch, rules) {
		t.Errorf("a cancelled scan must report nothing, got %+v", m)
	}
}

func TestCancelledScanOfPDFStopsBeforeTheSizeAck(t *testing.T) {
	// The gate before the whole-document read is silent, so it shows only where
	// a LATER gate would have spoken: under a size limit below the fixture, a
	// scan that gets past it acknowledges "larger than maxPDFFileSize".
	data := testkit.PDF("the password lives here")
	file := writePDFFixture(t, data)
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFFileSize = int64(len(data)) - 1
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", cfg, ScopeFile)

	found := false
	for _, m := range def.RunFile(context.Background(), file, ScopeFile, batch, rules) {
		if m.Kind != model.Finding && strings.Contains(m.Content, "larger than maxPDFFileSize") {
			found = true
		}
	}
	if !found {
		t.Fatal("control: a live scan must acknowledge the over-size PDF")
	}

	ctx := &errAfter{Context: context.Background(), limit: 0}
	for _, m := range def.RunFile(ctx, file, ScopeFile, batch, rules) {
		t.Errorf("a cancelled scan must not reach the size gate, got %+v", m)
	}
}

// keywordConfig builds a config that scans for the given literal keywords.
func keywordConfig(keywords []string) config.Config {
	return config.Config{
		General: &config.GeneralConfig{
			MaxFileSize:           1 << 30,
			MaxUnpackedSize:       100 * 1024 * 1024,
			MaxArchiveMemberCount: 1000,
		},
		Rules: []config.RuleSpec{{
			Name: "IsFreeOfKeywords", Check: "IsFreeOfKeywords", Enabled: true,
			Params: []map[string]interface{}{
				{"keywords": keywords, "info": "Sensitive data found:"},
			},
		}},
	}
}

// The fixtures carry known text: test.xlsx extracts "row1 column2 \nrow2 \n",
// test.docx extracts "PAGE 1" plus a table.

func TestKeywordDetectedInTopLevelOOXML(t *testing.T) {
	tests := []struct {
		fixture string
		keyword string
	}{
		{"../testdata/test.xlsx", "column2"},
		{"../testdata/test.docx", "page"}, // matches "PAGE 1" case-insensitively
	}
	for _, tt := range tests {
		t.Run(filepath.Base(tt.fixture), func(t *testing.T) {
			cfg := keywordConfig([]string{tt.keyword})
			file := model.File{Path: tt.fixture, Name: filepath.Base(tt.fixture)}
			msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)
			found := false
			for _, m := range msgs {
				if m.Kind == model.Finding && strings.Contains(strings.ToLower(m.Content), tt.keyword) {
					found = true
				}
			}
			if !found {
				t.Errorf("keyword %q must be detected in %s, got %v", tt.keyword, tt.fixture, msgs)
			}

			// Negative control: an absent keyword yields no findings.
			none := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"zzz-not-present"}), ScopeFile, file)
			for _, m := range none {
				if m.Kind == model.Finding {
					t.Errorf("no finding expected for absent keyword, got %v", m)
				}
			}
		})
	}
}

// buildArchiveWithOOXML packs both fixtures plus a decoy into zip/tar/tar.gz.
func buildArchiveWithOOXML(t *testing.T, format string) model.File {
	t.Helper()
	xlsxData, err := os.ReadFile("../testdata/test.xlsx")
	if err != nil {
		t.Fatal(err)
	}
	docxData, err := os.ReadFile("../testdata/test.docx")
	if err != nil {
		t.Fatal(err)
	}
	return packageArchive(t, format,
		testkit.Member{"report.xlsx", string(xlsxData)},
		testkit.Member{"notes.docx", string(docxData)},
		testkit.Member{"decoy.txt", "nothing to see here\n"},
	)
}

func TestKeywordDetectedInArchivedOOXML(t *testing.T) {
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			archive := buildArchiveWithOOXML(t, format)

			// One keyword per container format, both must be found.
			cfg := keywordConfig([]string{"column2", "page"})
			msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive)

			foundXLSX, foundDOCX := false, false
			for _, m := range msgs {
				if m.Kind != model.Finding {
					continue
				}
				src, ok := m.Source.(model.File)
				if !ok {
					continue
				}
				lower := strings.ToLower(m.Content)
				if src.Name == "report.xlsx" && strings.Contains(lower, "column2") {
					foundXLSX = true
					if src.ArchiveName == "" {
						t.Errorf("xlsx finding must be attributed to the archive, got %+v", src)
					}
				}
				if src.Name == "notes.docx" && strings.Contains(lower, "page") {
					foundDOCX = true
				}
			}
			if !foundXLSX {
				t.Errorf("[%s] keyword in archived xlsx must be detected, got %v", format, msgs)
			}
			if !foundDOCX {
				t.Errorf("[%s] keyword in archived docx must be detected, got %v", format, msgs)
			}

			// Negative control: absent keyword yields no findings at all.
			none := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"zzz-not-present"}), ScopeArchiveMember, archive)
			for _, m := range none {
				if m.Kind == model.Finding {
					t.Errorf("[%s] no finding expected for absent keyword, got %v", format, m)
				}
			}
		})
	}
}

const xlsxNS = `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`

// partialXLSX has a row the library cannot parse, beside a readable one.
func partialXLSX(t *testing.T) []byte {
	return testkit.Zip(t,
		testkit.Member{"xl/workbook.xml", `<workbook ` + xlsxNS + ` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S" r:id="rId1"/></sheets></workbook>`},
		testkit.Member{"xl/_rels/workbook.xml.rels", `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>`},
		testkit.Member{"xl/styles.xml", `<styleSheet ` + xlsxNS + `/>`},
		testkit.Member{"xl/sharedStrings.xml", `<sst><si><t>password</t></si></sst>`},
		testkit.Member{"xl/worksheets/sheet1.xml", `<worksheet ` + xlsxNS + `><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row><row r="2"><c r="A2" t="s"><v>99</v></c></row></sheetData></worksheet>`},
	)
}

func TestTopLevelXLSXRowErrorAck(t *testing.T) {
	// Row 2 of partialXLSX indexes past the shared strings, so the library drops it.
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "partial.xlsx"), partialXLSX(t))

	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, model.File{Path: path, Name: "partial.xlsx"})
	const ack = "Content scan incomplete: some parts of the workbook could not be read; the rest was scanned."
	acks, found := 0, false
	for _, m := range msgs {
		if m.Kind != model.Finding && m.Content == ack {
			acks++
		}
		if m.Kind == model.Finding && strings.Contains(strings.ToLower(m.Content), "password") {
			found = true
		}
	}
	if acks != 1 || !found {
		t.Errorf("want one incomplete ack and the keyword finding, got %+v", msgs)
	}
}

// findingsOf runs IsFreeOfKeywords for password and root on one file written
// under name, and returns the findings' texts.
func findingsOf(t *testing.T, name string, data []byte) []string {
	t.Helper()
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), name), data)
	var out []string
	for _, m := range runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password", "root"}), ScopeFile, model.File{Path: path, Name: name}) {
		if m.Kind == model.Finding {
			out = append(out, m.Content)
		}
	}
	return out
}

// TestTopLevelOOXMLReportsLikeTextFile pins that a top-level docx or xlsx is reported like
// a text file with the same text: one finding per rule, each keyword quoted once.
func TestTopLevelOOXMLReportsLikeTextFile(t *testing.T) {
	text := findingsOf(t, "notes.txt", []byte("a Password here\nnothing\nPASSWORD again\nroot and password\n"))
	if len(text) != 1 {
		t.Fatalf("the text file: want one finding, got %q", text)
	}

	docx := testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("a Password here", "nothing", "PASSWORD again", "root and password")})
	xlsx := testkit.Zip(t,
		testkit.Member{"xl/workbook.xml", `<workbook ` + xlsxNS + ` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="A" r:id="rId1"/><sheet name="B" r:id="rId2"/></sheets></workbook>`},
		testkit.Member{"xl/_rels/workbook.xml.rels", `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>`},
		testkit.Member{"xl/styles.xml", `<styleSheet ` + xlsxNS + `/>`},
		testkit.Member{"xl/sharedStrings.xml", `<sst><si><t>a Password here</t></si><si><t>PASSWORD again</t></si><si><t>root and password</t></si></sst>`},
		testkit.Member{"xl/worksheets/sheet1.xml", `<worksheet ` + xlsxNS + `><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>`},
		testkit.Member{"xl/worksheets/sheet2.xml", `<worksheet ` + xlsxNS + `><sheetData><row r="1"><c r="A1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="s"><v>2</v></c></row></sheetData></worksheet>`},
	)
	for name, data := range map[string][]byte{"notes.docx": docx, "notes.xlsx": xlsx} {
		got := findingsOf(t, name, data)
		if !slices.Equal(got, text) {
			t.Errorf("%s: findings %q, want the text file's %q", name, got, text)
		}
	}
}
