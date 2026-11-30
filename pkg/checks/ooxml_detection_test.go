package checks

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/internal/testkit"
	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// keywordConfig builds a config that scans for the given literal keywords.
func keywordConfig(keywords []string) config.Config {
	return config.Config{
		General: &config.GeneralConfig{
			MaxContentScanFileSize: 1024 * 1024 * 1024,
			MaxArchiveFileSize:     10 * 1024 * 1024,
			MaxTotalArchiveMemory:  100 * 1024 * 1024,
			MaxArchiveMemberCount:  1000,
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
		{"../../testdata/test.xlsx", "column2"},
		{"../../testdata/test.docx", "page"}, // matches "PAGE 1" case-insensitively
	}
	for _, tt := range tests {
		t.Run(filepath.Base(tt.fixture), func(t *testing.T) {
			cfg := keywordConfig([]string{tt.keyword})
			file := structs.File{Path: tt.fixture, Name: filepath.Base(tt.fixture)}
			msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)
			found := false
			for _, m := range msgs {
				if !m.Skipped && strings.Contains(strings.ToLower(m.Content), tt.keyword) {
					found = true
				}
			}
			if !found {
				t.Errorf("keyword %q must be detected in %s, got %v", tt.keyword, tt.fixture, msgs)
			}

			// Negative control: an absent keyword yields no findings.
			none := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"zzz-not-present"}), ScopeFile, file)
			for _, m := range none {
				if !m.Skipped {
					t.Errorf("no finding expected for absent keyword, got %v", m)
				}
			}
		})
	}
}

// buildArchiveWithOOXML packs both fixtures plus a decoy into zip/tar/tar.gz.
func buildArchiveWithOOXML(t *testing.T, format string) structs.File {
	t.Helper()
	xlsxData, err := os.ReadFile("../../testdata/test.xlsx")
	if err != nil {
		t.Fatal(err)
	}
	docxData, err := os.ReadFile("../../testdata/test.docx")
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
				if m.Skipped {
					continue
				}
				src, ok := m.Source.(structs.File)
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
				if !m.Skipped {
					t.Errorf("[%s] no finding expected for absent keyword, got %v", format, m)
				}
			}
		})
	}
}

func TestTopLevelXLSXRowErrorAck(t *testing.T) {
	// Row 2 of partialXLSX indexes past the shared strings, so the library drops it.
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "partial.xlsx"), partialXLSX(t))

	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, structs.File{Path: path, Name: "partial.xlsx"})
	const ack = "Content scan of file incomplete: parts of the workbook could not be read; scanned the rest."
	acks, found := 0, false
	for _, m := range msgs {
		if m.Skipped && m.Content == ack {
			acks++
		}
		if !m.Skipped && strings.Contains(strings.ToLower(m.Content), "password") {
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
	for _, m := range runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password", "root"}), ScopeFile, structs.File{Path: path, Name: name}) {
		if !m.Skipped {
			out = append(out, m.Content)
		}
	}
	return out
}

// TestTopLevelOOXMLReportsLikeTextFile: a top-level docx or xlsx is reported
// like a text file with the same text - one finding per rule, each keyword
// quoted once, no block cited - however many paragraphs or sheets the keywords
// are spread over.
func TestTopLevelOOXMLReportsLikeTextFile(t *testing.T) {
	text := findingsOf(t, "notes.txt", []byte("a Password here\nnothing\nPASSWORD again\nroot and password\n"))
	if len(text) != 1 {
		t.Fatalf("the text file: want one finding, got %q", text)
	}

	docx := testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("a Password here", "nothing", "PASSWORD again", "root and password")})
	xlsx := testkit.Zip(t,
		testkit.Member{"xl/workbook.xml", `<workbook ` + ackXLSXNS + ` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="A" r:id="rId1"/><sheet name="B" r:id="rId2"/></sheets></workbook>`},
		testkit.Member{"xl/_rels/workbook.xml.rels", `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>`},
		testkit.Member{"xl/styles.xml", `<styleSheet ` + ackXLSXNS + `/>`},
		testkit.Member{"xl/sharedStrings.xml", `<sst><si><t>a Password here</t></si><si><t>PASSWORD again</t></si><si><t>root and password</t></si></sst>`},
		testkit.Member{"xl/worksheets/sheet1.xml", `<worksheet ` + ackXLSXNS + `><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>`},
		testkit.Member{"xl/worksheets/sheet2.xml", `<worksheet ` + ackXLSXNS + `><sheetData><row r="1"><c r="A1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="s"><v>2</v></c></row></sheetData></worksheet>`},
	)
	for name, data := range map[string][]byte{"notes.docx": docx, "notes.xlsx": xlsx} {
		got := findingsOf(t, name, data)
		if !slices.Equal(got, text) {
			t.Errorf("%s: findings %q, want the text file's %q", name, got, text)
		}
	}
}
