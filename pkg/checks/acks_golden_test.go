package checks

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/readers"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// ackGoldenPath is the one table of expected acknowledgement sentences, shared
// with the readers tests (pkg/readers/acks_golden_test.go, which documents the
// format). Ids starting "archive-" or "member-" are the archive iterator's;
// the readers tests produce every one of them, and the ones produced here too
// show the checks hand them on unchanged.
const ackGoldenPath = "../../testdata/acks.golden"

type ackGolden struct {
	subject   string
	transient bool
	content   string
}

func loadAckGolden(t *testing.T) map[string]ackGolden {
	t.Helper()
	f, err := os.Open(ackGoldenPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]ackGolden{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 4 || (cols[2] != "transient" && cols[2] != "cached") {
			t.Fatalf("malformed golden line %q", line)
		}
		if _, dup := out[cols[0]]; dup {
			t.Fatalf("duplicate golden id %q", cols[0])
		}
		out[cols[0]] = ackGolden{subject: cols[1], transient: cols[2] == "transient", content: cols[3]}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// ackRun is what one producer hands back: the acknowledgements, and the file
// the check or extractor was handed.
type ackRun struct {
	msgs []structs.Message
	file structs.File
}

// skipsOnly keeps the acknowledgements of a check's output.
func skipsOnly(msgs []structs.Message) []structs.Message {
	var out []structs.Message
	for _, m := range msgs {
		if m.Skipped {
			out = append(out, m)
		}
	}
	return out
}

// ackLimits are distinct small numbers, so every limit a sentence names shows
// which field it came from.
var ackLimits = readers.ArchiveLimits{
	MaxMemberSize:  1000,
	MaxTotalMemory: 3000,
	MaxMemberCount: 7,
	MaxPDFPages:    5,
	MaxPDFFileSize: 64 * 1024,
}

// ackGeneral is ackLimits as a [general] section, for the producers that run a
// whole check.
func ackGeneral() *config.GeneralConfig {
	return &config.GeneralConfig{
		MaxContentScanFileSize: 1 << 30,
		MaxArchiveFileSize:     ackLimits.MaxMemberSize,
		MaxTotalArchiveMemory:  ackLimits.MaxTotalMemory,
		MaxArchiveMemberCount:  ackLimits.MaxMemberCount,
		MaxPDFPages:            ackLimits.MaxPDFPages,
		MaxPDFFileSize:         ackLimits.MaxPDFFileSize,
	}
}

func writeAckFile(t *testing.T, name string, data []byte) structs.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return structs.ToFile(path, name, -1, "")
}

// zipBytes is a zip of the given members, in order.
func zipBytes(t *testing.T, members ...zipMember) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		w, err := zw.Create(m.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(m.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// extractAcks runs the top-level extraction both content checks share.
func extractAcks(t *testing.T, file structs.File, limits readers.ArchiveLimits) ackRun {
	t.Helper()
	_, notes, ok := extractFileText(context.Background(), file, limits)
	if !ok {
		t.Fatalf("%s was not taken as a container", file.Name)
	}
	return ackRun{msgs: notes, file: file}
}

// encryptedTestPDF is a minimal PDF under the standard security handler whose
// keys no empty password opens, so PDFium refuses it as password-protected.
func encryptedTestPDF() []byte {
	enc := "trailer << /Encrypt << /Filter /Standard /V 1 /R 2 /O <" + strings.Repeat("ab", 32) + "> /U <" + strings.Repeat("cd", 32) +
		"> /P -4 >> /ID [<" + strings.Repeat("00", 16) + "> <" + strings.Repeat("00", 16) + ">] "
	return bytes.Replace(buildTestPDF("secret"), []byte("trailer << "), []byte(enc), 1)
}

const ackXLSXNS = `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`

// partialXLSX has a row the library cannot parse, beside a readable one.
func partialXLSX(t *testing.T) []byte {
	return zipBytes(t,
		zipMember{"xl/workbook.xml", `<workbook ` + ackXLSXNS + ` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S" r:id="rId1"/></sheets></workbook>`},
		zipMember{"xl/_rels/workbook.xml.rels", `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>`},
		zipMember{"xl/styles.xml", `<styleSheet ` + ackXLSXNS + `/>`},
		zipMember{"xl/sharedStrings.xml", `<sst><si><t>password</t></si></sst>`},
		zipMember{"xl/worksheets/sheet1.xml", `<worksheet ` + ackXLSXNS + `><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row><row r="2"><c r="A2" t="s"><v>99</v></c></row></sheetData></worksheet>`},
	)
}

// failingScanner is a secretScanner whose run fails.
type failingScanner struct{ err error }

func (s failingScanner) Scan(context.Context, []string) ([]secretFinding, error) { return nil, s.err }

// secretsAcks runs the secrets check over files. Its scanner fails with
// scanErr, or finds nothing when scanErr is nil.
func secretsAcks(t *testing.T, files []structs.File, maxFileSize, maxContentScan int64, scanErr error) ackRun {
	t.Helper()
	attrs := leakAttrs{binary: "unused", timeoutSeconds: 5, maxProcs: 1, maxFileSize: maxFileSize}
	msgs := isFreeOfSecrets(context.Background(), structs.Repository{Files: files}, failingScanner{scanErr}, attrs, ackLimits, maxContentScan, nil)
	return ackRun{msgs: msgs}
}

// checkAckProducers produce each acknowledgement the checks build, and some of
// the archive iterator's as the checks hand them on. Every producer yields
// exactly one acknowledgement.
var checkAckProducers = map[string]func(t *testing.T) ackRun{
	// Top-level containers (extractFileText, shared by both content checks).
	"file-unreadable": func(t *testing.T) ackRun {
		return extractAcks(t, structs.File{Path: filepath.Join(t.TempDir(), "gone.pdf"), Name: "gone.pdf"}, ackLimits)
	},
	"file-unreadable-cached": func(t *testing.T) ackRun {
		// A directory fails the read the same way on every retry.
		path := filepath.Join(t.TempDir(), "dir.pdf")
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		return extractAcks(t, structs.File{Path: path, Name: "dir.pdf"}, ackLimits)
	},
	"file-ooxml-declared": func(t *testing.T) ackRun {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.CreateRaw(&zip.FileHeader{Name: "xl/worksheets/sheet1.xml", Method: zip.Deflate, UncompressedSize64: 1 << 40, CompressedSize64: 8})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte{0x07, 0xff, 0xff, 0xff, 0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return extractAcks(t, writeAckFile(t, "bomb.xlsx", buf.Bytes()), ackLimits)
	},
	"file-ooxml-unparsable": func(t *testing.T) ackRun {
		return extractAcks(t, writeAckFile(t, "odd.xlsx", zipBytes(t, zipMember{"not-an-xlsx.txt", "hello"})), ackLimits)
	},
	"file-ooxml-incomplete-workbook": func(t *testing.T) ackRun {
		return extractAcks(t, writeAckFile(t, "partial.xlsx", partialXLSX(t)), ackLimits)
	},
	"file-ooxml-incomplete-document": func(t *testing.T) ackRun {
		docx := zipBytes(t, zipMember{"word/document.xml", docxXML("password")}, zipMember{"word/header1.xml", ""})
		return extractAcks(t, writeAckFile(t, "notes.docx", docx), ackLimits)
	},
	"file-ooxml-truncated": func(t *testing.T) ackRun {
		// Each part fits the member limit; their text together does not.
		text := docxXML(strings.Repeat("words ", 100))
		docx := zipBytes(t, zipMember{"word/document.xml", text}, zipMember{"word/header1.xml", text}, zipMember{"word/footer1.xml", text})
		return extractAcks(t, writeAckFile(t, "long.docx", docx), ackLimits)
	},
	"file-pdf-too-large": func(t *testing.T) ackRun {
		limits := ackLimits
		limits.MaxPDFFileSize = 100
		return extractAcks(t, writeAckFile(t, "big.pdf", buildTestPDF("text")), limits)
	},
	"file-pdf-pages": func(t *testing.T) ackRun {
		limits := ackLimits
		limits.MaxPDFPages = 1
		return extractAcks(t, writeAckFile(t, "two.pdf", buildTestPDF("one", "two")), limits)
	},
	"file-pdf-password": func(t *testing.T) ackRun {
		return extractAcks(t, writeAckFile(t, "locked.pdf", encryptedTestPDF()), ackLimits)
	},
	"file-pdf-unparsable": func(t *testing.T) ackRun {
		return extractAcks(t, writeAckFile(t, "bad.pdf", []byte("%PDF-1.4\nthis is not a pdf body\n")), ackLimits)
	},
	"file-pdf-no-text": func(t *testing.T) ackRun {
		return extractAcks(t, writeAckFile(t, "scan.pdf", buildTestPDF("", "")), ackLimits)
	},
	"file-pdf-truncated": func(t *testing.T) ackRun {
		limits := ackLimits
		limits.MaxMemberSize = 10
		return extractAcks(t, writeAckFile(t, "long.pdf", buildTestPDF("a text longer than ten bytes")), limits)
	},

	// The keyword check's own acknowledgements.
	"keyword-oversize-file": func(t *testing.T) ackRun {
		file := writeAckFile(t, "big.txt", bytes.Repeat([]byte("x"), 2000))
		cfg := newKeywordConfig(1000, 1000, 3000)
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)), file: file}
	},
	"keyword-oversize-archive": func(t *testing.T) ackRun {
		// The size gate runs before the archive is opened.
		file := writeAckFile(t, "big.zip", bytes.Repeat([]byte("x"), 2000))
		cfg := newKeywordConfig(1000, 1000, 3000)
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, file)), file: file}
	},
	"keyword-binary": func(t *testing.T) ackRun {
		file := writeAckFile(t, "blob.bin", []byte{0, 1, 2, 3, 0xff, 0xfe, 0, 0})
		cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0, 0).Rules}
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)), file: file}
	},
	"keyword-file-unreadable": func(t *testing.T) ackRun {
		file := structs.File{Path: filepath.Join(t.TempDir(), "gone.txt"), Name: "gone.txt"}
		cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0, 0).Rules}
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)), file: file}
	},
	"keyword-archive-unreadable": func(t *testing.T) ackRun {
		file := structs.File{Path: filepath.Join(t.TempDir(), "gone.zip"), Name: "gone.zip", IsArchive: true}
		cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0, 0).Rules}
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, file)), file: file}
	},
	// An iterator acknowledgement as the keyword check hands it on.
	"member-size": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.zip", zipBytes(t, zipMember{"dir/big.txt", strings.Repeat("x", 1500)}))
		cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0, 0).Rules}
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, file)), file: file}
	},
	"archive-member-count": func(t *testing.T) ackRun {
		var members []zipMember
		for _, n := range []string{"1", "2", "3", "4", "5", "6", "7", "8"} {
			members = append(members, zipMember{n + ".txt", "text " + n + "\n"})
		}
		file := writeAckFile(t, "many.zip", zipBytes(t, members...))
		cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0, 0).Rules}
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, file)), file: file}
	},

	// The secrets check's own acknowledgements.
	"leak-oversize": func(t *testing.T) ackRun {
		file := writeAckFile(t, "big.txt", bytes.Repeat([]byte("x"), 2000))
		return secretsAcks(t, []structs.File{file}, 0, 1000, nil)
	},
	"leak-oversize-rule": func(t *testing.T) ackRun {
		file := writeAckFile(t, "big.txt", bytes.Repeat([]byte("x"), 2000))
		return secretsAcks(t, []structs.File{file}, 500, 1000, nil)
	},
	"leak-temp-dir": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.zip", zipBytes(t, zipMember{"a.txt", "text\n"}))
		t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
		return secretsAcks(t, []structs.File{file}, 0, 1<<30, nil)
	},
	"leak-did-not-run": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.txt", []byte("text\n"))
		return secretsAcks(t, []structs.File{file}, 0, 1<<30, errors.New("scanner exited with status 2"))
	},
	"leak-temp-copy": func(t *testing.T) ackRun {
		file := writeAckFile(t, "notes.docx", zipBytes(t, zipMember{"word/document.xml", docxXML("token")}))
		// A temp dir that does not exist makes the write of the copy fail.
		in := scanInput{dir: filepath.Join(t.TempDir(), "missing")}
		msgs, _ := stageFile(context.Background(), &in, file, ackLimits)
		return ackRun{msgs: msgs, file: file}
	},
	"readme-unreadable": func(t *testing.T) ackRun {
		readmePath := filepath.Join(t.TempDir(), "readme.md")
		if err := os.Mkdir(readmePath, 0o755); err != nil {
			t.Fatal(err)
		}
		readme := structs.File{Name: "readme.md", Path: readmePath}
		repository := structs.Repository{Files: []structs.File{readme, {Name: "file1.txt"}}}
		return ackRun{msgs: runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), repository), file: readme}
	},
}

// secretsHandOn produces, through the secrets check, acknowledgements whose
// golden ids belong to the extractor and the iterator: the check hands them on
// as it got them.
var secretsHandOn = map[string]func(t *testing.T) ackRun{
	"file-ooxml-unparsable": func(t *testing.T) ackRun {
		file := writeAckFile(t, "odd.xlsx", zipBytes(t, zipMember{"not-an-xlsx.txt", "hello"}))
		return ackRun{msgs: skipsOnly(secretsAcks(t, []structs.File{file}, 0, 1<<30, nil).msgs), file: file}
	},
	"member-size": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.zip", zipBytes(t, zipMember{"dir/big.txt", strings.Repeat("x", 1500)}))
		return ackRun{msgs: skipsOnly(secretsAcks(t, []structs.File{file}, 0, 1<<30, nil).msgs), file: file}
	},
}

func assertAckMatches(t *testing.T, want ackGolden, run ackRun) {
	t.Helper()
	if len(run.msgs) != 1 {
		t.Fatalf("want exactly one acknowledgement, got %+v", run.msgs)
	}
	m := run.msgs[0]
	if !m.Skipped {
		t.Errorf("not marked Skipped: %+v", m)
	}
	if m.Content != want.content {
		t.Errorf("content\n got %q\nwant %q", m.Content, want.content)
	}
	if m.Transient != want.transient {
		t.Errorf("Transient = %v, want %v", m.Transient, want.transient)
	}
	switch {
	case want.subject == "repository":
		if _, ok := m.Source.(structs.Repository); !ok {
			t.Errorf("source %#v, want the repository", m.Source)
		}
	case want.subject == "file":
		if src, ok := m.Source.(structs.File); !ok || src != run.file {
			t.Errorf("source %#v, want the file itself %#v", m.Source, run.file)
		}
	case want.subject == "archive":
		src, ok := m.Source.(structs.File)
		if !ok || src.Path != run.file.Path || src.Name != run.file.Name || src.DisplayName != run.file.Name || src.ArchiveName != "" {
			t.Errorf("source %#v, want the archive %q itself", m.Source, run.file.Name)
		}
	case strings.HasPrefix(want.subject, "member:"):
		src, ok := m.Source.(structs.File)
		name := strings.TrimPrefix(want.subject, "member:")
		if !ok || src.Path != run.file.Path || src.Name != name || src.RelPath != name || src.ArchiveName != run.file.Name {
			t.Errorf("source %#v, want member %q of %q", m.Source, name, run.file.Name)
		}
	default:
		t.Fatalf("unknown subject %q", want.subject)
	}
}

// ackUnpinned are golden sentences no test reaches yet: no fixture fails the
// PDF engine, times out or crashes a worker from this package, and the 7z
// library refuses a header too large when the archive is opened, before any
// member is (member-7z-header). The lines hold the sentences as the code
// builds them today.
var ackUnpinned = map[string]bool{
	"file-pdf-crashed": true,
	"file-pdf-engine":  true,
	"file-pdf-timeout": true,
	"member-7z-header": true,
}

// TestCheckAcksMatchGolden pins every acknowledgement the checks build, and
// some of the iterator's as the checks hand them on, sentence by sentence, to
// the shared golden table.
func TestCheckAcksMatchGolden(t *testing.T) {
	golden := loadAckGolden(t)
	for id := range golden {
		if strings.HasPrefix(id, "archive-") || strings.HasPrefix(id, "member-") {
			continue // the readers tests produce these
		}
		if checkAckProducers[id] == nil && !ackUnpinned[id] {
			t.Errorf("golden id %q has no producer", id)
		}
	}
	run := func(set string, producers map[string]func(t *testing.T) ackRun) {
		for id, produce := range producers {
			if produce == nil {
				continue
			}
			t.Run(set+"/"+id, func(t *testing.T) {
				want, ok := golden[id]
				if !ok {
					t.Fatalf("no golden line for %q", id)
				}
				assertAckMatches(t, want, produce(t))
			})
		}
	}
	run("checks", checkAckProducers)
	run("secrets", secretsHandOn)
}
