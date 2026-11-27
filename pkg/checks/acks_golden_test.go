package checks

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/readers"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// ackGoldenPath is the one table of expected acknowledgement sentences, shared
// with the readers tests (pkg/readers/acks_golden_test.go, which documents the
// format). Ids starting "archive-" or "member-" are the archive iterator's:
// the readers tests check the skip it records for each against ackSkipsPath,
// and this test words every skip there and checks the sentence here. Some are
// also produced end to end, through the checks that hand them on.
const (
	ackGoldenPath = "../../testdata/acks.golden"
	ackSkipsPath  = "../../testdata/acks_skips.golden"
)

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

// loadAckSkips reads ackSkipsPath into the skips it holds, by id.
func loadAckSkips(t *testing.T) map[string]readers.Skip {
	t.Helper()
	raw, err := os.ReadFile(ackSkipsPath)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]readers.SkipKind{}
	for _, k := range allSkipKinds() {
		kinds[k.String()] = k
	}
	levels := map[string]readers.SkipLevel{}
	for _, l := range skipLevels {
		levels[l.String()] = l
	}
	out := map[string]readers.Skip{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 7 {
			t.Fatalf("malformed typed skip %q", line)
		}
		kind, kok := kinds[cols[1]]
		level, lok := levels[cols[2]]
		if !kok || !lok {
			t.Fatalf("unknown kind or level in typed skip %q", line)
		}
		if cols[4] == "fixture" {
			cols[4] = "0" // worded by no member kind; the readers tests check it
		}
		var n [3]int64
		for i, c := range cols[4:] {
			if n[i], err = strconv.ParseInt(c, 10, 64); err != nil {
				t.Fatalf("typed skip %q: %v", line, err)
			}
		}
		out[cols[0]] = readers.Skip{Kind: kind, Level: level, Member: cols[3], Size: n[0], Limit: n[1], Limit2: n[2]}
	}
	return out
}

var skipLevels = []readers.SkipLevel{readers.SkipFile, readers.SkipArchive, readers.SkipMember}

// allSkipKinds is every named kind, up to the first number without a name:
// the readers tests make sure no kind lacks one.
func allSkipKinds() []readers.SkipKind {
	var out []readers.SkipKind
	for k := readers.SkipKind(1); !strings.HasPrefix(k.String(), "SkipKind("); k++ {
		out = append(out, k)
	}
	return out
}

// extractAcks runs the top-level extraction both content checks share and
// words what it could not read.
func extractAcks(t *testing.T, file structs.File, limits readers.ArchiveLimits) ackRun {
	t.Helper()
	_, skips, ok := extractFileText(context.Background(), file, limits)
	if !ok {
		t.Fatalf("%s was not taken as a container", file.Name)
	}
	return ackRun{msgs: acks(contentScan, file, skips), file: file}
}

// typedAcks words one skip no fixture here reaches, about file.
func typedAcks(file structs.File, s readers.Skip) ackRun {
	return ackRun{msgs: acks(contentScan, file, []readers.Skip{s}), file: file}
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

// ctxScanner is a secretScanner whose run blocks until its context is done.
type ctxScanner struct{}

func (ctxScanner) Scan(ctx context.Context, _ []string) ([]secretFinding, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// secretsAcks runs the secrets check over files. Its scanner fails with
// scanErr, or finds nothing when scanErr is nil.
func secretsAcks(t *testing.T, files []structs.File, maxFileSize, maxContentScan int64, scanErr error) ackRun {
	t.Helper()
	attrs := secretAttrs{binary: "unused", timeoutSeconds: 5, maxProcs: 1, maxFileSize: maxFileSize}
	batch := &Batch{limits: ackLimits, maxContentScan: maxContentScan, run: testRun(t, newSpool())}
	msgs := isFreeOfSecrets(context.Background(), structs.Repository{Files: files}, failingScanner{scanErr}, attrs, batch, nil)
	return ackRun{msgs: msgs}
}

// secretsAcksUnwritable runs the secrets check over files with a temp dir
// that exists for the run but takes no write.
func secretsAcksUnwritable(t *testing.T, files []structs.File) ackRun {
	t.Helper()
	in := scanInput{run: testRun(t, &spool{dir: filepath.Join(t.TempDir(), "missing")})}
	attrs := secretAttrs{timeoutSeconds: 5, maxProcs: 1}
	msgs := runSecretsScan(context.Background(), &in, structs.Repository{Files: files}, failingScanner{}, attrs, ackLimits, 1<<30, nil)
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
	// No fixture fails the PDF engine, times out or crashes a worker from
	// this package: the skips the extraction records for them are worded here.
	"file-pdf-engine": func(t *testing.T) ackRun {
		return typedAcks(structs.File{Path: "/data/doc.pdf", Name: "doc.pdf"}, readers.Skip{Kind: readers.SkipPDFEngine, Transient: true})
	},
	"file-pdf-timeout": func(t *testing.T) ackRun {
		return typedAcks(structs.File{Path: "/data/doc.pdf", Name: "doc.pdf"}, readers.Skip{Kind: readers.SkipPDFTimeout})
	},
	"file-pdf-crashed": func(t *testing.T) ackRun {
		return typedAcks(structs.File{Path: "/data/doc.pdf", Name: "doc.pdf"}, readers.Skip{Kind: readers.SkipPDFCrashed})
	},
	// The library refuses a 7z header when the archive is opened, so no member
	// open reaches this kind; it is worded all the same.
	"member-7z-header": func(t *testing.T) ackRun {
		return typedAcks(structs.File{Path: "/data/a.7z", Name: "a.7z"}, readers.Skip{Kind: readers.Skip7zHeader, Level: readers.SkipMember, Member: "a.txt", Size: 10})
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
	// A member without a name, end to end: on the archive itself, so no
	// member name repeats the archive's.
	"member-nameless": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.zip", zipBytes(t, zipMember{"a.txt", "text\n"}, zipMember{"", "nameless\n"}))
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
	"secrets-oversize": func(t *testing.T) ackRun {
		file := writeAckFile(t, "big.txt", bytes.Repeat([]byte("x"), 2000))
		return secretsAcks(t, []structs.File{file}, 0, 1000, nil)
	},
	"secrets-oversize-rule": func(t *testing.T) ackRun {
		file := writeAckFile(t, "big.txt", bytes.Repeat([]byte("x"), 2000))
		return secretsAcks(t, []structs.File{file}, 500, 1000, nil)
	},
	"secrets-temp-dir": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.zip", zipBytes(t, zipMember{"a.txt", "text\n"}))
		t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
		return secretsAcks(t, []structs.File{file}, 0, 1<<30, nil)
	},
	"secrets-temp-write": func(t *testing.T) ackRun {
		file := writeAckFile(t, "notes.docx", zipBytes(t, zipMember{"word/document.xml", docxXML("token")}))
		return secretsAcksUnwritable(t, []structs.File{file})
	},
	"secrets-did-not-run": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.txt", []byte("text\n"))
		return secretsAcks(t, []structs.File{file}, 0, 1<<30, errors.New("scanner exited with status 2"))
	},
	"secrets-timed-out": func(t *testing.T) ackRun {
		// timeoutSeconds is whole seconds, at least 1: this row takes a second.
		file := writeAckFile(t, "a.txt", []byte("text\n"))
		attrs := secretAttrs{binary: "unused", timeoutSeconds: 1, maxProcs: 1}
		batch := &Batch{limits: ackLimits, maxContentScan: 1 << 30, run: testRun(t, newSpool())}
		return ackRun{msgs: isFreeOfSecrets(context.Background(), structs.Repository{Files: []structs.File{file}}, ctxScanner{}, attrs, batch, nil)}
	},
	// What the readers could not read, as the secrets check words it.
	"secrets-file-ooxml-unparsable": func(t *testing.T) ackRun {
		file := writeAckFile(t, "odd.xlsx", zipBytes(t, zipMember{"not-an-xlsx.txt", "hello"}))
		return ackRun{msgs: skipsOnly(secretsAcks(t, []structs.File{file}, 0, 1<<30, nil).msgs), file: file}
	},
	"secrets-member-size": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.zip", zipBytes(t, zipMember{"dir/big.txt", strings.Repeat("x", 1500)}))
		return ackRun{msgs: skipsOnly(secretsAcks(t, []structs.File{file}, 0, 1<<30, nil).msgs), file: file}
	},
	"secrets-file-unreadable": func(t *testing.T) ackRun {
		file := structs.File{Path: filepath.Join(t.TempDir(), "gone.txt"), Name: "gone.txt", Size: 5}
		run := secretsAcks(t, []structs.File{file}, 0, 1<<30, nil)
		run.file = file
		return run
	},
	"secrets-file-unreadable-cached": func(t *testing.T) ackRun {
		// A path through a regular file fails the same way on every retry.
		parent := writeAckFile(t, "a.txt", []byte("text\n"))
		file := structs.File{Path: filepath.Join(parent.Path, "inner.txt"), Name: "inner.txt", Size: 5}
		run := secretsAcks(t, []structs.File{file}, 0, 1<<30, nil)
		run.file = file
		return run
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
		if src, ok := m.Source.(structs.File); !ok || src != run.file {
			t.Errorf("source %#v, want the archive itself %#v", m.Source, run.file)
		}
	case strings.HasPrefix(want.subject, "member:"):
		// A member points back to the archive by its display name, as the
		// member a finding is reported on does.
		src, ok := m.Source.(structs.File)
		name := strings.TrimPrefix(want.subject, "member:")
		if !ok || src.Path != run.file.Path || src.Name != name || src.RelPath != name || src.ArchiveName != run.file.GetDisplayName() {
			t.Errorf("source %#v, want member %q of %q", m.Source, name, run.file.GetDisplayName())
		}
	default:
		t.Fatalf("unknown subject %q", want.subject)
	}
}

// TestCheckAcksMatchGolden pins every acknowledgement the checks build, and
// some of the iterator's as the checks hand them on, sentence by sentence, to
// the shared golden table.
func TestCheckAcksMatchGolden(t *testing.T) {
	golden := loadAckGolden(t)
	typed := loadAckSkips(t)
	iterator := map[string]func(t *testing.T) ackRun{}
	for id, s := range typed {
		iterator[id] = func(t *testing.T) ackRun {
			s.Transient = golden[id].transient
			// A display name apart from the Name, as a CKAN resource has.
			return typedAcks(structs.File{Path: "/data/a.zip", Name: "a.zip", DisplayName: "Survey archive", Size: 42}, s)
		}
	}
	for id := range golden {
		if checkAckProducers[id] == nil && iterator[id] == nil {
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
	run("iterator", iterator)
}

// TestAckTextWordsEveryKind: every kind has a sentence of its own at every
// level, so a kind added without one does not fall through to the generic one.
func TestAckTextWordsEveryKind(t *testing.T) {
	kinds := allSkipKinds()
	if len(kinds) == 0 {
		t.Fatal("no kinds")
	}
	for _, l := range skipLevels {
		fallback := ackText(contentScan, readers.Skip{Level: l})
		for _, k := range kinds {
			if got := ackText(contentScan, readers.Skip{Kind: k, Level: l}); got == fallback {
				t.Errorf("%v at %v has no sentence of its own", k, l)
			}
		}
	}
}

// TestAcksNameTheArchiveAsFindingsDo pins, end to end through the keyword
// check, that an archive's acknowledgements name it as its findings do: the
// archive-level one on the archive File itself - display name and size as the
// collector gave them - and a member's under the archive's display name, the
// one its finding's member carries.
func TestAcksNameTheArchiveAsFindingsDo(t *testing.T) {
	path := writeAckFile(t, "a.zip", zipBytes(t,
		zipMember{"found.txt", "password = x\n"},
		zipMember{"dir/big.txt", strings.Repeat("x", 1500)},
	)).Path
	// As the CKAN collector lists a resource: a display name apart from the
	// file name, and the size the portal reports.
	archive := structs.File{Path: path, Name: "a.zip", RelPath: "a.zip", DisplayName: "Survey archive", Size: 4242, IsArchive: true}
	cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0, 0).Rules}
	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive)

	var finding, ack structs.File
	for _, m := range msgs {
		src, _ := m.Source.(structs.File)
		if m.Skipped {
			ack = src
		} else {
			finding = src
		}
	}
	if finding.ArchiveName != "Survey archive" || ack.ArchiveName != finding.ArchiveName || ack.Name != "dir/big.txt" {
		t.Errorf("the member acknowledgement points back as %q, the finding as %q; want both %q", ack.ArchiveName, finding.ArchiveName, "Survey archive")
	}

	got := acks(contentScan, archive, []readers.Skip{{Kind: readers.SkipCorrupt, Level: readers.SkipArchive}})
	if len(got) != 1 || got[0].Source != structs.Source(archive) {
		t.Errorf("the archive acknowledgement must be on the archive File itself, got %+v", got)
	}
}
