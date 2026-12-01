package checks

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/testkit"
)

// ackGoldenPath is the one table of expected acknowledgement sentences, shared
// with the parsers tests (parsers/acks_golden_test.go, which documents the
// format). Ids starting "archive-" or "member-" are the archive iterator's:
// the parsers tests check the skip it records for each against ackSkipsPath,
// and this test words every skip there and checks the sentence here. Some are
// also produced end to end, through the checks that hand them on.
const (
	ackGoldenPath = "../testdata/acks.golden"
	ackSkipsPath  = "../testdata/acks_skips.golden"
)

// ackRun is what one producer hands back: the acknowledgements, and the file
// the check or extractor was handed.
type ackRun struct {
	msgs []model.Message
	file model.File
}

// skipsOnly keeps the acknowledgements of a check's output.
func skipsOnly(msgs []model.Message) []model.Message {
	var out []model.Message
	for _, m := range msgs {
		if m.Skipped {
			out = append(out, m)
		}
	}
	return out
}

// ackLimits are distinct small numbers, so every limit a sentence names shows
// which field it came from.
var ackLimits = config.Limits{
	MaxFileSize:           1000,
	MaxUnpackedSize:       3000,
	MaxMemory:             120000, // containers: 10000 declared bytes
	MaxArchiveMemberCount: 7,
	MaxPDFPages:           5,
	MaxPDFFileSize:        64 * 1024,
}

// ackGeneral is ackLimits as a [general] section, for the producers that run a
// whole check.
func ackGeneral() *config.GeneralConfig {
	return &config.GeneralConfig{
		MaxFileSize:           ackLimits.MaxFileSize,
		MaxUnpackedSize:       ackLimits.MaxUnpackedSize,
		MaxMemory:             ackLimits.MaxMemory,
		MaxArchiveMemberCount: ackLimits.MaxArchiveMemberCount,
		MaxPDFPages:           ackLimits.MaxPDFPages,
		MaxPDFFileSize:        ackLimits.MaxPDFFileSize,
	}
}

func writeAckFile(t *testing.T, name string, data []byte) model.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	testkit.WriteFile(t, path, data)
	return model.ToFile(path, name, -1, "")
}

// loadAckSkips reads ackSkipsPath into the skips it holds, by id.
func loadAckSkips(t *testing.T) map[string]parsers.Skip {
	t.Helper()
	kinds := map[string]parsers.SkipKind{}
	for _, k := range allSkipKinds() {
		kinds[k.String()] = k
	}
	levels := map[string]parsers.SkipLevel{}
	for _, l := range skipLevels {
		levels[l.String()] = l
	}
	out := map[string]parsers.Skip{}
	for id, cols := range testkit.LoadTable(t, ackSkipsPath) {
		if len(cols) != 6 {
			t.Fatalf("malformed typed skip %q: %q", id, cols)
		}
		kind, kok := kinds[cols[0]]
		level, lok := levels[cols[1]]
		if !kok || !lok {
			t.Fatalf("unknown kind or level in typed skip %q: %q", id, cols)
		}
		if cols[3] == "fixture" {
			cols[3] = "0" // worded by no member kind; the parsers tests check it
		}
		var n [3]int64
		for i, c := range cols[3:] {
			var err error
			if n[i], err = strconv.ParseInt(c, 10, 64); err != nil {
				t.Fatalf("typed skip %q: %v", id, err)
			}
		}
		out[id] = parsers.Skip{Kind: kind, Level: level, Member: cols[2], Size: n[0], Limit: n[1], Limit2: n[2]}
	}
	return out
}

var skipLevels = []parsers.SkipLevel{parsers.SkipFile, parsers.SkipArchive, parsers.SkipMember}

// allSkipKinds is every named kind, up to the first number without a name:
// the parsers tests make sure no kind lacks one.
func allSkipKinds() []parsers.SkipKind {
	var out []parsers.SkipKind
	for k := parsers.SkipKind(1); !strings.HasPrefix(k.String(), "SkipKind("); k++ {
		out = append(out, k)
	}
	return out
}

// extractAcks runs the top-level extraction both content checks share and
// words what it could not read.
func extractAcks(t *testing.T, file model.File, limits config.Limits) ackRun {
	t.Helper()
	_, held, skips, ok := parsers.ExtractText(context.Background(), nil, file, limits, nil)
	held.Release()
	if !ok {
		t.Fatalf("%s was not taken as a container", file.Name)
	}
	return ackRun{msgs: acks(contentScan, file, skips), file: file}
}

// typedAcks words one skip no fixture here reaches, about file.
func typedAcks(file model.File, s parsers.Skip) ackRun {
	return ackRun{msgs: acks(contentScan, file, []parsers.Skip{s}), file: file}
}

const ackXLSXNS = `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`

// partialXLSX has a row the library cannot parse, beside a readable one.
func partialXLSX(t *testing.T) []byte {
	return ackXLSX(t, `<si><t>password</t></si>`, `<row r="1"><c r="A1" t="s"><v>0</v></c></row><row r="2"><c r="A2" t="s"><v>99</v></c></row>`)
}

// ackXLSX is a one-sheet workbook of the given shared strings and rows.
func ackXLSX(t *testing.T, sst, rows string) []byte {
	return testkit.Zip(t,
		testkit.Member{"xl/workbook.xml", `<workbook ` + ackXLSXNS + ` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S" r:id="rId1"/></sheets></workbook>`},
		testkit.Member{"xl/_rels/workbook.xml.rels", `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>`},
		testkit.Member{"xl/styles.xml", `<styleSheet ` + ackXLSXNS + `/>`},
		testkit.Member{"xl/sharedStrings.xml", `<sst>` + sst + `</sst>`},
		testkit.Member{"xl/worksheets/sheet1.xml", `<worksheet ` + ackXLSXNS + `><sheetData>` + rows + `</sheetData></worksheet>`},
	)
}

// longXLSX has one long shared string in many cells: its text outgrows its declared parts.
func longXLSX(t *testing.T) []byte {
	return ackXLSX(t, `<si><t>`+strings.Repeat("words ", 400)+`</t></si>`, strings.Repeat(`<row><c t="s"><v>0</v></c></row>`, 20))
}

// failingScanner is a secretScanner whose run fails.
type failingScanner struct{ err error }

func (s failingScanner) Scan(context.Context, string) ([]secretFinding, error) { return nil, s.err }

// ctxScanner is a secretScanner whose run blocks until its context is done.
type ctxScanner struct{}

func (ctxScanner) Scan(ctx context.Context, _ string) ([]secretFinding, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// secretsAcks runs the secrets check over files. Its scanner fails with
// scanErr, or finds nothing when scanErr is nil.
func secretsAcks(t *testing.T, files []model.File, ruleMax, maxFileSize int64, scanErr error) ackRun {
	t.Helper()
	attrs := &secretAttrs{binary: "unused", timeoutSeconds: 5, maxProcs: 1, maxFileSize: ruleMax, scanner: failingScanner{scanErr}}
	limits := ackLimits
	limits.MaxFileSize = maxFileSize
	batch := &Batch{limits: limits, run: testRun(t, newSpool(0, nil))}
	batch.run.addScan(attrs)
	msgs := isFreeOfSecrets(context.Background(), model.Repository{Files: files}, attrs, batch, nil)
	return ackRun{msgs: msgs}
}

// secretsAcksUnwritable runs the secrets check over files with a temp dir
// that exists for the run but takes no write.
func secretsAcksUnwritable(t *testing.T, files []model.File) ackRun {
	t.Helper()
	in := scanInput{run: testRun(t, &spool{dir: filepath.Join(t.TempDir(), "missing")})}
	attrs := &secretAttrs{timeoutSeconds: 5, maxProcs: 1, scanner: failingScanner{}}
	msgs := runScan(context.Background(), &in, model.Repository{Files: files}, attrs, ackLimits, nil)
	return ackRun{msgs: msgs}
}

// checkAckProducers produce each acknowledgement the checks build, and some of
// the archive iterator's as the checks hand them on. Every producer yields
// exactly one acknowledgement.
var checkAckProducers = map[string]func(t *testing.T) ackRun{
	// Top-level containers (parsers.ExtractText, shared by both content checks).
	"file-unreadable": func(t *testing.T) ackRun {
		return extractAcks(t, model.File{Path: filepath.Join(t.TempDir(), "gone.pdf"), Name: "gone.pdf"}, ackLimits)
	},
	"file-unreadable-cached": func(t *testing.T) ackRun {
		// A directory fails the read the same way on every retry.
		path := filepath.Join(t.TempDir(), "dir.pdf")
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		return extractAcks(t, model.File{Path: path, Name: "dir.pdf"}, ackLimits)
	},
	"file-ooxml-declared": func(t *testing.T) ackRun {
		return extractAcks(t, writeAckFile(t, "bomb.xlsx", testkit.DeclaredZip(t, "xl/worksheets/sheet1.xml", 1<<40)), ackLimits)
	},
	"file-ooxml-unparsable": func(t *testing.T) ackRun {
		return extractAcks(t, writeAckFile(t, "odd.xlsx", testkit.Zip(t, testkit.Member{"not-an-xlsx.txt", "hello"})), ackLimits)
	},
	"file-ooxml-incomplete-workbook": func(t *testing.T) ackRun {
		return extractAcks(t, writeAckFile(t, "partial.xlsx", partialXLSX(t)), ackLimits)
	},
	"file-ooxml-incomplete-document": func(t *testing.T) ackRun {
		docx := testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("password")}, testkit.Member{"word/header1.xml", ""})
		return extractAcks(t, writeAckFile(t, "notes.docx", docx), ackLimits)
	},
	"file-ooxml-truncated": func(t *testing.T) ackRun {
		return extractAcks(t, writeAckFile(t, "long.xlsx", longXLSX(t)), ackLimits)
	},
	"file-pdf-too-large": func(t *testing.T) ackRun {
		limits := ackLimits
		limits.MaxPDFFileSize = 100
		return extractAcks(t, writeAckFile(t, "big.pdf", testkit.PDF("text")), limits)
	},
	"file-pdf-pages": func(t *testing.T) ackRun {
		limits := ackLimits
		limits.MaxPDFPages = 1
		return extractAcks(t, writeAckFile(t, "two.pdf", testkit.PDF("one", "two")), limits)
	},
	"file-pool": func(t *testing.T) ackRun {
		return typedAcks(model.File{Path: "/data/doc.pdf", Name: "doc.pdf"}, parsers.Skip{Kind: parsers.SkipPool, Limit: 1000})
	},
	"file-pdf-unparsable": func(t *testing.T) ackRun {
		return extractAcks(t, writeAckFile(t, "bad.pdf", []byte("%PDF-1.4\nthis is not a pdf body\n")), ackLimits)
	},
	"file-pdf-no-text": func(t *testing.T) ackRun {
		return extractAcks(t, writeAckFile(t, "scan.pdf", testkit.PDF("", "")), ackLimits)
	},
	// No fixture fails the PDF engine, times out or crashes a worker from
	// this package: the skips the extraction records for them are worded here.
	"file-pdf-engine": func(t *testing.T) ackRun {
		return typedAcks(model.File{Path: "/data/doc.pdf", Name: "doc.pdf"}, parsers.Skip{Kind: parsers.SkipPDFEngine, Transient: true})
	},
	"file-pdf-timeout": func(t *testing.T) ackRun {
		return typedAcks(model.File{Path: "/data/doc.pdf", Name: "doc.pdf"}, parsers.Skip{Kind: parsers.SkipPDFTimeout})
	},
	"file-pdf-crashed": func(t *testing.T) ackRun {
		return typedAcks(model.File{Path: "/data/doc.pdf", Name: "doc.pdf"}, parsers.Skip{Kind: parsers.SkipPDFCrashed})
	},
	"file-pdf-truncated": func(t *testing.T) ackRun {
		limits := ackLimits
		limits.MaxPDFPages, limits.MaxPDFFileSize = 1, 1<<20
		text := strings.Repeat(strings.Repeat("\xd0", 20000)+") Tj (", 18) // em dashes: over 1 MiB of text
		return extractAcks(t, writeAckFile(t, "long.pdf", testkit.PDF(text)), limits)
	},

	// The keyword check's own acknowledgements.
	"keyword-oversize-file": func(t *testing.T) ackRun {
		file := writeAckFile(t, "big.txt", bytes.Repeat([]byte("x"), 2000))
		cfg := newKeywordConfig(1000, 3000)
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)), file: file}
	},
	"keyword-oversize-archive": func(t *testing.T) ackRun {
		// The size gate runs before the archive is opened.
		file := writeAckFile(t, "big.zip", bytes.Repeat([]byte("x"), 2000))
		cfg := newKeywordConfig(1000, 3000)
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, file)), file: file}
	},
	"keyword-binary": func(t *testing.T) ackRun {
		file := writeAckFile(t, "blob.bin", []byte{0, 1, 2, 3, 0xff, 0xfe, 0, 0})
		cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0).Rules}
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)), file: file}
	},
	"keyword-file-unreadable": func(t *testing.T) ackRun {
		file := model.File{Path: filepath.Join(t.TempDir(), "gone.txt"), Name: "gone.txt"}
		cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0).Rules}
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)), file: file}
	},
	"keyword-archive-unreadable": func(t *testing.T) ackRun {
		file := model.File{Path: filepath.Join(t.TempDir(), "gone.zip"), Name: "gone.zip", IsArchive: true}
		cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0).Rules}
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, file)), file: file}
	},
	// An iterator acknowledgement as the keyword check hands it on.
	"member-size": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.zip", testkit.Zip(t, testkit.Member{"dir/big.txt", strings.Repeat("x", 1500)}))
		cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0).Rules}
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, file)), file: file}
	},
	// A member without a name, end to end: on the archive itself, so no
	// member name repeats the archive's.
	"member-nameless": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.zip", testkit.Zip(t, testkit.Member{"a.txt", "text\n"}, testkit.Member{"", "nameless\n"}))
		cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0).Rules}
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, file)), file: file}
	},
	"archive-member-count": func(t *testing.T) ackRun {
		var members []testkit.Member
		for _, n := range []string{"1", "2", "3", "4", "5", "6", "7", "8"} {
			members = append(members, testkit.Member{n + ".txt", "text " + n + "\n"})
		}
		file := writeAckFile(t, "many.zip", testkit.Zip(t, members...))
		cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0).Rules}
		return ackRun{msgs: skipsOnly(runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, file)), file: file}
	},

	// The secrets check's own acknowledgements.
	"secrets-oversize": func(t *testing.T) ackRun {
		file := writeAckFile(t, "big.txt", bytes.Repeat([]byte("x"), 2000))
		return secretsAcks(t, []model.File{file}, 0, 1000, nil)
	},
	"secrets-oversize-rule": func(t *testing.T) ackRun {
		file := writeAckFile(t, "big.txt", bytes.Repeat([]byte("x"), 2000))
		return secretsAcks(t, []model.File{file}, 500, 1000, nil)
	},
	"secrets-temp-dir": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.zip", testkit.Zip(t, testkit.Member{"a.txt", "text\n"}))
		t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
		return secretsAcks(t, []model.File{file}, 0, 1<<30, nil)
	},
	"secrets-temp-write": func(t *testing.T) ackRun {
		file := writeAckFile(t, "notes.docx", testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("token")}))
		return secretsAcksUnwritable(t, []model.File{file})
	},
	"secrets-temp-link": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.txt", []byte("text\n"))
		setLinkers(t, failLink, hardLink)
		return secretsAcks(t, []model.File{file}, 0, 1<<30, nil)
	},
	"secrets-did-not-run": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.txt", []byte("text\n"))
		return secretsAcks(t, []model.File{file}, 0, 1<<30, errors.New("scanner exited with status 2"))
	},
	"secrets-timed-out": func(t *testing.T) ackRun {
		// timeoutSeconds is whole seconds, at least 1: this row takes a second.
		file := writeAckFile(t, "a.txt", []byte("text\n"))
		attrs := &secretAttrs{binary: "unused", timeoutSeconds: 1, maxProcs: 1, scanner: ctxScanner{}}
		batch := &Batch{limits: ackLimits, run: testRun(t, newSpool(0, nil))}
		batch.run.addScan(attrs)
		return ackRun{msgs: isFreeOfSecrets(context.Background(), model.Repository{Files: []model.File{file}}, attrs, batch, nil)}
	},
	// What the parsers could not read, as the secrets check words it.
	"secrets-file-ooxml-unparsable": func(t *testing.T) ackRun {
		file := writeAckFile(t, "odd.xlsx", testkit.Zip(t, testkit.Member{"not-an-xlsx.txt", "hello"}))
		return ackRun{msgs: skipsOnly(secretsAcks(t, []model.File{file}, 0, 1<<30, nil).msgs), file: file}
	},
	"secrets-member-size": func(t *testing.T) ackRun {
		file := writeAckFile(t, "a.zip", testkit.Zip(t, testkit.Member{"dir/big.txt", strings.Repeat("x", 1500)}))
		return ackRun{msgs: skipsOnly(secretsAcks(t, []model.File{file}, 0, 1000, nil).msgs), file: file}
	},
	"secrets-file-unreadable": func(t *testing.T) ackRun {
		file := model.File{Path: filepath.Join(t.TempDir(), "gone.txt"), Name: "gone.txt", Size: 5}
		run := secretsAcks(t, []model.File{file}, 0, 1<<30, nil)
		run.file = file
		return run
	},
	"secrets-file-unreadable-cached": func(t *testing.T) ackRun {
		// A path through a regular file fails the same way on every retry.
		parent := writeAckFile(t, "a.txt", []byte("text\n"))
		file := model.File{Path: filepath.Join(parent.Path, "inner.txt"), Name: "inner.txt", Size: 5}
		run := secretsAcks(t, []model.File{file}, 0, 1<<30, nil)
		run.file = file
		return run
	},
	"readme-unreadable": func(t *testing.T) ackRun {
		readmePath := filepath.Join(t.TempDir(), "readme.md")
		if err := os.Mkdir(readmePath, 0o755); err != nil {
			t.Fatal(err)
		}
		readme := model.File{Name: "readme.md", Path: readmePath}
		repository := model.Repository{Files: []model.File{readme, {Name: "file1.txt"}}}
		return ackRun{msgs: runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), repository), file: readme}
	},

	// The name checks' notes about an archive's member list.
	"names-member-count": nameAck("a.zip", func(f model.File) model.Message {
		return archiveWalkSkipMessage(f, parsers.SkipMemberCount, ackLimits)
	}),
	"names-member-count-tar-gz": nameAck("a.tar.gz", func(f model.File) model.Message {
		return archiveWalkSkipMessage(f, parsers.SkipMemberCount, ackLimits)
	}),
	"names-unpack-limit": nameAck("a.tar.gz", func(f model.File) model.Message {
		return archiveWalkSkipMessage(f, parsers.SkipUnpackLimit, ackLimits)
	}),
	"totals-zip":          nameAck("a.zip", func(f model.File) model.Message { return archiveTotalSkip(f, "zip", "maxSizeZip", 1000, true) }),
	"totals-zip-no-names": nameAck("a.zip", func(f model.File) model.Message { return archiveTotalSkip(f, "zip", "maxSizeZip", 1000, false) }),
	"totals-tar-gz": nameAck("a.tar.gz", func(f model.File) model.Message {
		return archiveTotalSkip(f, "tar.gz", "maxSizeTarGz", 1000, true)
	}),
	"totals-tar-gz-no-names": nameAck("a.tar.gz", func(f model.File) model.Message {
		return archiveTotalSkip(f, "tar.gz", "maxSizeTarGz", 1000, false)
	}),
	"names-corrupt": nameAck("a.zip", func(f model.File) model.Message {
		return archiveReadSkipMessage(f, errors.New("zip: not a valid zip file"))
	}),
	"names-unreadable": nameAck("a.zip", func(f model.File) model.Message {
		return archiveReadSkipMessage(f, &fs.PathError{Op: "read", Path: f.Path, Err: syscall.EIO})
	}),
	"names-stopped": nameAck("a.tar.gz", func(f model.File) model.Message { return archiveStopSkipMessage(f, false) }),
	"names-member-count-stopped": nameAck("a.tar.gz", func(f model.File) model.Message {
		return archiveCountStopMessage(f, ackLimits.MaxArchiveMemberCount)
	}),
	"names-stopped-transient": nameAck("a.tar.gz", func(f model.File) model.Message {
		return archiveStopSkipMessage(f, true)
	}),
}

// nameAck words one of dispatch's notes about an archive's member names, on
// the archive a.zip (or a.tar.gz).
func nameAck(name string, note func(model.File) model.Message) func(t *testing.T) ackRun {
	return func(t *testing.T) ackRun {
		file := model.File{Path: "/data/" + name, Name: name, IsArchive: true}
		return ackRun{msgs: []model.Message{note(file)}, file: file}
	}
}

func assertAckMatches(t *testing.T, want testkit.AckGolden, run ackRun) {
	t.Helper()
	if len(run.msgs) != 1 {
		t.Fatalf("want exactly one acknowledgement, got %+v", run.msgs)
	}
	m := run.msgs[0]
	if !m.Skipped {
		t.Errorf("not marked Skipped: %+v", m)
	}
	if m.Content != want.Content {
		t.Errorf("content\n got %q\nwant %q", m.Content, want.Content)
	}
	if m.Transient != want.Transient {
		t.Errorf("Transient = %v, want %v", m.Transient, want.Transient)
	}
	switch {
	case want.Subject == "repository":
		if _, ok := m.Source.(model.Repository); !ok {
			t.Errorf("source %#v, want the repository", m.Source)
		}
	case want.Subject == "file":
		if src, ok := m.Source.(model.File); !ok || src != run.file {
			t.Errorf("source %#v, want the file itself %#v", m.Source, run.file)
		}
	case want.Subject == "archive":
		if src, ok := m.Source.(model.File); !ok || src != run.file {
			t.Errorf("source %#v, want the archive itself %#v", m.Source, run.file)
		}
	case strings.HasPrefix(want.Subject, "member:"):
		// A member points back to the archive by its display name, as the
		// member a finding is reported on does.
		src, ok := m.Source.(model.File)
		name := strings.TrimPrefix(want.Subject, "member:")
		if !ok || src.Path != run.file.Path || src.Name != name || src.RelPath != name || src.ArchiveName != run.file.GetDisplayName() {
			t.Errorf("source %#v, want member %q of %q", m.Source, name, run.file.GetDisplayName())
		}
	default:
		t.Fatalf("unknown subject %q", want.Subject)
	}
}

// TestCheckAcksMatchGolden pins every acknowledgement the checks build, and
// some of the iterator's as the checks hand them on, sentence by sentence, to
// the shared golden table.
func TestCheckAcksMatchGolden(t *testing.T) {
	golden := testkit.LoadAckGolden(t, ackGoldenPath)
	typed := loadAckSkips(t)
	iterator := map[string]func(t *testing.T) ackRun{}
	for id, s := range typed {
		iterator[id] = func(t *testing.T) ackRun {
			s.Transient = golden[id].Transient
			// A display name apart from the Name, as a CKAN resource has.
			return typedAcks(model.File{Path: "/data/a.zip", Name: "a.zip", DisplayName: "Survey archive", Size: 42}, s)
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
		fallback := ackText(contentScan, parsers.Skip{Level: l})
		for _, k := range kinds {
			if got := ackText(contentScan, parsers.Skip{Kind: k, Level: l}); got == fallback {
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
	path := writeAckFile(t, "a.zip", testkit.Zip(t,
		testkit.Member{"found.txt", "password = x\n"},
		testkit.Member{"dir/big.txt", strings.Repeat("x", 1500)},
	)).Path
	// As the CKAN collector lists a resource: a display name apart from the
	// file name, and the size the portal reports.
	archive := model.File{Path: path, Name: "a.zip", RelPath: "a.zip", DisplayName: "Survey archive", Size: 4242, IsArchive: true}
	cfg := config.Config{General: ackGeneral(), Rules: newKeywordConfig(0, 0).Rules}
	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive)

	var finding, ack model.File
	for _, m := range msgs {
		src, _ := m.Source.(model.File)
		if m.Skipped {
			ack = src
		} else {
			finding = src
		}
	}
	if finding.ArchiveName != "Survey archive" || ack.ArchiveName != finding.ArchiveName || ack.Name != "dir/big.txt" {
		t.Errorf("the member acknowledgement points back as %q, the finding as %q; want both %q", ack.ArchiveName, finding.ArchiveName, "Survey archive")
	}

	got := acks(contentScan, archive, []parsers.Skip{{Kind: parsers.SkipCorrupt, Level: parsers.SkipArchive}})
	if len(got) != 1 || got[0].Source != model.Source(archive) {
		t.Errorf("the archive acknowledgement must be on the archive File itself, got %+v", got)
	}
}

// TestSecretsScanHasNoBinaryNote: a binary member is skipped by the content
// scan, but the secrets scan says nothing about it, as about a binary file at
// the top level - on its own walk and on one it shares with the keyword check.
func TestSecretsScanHasNoBinaryNote(t *testing.T) {
	file := writeAckFile(t, "a.zip", testkit.Zip(t,
		testkit.Member{"raw/blob.bin", "\x00\x01\x02\x00\xff\xfe"},
		testkit.Member{"dir/big.txt", strings.Repeat("x", 1500)}))
	want := []string{"Skipped secrets scan of archive member: larger than maxFileSize (1000 bytes)."}
	var got []string
	for _, m := range secretsAcks(t, []model.File{file}, 0, 1000, nil).msgs {
		got = append(got, m.Content)
	}
	if !slices.Equal(got, want) {
		t.Errorf("secrets notes %q, want %q", got, want)
	}

	// The shared walk, ended by hand as the keyword check ends it: whole, and
	// stopped by a copy that could not be written after the binary member.
	binary := []parsers.Skip{{Kind: parsers.SkipBinary, Level: parsers.SkipMember, Member: "raw/blob.bin"}}
	for _, stopped := range []bool{false, true} {
		var rec stagedFile
		a := testRun(t, newSpool(0, nil)).newArchiveStage(&rec)
		if stopped {
			a.stopped, a.failed, a.failSkips = true, "later.txt", 1
		}
		a.end(context.Background(), binary)
		if len(rec.skips) != 0 {
			t.Errorf("stopped %v: a shared walk hands the secrets scan %+v, want no binary skip", stopped, rec.skips)
		}
	}
}

// TestZipDirectoryNote: a zip listing refused for the size of its central
// directory says so, with the bound.
func TestZipDirectoryNote(t *testing.T) {
	m := archiveWalkSkipMessage(model.File{Name: "big.zip"}, parsers.SkipZipDirectory, config.Limits{})
	if want := "Skipped name checks of archive members: the zip's central directory exceeds the maximum of 67108864 bytes (64 MiB)."; m.Content != want {
		t.Errorf("%q, want %q", m.Content, want)
	}
}
