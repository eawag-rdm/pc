package readers

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/eawag-rdm/pc/internal/testkit"
)

// ackGoldenPath is the one table of expected acknowledgement sentences, shared
// by the readers and the checks tests. Each line is: id, subject, transient,
// content (tab-separated). subject is "archive" (the archive itself, or a
// member without a name), "member:"
// plus the member path, "file" (the top-level file) or "repository".
//
// The readers record skips and do not word them, so this test checks each
// produced skip against ackSkipsPath, which holds the typed skip of every id
// the iterator produces; the checks tests word those same skips and check the
// sentences against ackGoldenPath.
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
	require.NoError(t, err)
	defer f.Close()
	out := map[string]ackGolden{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		require.Len(t, cols, 4, "golden line %q", line)
		require.Contains(t, []string{"transient", "cached"}, cols[2], "golden line %q", line)
		_, dup := out[cols[0]]
		require.False(t, dup, "duplicate golden id %q", cols[0])
		out[cols[0]] = ackGolden{subject: cols[1], transient: cols[2] == "transient", content: cols[3]}
	}
	require.NoError(t, sc.Err())
	return out
}

// loadAckSkips reads ackSkipsPath: id, then the Skip's kind and level by
// name, member, size, limit and limit2, tab-separated, one line per id. A size
// of "fixture" is the length of a fixture built with a compressor, which the
// producer computes.
func loadAckSkips(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(ackSkipsPath)
	require.NoError(t, err)
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, rest, _ := strings.Cut(line, "\t")
		out[id] = rest
	}
	return out
}

// formatAckSkip is a skip as ackSkipsPath holds it, after the id, with size
// in its column. Transient is left out: the golden table holds it.
func formatAckSkip(s Skip, size string) string {
	return strings.Join([]string{s.Kind.String(), s.Level.String(), s.Member, size,
		strconv.FormatInt(s.Limit, 10), strconv.FormatInt(s.Limit2, 10)}, "\t")
}

// ackRun is what one producer hands back: the skips of one walk, and the
// member's size where it is the length of a compressed fixture.
type ackRun struct {
	skips       []Skip
	fixtureSize int64
}

// walkAcks drains an iterator over path with the given limits and returns its
// skips.
func walkAcks(path, name string, limits ArchiveLimits) ackRun {
	u := InitArchiveIterator(context.Background(), archiveAt(path, name), limits, nil)
	defer u.Close()
	drainMembers(u)
	return ackRun{skips: u.Skips()}
}

// walkMember is walkAcks over a zip holding the one member, whose bytes come
// from a compressor: their length is the member size the skip carries.
func walkMember(t *testing.T, name string, data []byte, limits ArchiveLimits) ackRun {
	run := walkAcks(zipOf(t, zipMember{name, data}), "a.zip", limits)
	run.fixtureSize = int64(len(data))
	return run
}

// smallLimits are distinct small numbers, so every limit a sentence names
// shows which field it came from.
var smallLimits = ArchiveLimits{
	MaxMemberSize:  1000,
	MaxTotalMemory: 3000,
	MaxMemberCount: 7,
	MaxPDFPages:    5,
	MaxPDFFileSize: 64 * 1024,
}

func zipOf(t *testing.T, members ...zipMember) string {
	return writeZipFixture(t, members)
}

// encryptedPDF is a minimal PDF under the standard security handler whose
// keys no empty password opens, so PDFium refuses it as password-protected.
func encryptedPDF() []byte {
	enc := "trailer << /Encrypt << /Filter /Standard /V 1 /R 2 /O <" + strings.Repeat("ab", 32) + "> /U <" + strings.Repeat("cd", 32) +
		"> /P -4 >> /ID [<" + strings.Repeat("00", 16) + "> <" + strings.Repeat("00", 16) + ">] "
	return bytes.Replace(testkit.PDF("secret"), []byte("trailer << "), []byte(enc), 1)
}

// readerAckProducers produce each acknowledgement the archive iterator builds.
// Every producer yields exactly one acknowledgement.
var readerAckProducers = map[string]func(t *testing.T) ackRun{
	"archive-unreadable": func(t *testing.T) ackRun {
		return walkAcks(filepath.Join(t.TempDir(), "missing.zip"), "missing.zip", smallLimits)
	},
	"archive-corrupt": func(t *testing.T) ackRun {
		path := filepath.Join(t.TempDir(), "bad.zip")
		require.NoError(t, os.WriteFile(path, []byte("not a zip archive"), 0o600))
		return walkAcks(path, "bad.zip", smallLimits)
	},
	"archive-damaged": func(t *testing.T) ackRun {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, name := range []string{"a.txt", "b.txt"} {
			require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: 10, Typeflag: tar.TypeReg}))
			_, err := tw.Write([]byte("0123456789"))
			require.NoError(t, err)
		}
		require.NoError(t, tw.Close())
		path := filepath.Join(t.TempDir(), "cut.tar")
		// The first member whole, the second header cut in half.
		require.NoError(t, os.WriteFile(path, buf.Bytes()[:1024+256], 0o600))
		return walkAcks(path, "cut.tar", smallLimits)
	},
	"archive-7z-dictionary": func(t *testing.T) ackRun {
		const limit = 100 << 20
		setDictionaryLimit(t, limit)
		limits := testMemberLimits
		limits.MaxTotalMemory = limit
		return walkAcks(encodedHeaderArchive(t, lzmaProps(1<<30)), "dict.7z", limits)
	},
	"archive-7z-encrypted": func(t *testing.T) ackRun {
		packed := make([]byte, 384)
		next := append([]byte{0x17}, sevenZipStreams(0, uint64(len(packed)), sevenZipAES, aesProps(19), 64)...)
		return walkAcks(writeSevenZip(t, packed, next), "enc.7z", testMemberLimits)
	},
	"archive-7z-header": func(t *testing.T) ackRun {
		return walkAcks(writeSevenZipSized(t, nil, []byte{0x01}, 32<<20), "hdr.7z", testMemberLimits)
	},
	"archive-declared-size": func(t *testing.T) ackRun {
		body := []byte(strings.Repeat("x", 100))
		path := writeSevenZip(t, body, sevenZipHeader(uint64(len(body)), []byte{0x00}, nil, uint64(len(body))))
		limits := smallLimits
		limits.MaxTotalMemory = 20 // 4 x 20 < 100 declared
		return walkAcks(path, "big.7z", limits)
	},
	"archive-walk-cap": func(t *testing.T) ackRun {
		path := filepath.Join(t.TempDir(), "flood.tar.gz")
		writeTarGzFixture(t, path, []struct {
			name    string
			content []byte
		}{{"a.txt", bytes.Repeat([]byte("x"), 13000)}}) // over 4 x 3000
		return walkAcks(path, "flood.tar.gz", smallLimits)
	},
	"archive-member-count": func(t *testing.T) ackRun {
		var members []zipMember
		for _, n := range []string{"1", "2", "3", "4", "5", "6", "7", "8"} {
			members = append(members, zipMember{n + ".txt", []byte("text " + n + "\n")})
		}
		return walkAcks(zipOf(t, members...), "many.zip", smallLimits)
	},
	"archive-ooxml-budget": func(t *testing.T) ackRun {
		// Every inner entry is charged at least 4 KiB: four or more are over
		// 4 x 3500, while the workbook itself fits the memory budget.
		xlsx := buildXLSX(t, zip.Deflate, "", []string{`<row/>`}, 1)
		limits := testMemberLimits
		limits.MaxTotalMemory = 3500
		require.Less(t, len(xlsx), 3500, "the member itself must fit the memory budget")
		return walkAcks(zipOf(t, zipMember{"a.xlsx", xlsx}), "books.zip", limits)
	},
	"archive-pdf-time": func(t *testing.T) ackRun {
		path := zipOf(t, zipMember{"a.pdf", testkit.PDF("text")})
		u := InitArchiveIterator(context.Background(), archiveAt(path, "pdfs.zip"), testMemberLimits, nil)
		defer u.Close()
		u.pdfWallTime = MaxArchivePDFTime
		drainMembers(u)
		return ackRun{skips: u.Skips()}
	},
	"archive-pdf-engine": func(t *testing.T) ackRun {
		savePDFRuntime(t)
		resetPDFRuntime()
		pdfInitCooldown = 10 * time.Second
		initFn = func() (*pdfWorkerPool, error) { return nil, errors.New("wasm init failed") }
		return walkAcks(zipOf(t, zipMember{"a.pdf", testkit.PDF("text")}), "pdfs.zip", testMemberLimits)
	},

	"member-size": func(t *testing.T) ackRun {
		return walkAcks(zipOf(t, zipMember{"dir/big.txt", bytes.Repeat([]byte("x"), 1500)}), "a.zip", smallLimits)
	},
	"member-memory": func(t *testing.T) ackRun {
		return walkAcks(zipOf(t,
			zipMember{"a.txt", bytes.Repeat([]byte("a"), 900)},
			zipMember{"b.txt", bytes.Repeat([]byte("b"), 900)},
			zipMember{"c.txt", bytes.Repeat([]byte("c"), 900)},
			zipMember{"d.txt", bytes.Repeat([]byte("d"), 900)},
		), "a.zip", smallLimits)
	},
	"member-nameless": func(t *testing.T) ackRun {
		return walkAcks(namelessArchive(t, ".zip"), "nameless.zip", smallLimits)
	},
	"member-overrun": func(t *testing.T) ackRun {
		// Defense in depth against library bugs: no archive reaches it, so the
		// recording path is driven directly.
		u := InitArchiveIterator(context.Background(), archiveAt("/data/a.zip", "a.zip"), smallLimits, nil)
		u.skipMember(SkipOverrun, "m.txt", 77, 0)
		return ackRun{skips: u.Skips()}
	},
	"member-unreadable": func(t *testing.T) ackRun {
		// A stored member with one data byte flipped fails its checksum.
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.CreateHeader(&zip.FileHeader{Name: "a.txt", Method: zip.Store})
		require.NoError(t, err)
		_, err = w.Write([]byte("plain member text\n"))
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		data := buf.Bytes()
		i := bytes.Index(data, []byte("plain member text"))
		require.GreaterOrEqual(t, i, 0)
		data[i] = 'P'
		path := filepath.Join(t.TempDir(), "crc.zip")
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return walkAcks(path, "crc.zip", smallLimits)
	},
	"member-unreadable-transient": func(t *testing.T) ackRun {
		// A failed read a retry may clear: no fixture fails that way on demand.
		u := InitArchiveIterator(context.Background(), archiveAt("/data/a.tar", "a.tar"), smallLimits, nil)
		u.recordReadSkip("m.txt", 5, &fs.PathError{Op: "read", Path: "/data/a.tar", Err: syscall.EIO})
		return ackRun{skips: u.Skips()}
	},
	"member-7z-dictionary": func(t *testing.T) ackRun {
		const limit = 100 << 20
		setDictionaryLimit(t, limit)
		limits := testMemberLimits
		limits.MaxTotalMemory = limit
		return walkAcks(lzmaMemberArchive(t, lzmaProps(1<<30)), "dict.7z", limits)
	},
	"member-7z-encrypted": func(t *testing.T) ackRun {
		packed := make([]byte, 384)
		path := writeSevenZip(t, packed, sevenZipHeader(uint64(len(packed)), sevenZipAES, aesProps(19), uint64(len(sevenZipText))))
		return walkAcks(path, "enc.7z", testMemberLimits)
	},
	"member-ooxml-declared": func(t *testing.T) ackRun {
		var raw bytes.Buffer
		zw := zip.NewWriter(&raw)
		w, err := zw.CreateRaw(&zip.FileHeader{Name: "xl/worksheets/sheet1.xml", Method: zip.Deflate, UncompressedSize64: 1 << 40, CompressedSize64: 8})
		require.NoError(t, err)
		_, err = w.Write([]byte{0x07, 0xff, 0xff, 0xff, 0, 0, 0, 0})
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		return walkAcks(zipOf(t, zipMember{"bomb.xlsx", raw.Bytes()}), "a.zip", smallLimits)
	},
	"member-ooxml-unparsable": func(t *testing.T) ackRun {
		doc := zipMember{docxDocPart, []byte(docxBody(`<w:p><w:r><w:t>password</w:t></w:r></w:p>`))}
		return walkMember(t, "dup.docx", buildDOCX(t, doc, doc), testMemberLimits)
	},
	"member-ooxml-incomplete-workbook": func(t *testing.T) ackRun {
		bad := `<row r="2"><c r="A2" t="s"><v>99</v></c><c r="B2" t="inlineStr"><is><t>secret</t></is></c></row>`
		xlsx := buildXLSX(t, zip.Deflate, `<sst><si><t>alpha</t></si></sst>`, []string{bad}, 1)
		return walkMember(t, "bad.xlsx", xlsx, testMemberLimits)
	},
	"member-ooxml-incomplete-document": func(t *testing.T) ackRun {
		docx := buildDOCX(t, zipMember{docxDocPart, docxPara("password")}, zipMember{"word/header1.xml", nil})
		return walkMember(t, "report.docx", docx, testMemberLimits)
	},
	"member-ooxml-truncated": func(t *testing.T) ackRun {
		limits := testMemberLimits
		limits.MaxMemberSize = 16 * 1024
		return walkMember(t, "big.xlsx", buildAmplifiedXLSX(t), limits)
	},
	"member-pdf-too-large": func(t *testing.T) ackRun {
		limits := testMemberLimits
		limits.MaxPDFFileSize = 100
		return walkAcks(zipOf(t, zipMember{"big.pdf", testkit.PDF("text")}), "a.zip", limits)
	},
	"member-pdf-password": func(t *testing.T) ackRun {
		return walkAcks(zipOf(t, zipMember{"locked.pdf", encryptedPDF()}), "a.zip", testMemberLimits)
	},
	"member-pdf-timeout": func(t *testing.T) ackRun {
		path := zipOf(t, zipMember{"slow.pdf", testkit.PDF("some text")})
		warm := InitArchiveIterator(context.Background(), archiveAt(path, "a.zip"), testMemberLimits, nil)
		require.Contains(t, drainMembers(warm), "slow.pdf")
		u := InitArchiveIterator(context.Background(), archiveAt(path, "a.zip"), testMemberLimits, nil)
		defer u.Close()
		u.pdfWallTime = MaxArchivePDFTime - time.Nanosecond
		drainMembers(u)
		return ackRun{skips: u.Skips()}
	},
	"member-pdf-crashed": func(t *testing.T) ackRun {
		stubWorkerPool(t, stubDieMidJob)
		return walkAcks(zipOf(t, zipMember{"a.pdf", testkit.PDF("text")}), "a.zip", testMemberLimits)
	},
	"member-pdf-pages": func(t *testing.T) ackRun {
		limits := testMemberLimits
		limits.MaxPDFPages = 1
		return walkAcks(zipOf(t, zipMember{"two.pdf", testkit.PDF("one", "two")}), "a.zip", limits)
	},
	"member-pdf-unparsable": func(t *testing.T) ackRun {
		return walkAcks(zipOf(t, zipMember{"bad.pdf", []byte("%PDF-1.4\nthis is not a pdf body\n")}), "a.zip", testMemberLimits)
	},
	"member-pdf-no-text": func(t *testing.T) ackRun {
		return walkAcks(zipOf(t, zipMember{"scan.pdf", testkit.PDF("", "")}), "a.zip", testMemberLimits)
	},
	"member-pdf-truncated": func(t *testing.T) ackRun {
		pdf := writeFlatePDF(t, strings.Repeat("secret filler words ", 5000))
		limits := testMemberLimits
		limits.MaxMemberSize = 4096
		return walkMember(t, "dense.pdf", pdf, limits)
	},
}

// TestReaderAcksMatchGolden pins every skip the archive iterator records to
// the typed table the checks tests word into the golden sentences, and its
// subject and Transient flag to the golden table itself.
func TestReaderAcksMatchGolden(t *testing.T) {
	golden := loadAckGolden(t)
	typed := loadAckSkips(t)
	for id := range typed {
		if readerAckProducers[id] == nil {
			t.Errorf("typed skip %q has no producer", id)
		}
	}
	for id, produce := range readerAckProducers {
		t.Run(id, func(t *testing.T) {
			want, ok := golden[id]
			require.True(t, ok, "no golden line for %q", id)
			run := produce(t)
			require.Len(t, run.skips, 1, "%+v", run.skips)
			s := run.skips[0]
			size := strconv.FormatInt(s.Size, 10)
			if run.fixtureSize != 0 {
				assert.Equal(t, run.fixtureSize, s.Size, "the member size is the fixture's length")
				size = "fixture"
			}
			assert.Equal(t, typed[id], formatAckSkip(s, size), "typed skip of %q", id)
			assert.Equal(t, want.transient, s.Transient)
			switch {
			case want.subject == "archive":
				// The archive itself, or a member without a name, which has
				// nothing else to be named by; the typed table pins the level.
				assert.Empty(t, s.Member)
			case strings.HasPrefix(want.subject, "member:"):
				assert.Equal(t, SkipMember, s.Level)
				assert.Equal(t, strings.TrimPrefix(want.subject, "member:"), s.Member)
			default:
				t.Fatalf("subject %q is not one the iterator records", want.subject)
			}
		})
	}
}

// TestSkipKindNames: every kind has a name of its own, so a kind added
// without one fails here rather than print as a number.
func TestSkipKindNames(t *testing.T) {
	seen := map[string]bool{}
	for k := SkipKind(1); k < skipKindEnd; k++ {
		name := k.String()
		assert.True(t, strings.HasPrefix(name, "Skip") && !strings.HasPrefix(name, "SkipKind("), "kind %d has no name", k)
		assert.False(t, seen[name], "name %q used twice", name)
		seen[name] = true
	}
	assert.Equal(t, fmt.Sprintf("SkipKind(%d)", skipKindEnd), skipKindEnd.String(), "no name past the last kind")
}
