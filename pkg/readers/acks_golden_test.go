package readers

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/eawag-rdm/pc/pkg/structs"
)

// ackGoldenPath is the one table of expected acknowledgement sentences, shared
// by the readers and the checks tests. Each line is: id, subject, transient,
// content (tab-separated). subject is "archive" (the archive itself), "member:"
// plus the member path, "file" (the top-level file) or "repository".
const ackGoldenPath = "../../testdata/acks.golden"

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

// ackRun is what one producer hands back: the acknowledgements of one walk and
// the archive the walk was over.
type ackRun struct {
	msgs        []structs.Message
	archivePath string
	archiveName string
}

// walkAcks drains an iterator over path with the given limits and returns its
// acknowledgements.
func walkAcks(path, name string, limits ArchiveLimits) ackRun {
	u := InitArchiveIterator(context.Background(), path, name, limits, nil)
	defer u.Close()
	drainMembers(u)
	return ackRun{msgs: u.SkipMessages(), archivePath: path, archiveName: name}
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
	return bytes.Replace(writeMinimalPDF("secret"), []byte("trailer << "), []byte(enc), 1)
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
		path := zipOf(t, zipMember{"a.pdf", writeMinimalPDF("text")})
		u := InitArchiveIterator(context.Background(), path, "pdfs.zip", testMemberLimits, nil)
		defer u.Close()
		u.pdfWallTime = maxArchivePDFTime
		drainMembers(u)
		return ackRun{msgs: u.SkipMessages(), archivePath: path, archiveName: "pdfs.zip"}
	},
	"archive-pdf-engine": func(t *testing.T) ackRun {
		savePDFRuntime(t)
		resetPDFRuntime()
		pdfInitCooldown = 10 * time.Second
		initFn = func() (*pdfWorkerPool, error) { return nil, errors.New("wasm init failed") }
		return walkAcks(zipOf(t, zipMember{"a.pdf", writeMinimalPDF("text")}), "pdfs.zip", testMemberLimits)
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
	"member-overrun": func(t *testing.T) ackRun {
		// Defense in depth against library bugs: no archive reaches it, so the
		// recording path is driven directly.
		u := InitArchiveIterator(context.Background(), "/data/a.zip", "a.zip", smallLimits, nil)
		u.recordSkip("m.txt", u.memberOverrunSkipReason(77), 77)
		return ackRun{msgs: u.SkipMessages(), archivePath: "/data/a.zip", archiveName: "a.zip"}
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
		u := InitArchiveIterator(context.Background(), "/data/a.tar", "a.tar", smallLimits, nil)
		u.recordReadSkip("m.txt", 5, &fs.PathError{Op: "read", Path: "/data/a.tar", Err: syscall.EIO})
		return ackRun{msgs: u.SkipMessages(), archivePath: "/data/a.tar", archiveName: "a.tar"}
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
		return walkAcks(zipOf(t, zipMember{"dup.docx", buildDOCX(t, doc, doc)}), "a.zip", testMemberLimits)
	},
	"member-ooxml-incomplete-workbook": func(t *testing.T) ackRun {
		bad := `<row r="2"><c r="A2" t="s"><v>99</v></c><c r="B2" t="inlineStr"><is><t>secret</t></is></c></row>`
		xlsx := buildXLSX(t, zip.Deflate, `<sst><si><t>alpha</t></si></sst>`, []string{bad}, 1)
		return walkAcks(zipOf(t, zipMember{"bad.xlsx", xlsx}), "a.zip", testMemberLimits)
	},
	"member-ooxml-incomplete-document": func(t *testing.T) ackRun {
		docx := buildDOCX(t, zipMember{docxDocPart, docxPara("password")}, zipMember{"word/header1.xml", nil})
		return walkAcks(zipOf(t, zipMember{"report.docx", docx}), "a.zip", testMemberLimits)
	},
	"member-ooxml-truncated": func(t *testing.T) ackRun {
		limits := testMemberLimits
		limits.MaxMemberSize = 16 * 1024
		return walkAcks(zipOf(t, zipMember{"big.xlsx", buildAmplifiedXLSX(t)}), "a.zip", limits)
	},
	"member-pdf-too-large": func(t *testing.T) ackRun {
		limits := testMemberLimits
		limits.MaxPDFFileSize = 100
		return walkAcks(zipOf(t, zipMember{"big.pdf", writeMinimalPDF("text")}), "a.zip", limits)
	},
	"member-pdf-password": func(t *testing.T) ackRun {
		return walkAcks(zipOf(t, zipMember{"locked.pdf", encryptedPDF()}), "a.zip", testMemberLimits)
	},
	"member-pdf-timeout": func(t *testing.T) ackRun {
		path := zipOf(t, zipMember{"slow.pdf", writeMinimalPDF("some text")})
		warm := InitArchiveIterator(context.Background(), path, "a.zip", testMemberLimits, nil)
		require.Contains(t, drainMembers(warm), "slow.pdf")
		u := InitArchiveIterator(context.Background(), path, "a.zip", testMemberLimits, nil)
		defer u.Close()
		u.pdfWallTime = maxArchivePDFTime - time.Nanosecond
		drainMembers(u)
		return ackRun{msgs: u.SkipMessages(), archivePath: path, archiveName: "a.zip"}
	},
	"member-pdf-crashed": func(t *testing.T) ackRun {
		stubWorkerPool(t, stubDieMidJob)
		return walkAcks(zipOf(t, zipMember{"a.pdf", writeMinimalPDF("text")}), "a.zip", testMemberLimits)
	},
	"member-pdf-pages": func(t *testing.T) ackRun {
		limits := testMemberLimits
		limits.MaxPDFPages = 1
		return walkAcks(zipOf(t, zipMember{"two.pdf", writeMinimalPDF("one", "two")}), "a.zip", limits)
	},
	"member-pdf-unparsable": func(t *testing.T) ackRun {
		return walkAcks(zipOf(t, zipMember{"bad.pdf", []byte("%PDF-1.4\nthis is not a pdf body\n")}), "a.zip", testMemberLimits)
	},
	"member-pdf-no-text": func(t *testing.T) ackRun {
		return walkAcks(zipOf(t, zipMember{"scan.pdf", writeMinimalPDF("", "")}), "a.zip", testMemberLimits)
	},
	"member-pdf-truncated": func(t *testing.T) ackRun {
		pdf := writeFlatePDF(t, strings.Repeat("secret filler words ", 5000))
		limits := testMemberLimits
		limits.MaxMemberSize = 4096
		return walkAcks(zipOf(t, zipMember{"dense.pdf", pdf}), "a.zip", limits)
	},
}

// TestReaderAcksMatchGolden pins every acknowledgement the archive iterator
// builds, sentence by sentence, to the shared golden table.
func TestReaderAcksMatchGolden(t *testing.T) {
	golden := loadAckGolden(t)
	for id, produce := range readerAckProducers {
		t.Run(id, func(t *testing.T) {
			want, ok := golden[id]
			require.True(t, ok, "no golden line for %q", id)
			run := produce(t)
			require.Len(t, run.msgs, 1, "%+v", run.msgs)
			m := run.msgs[0]
			assert.True(t, m.Skipped)
			assert.Equal(t, want.content, m.Content)
			assert.Equal(t, want.transient, m.Transient)
			assert.Empty(t, m.TestName, "the caller stamps the check name")
			src, ok := m.Source.(structs.File)
			require.True(t, ok, "source %T", m.Source)
			assert.Equal(t, run.archivePath, src.Path)
			switch {
			case want.subject == "archive":
				assert.Equal(t, run.archiveName, src.Name)
				assert.Equal(t, run.archiveName, src.DisplayName)
				assert.Empty(t, src.ArchiveName)
			case strings.HasPrefix(want.subject, "member:"):
				assert.Equal(t, strings.TrimPrefix(want.subject, "member:"), src.Name)
				assert.Equal(t, src.Name, src.RelPath)
				assert.Equal(t, run.archiveName, src.ArchiveName)
			default:
				t.Fatalf("subject %q is not one the iterator builds", want.subject)
			}
		})
	}
}
