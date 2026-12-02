package parsers

import (
	"archive/tar"
	"archive/zip"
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

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// ackGoldenPath is the one table of expected acknowledgement sentences,
// shared by the parsers and the checks tests.
const (
	ackGoldenPath = "../testdata/acks.golden"
	ackSkipsPath  = "../testdata/acks_skips.golden"
)

// formatAckSkip is a skip as ackSkipsPath holds it, after the id, with size
// in its column: the Cause's kind and level by name, member, size, limit and
// limit2.
func formatAckSkip(s model.Cause, size string) string {
	return strings.Join([]string{s.Reason.String(), s.Level.String(), s.Member, size,
		strconv.FormatInt(s.Limit, 10), strconv.FormatInt(s.Limit2, 10)}, "\t")
}

// ackRun is what one producer hands back: the skips of one walk, and the
// member's size where it is the length of a compressed fixture.
type ackRun struct {
	skips       []model.Cause
	fixtureSize int64
}

// walkAcks walks the archive at path with the given limits and returns its
// skips.
func walkAcks(path, name string, limits config.Limits) ackRun {
	u := newWalker(context.Background(), nil, archiveAt(path, name), WalkRequest{Limits: limits})
	drainMembers(u)
	return ackRun{skips: u.skips}
}

// walkMember is walkAcks over a zip holding the one member, whose bytes come
// from a compressor: their length is the member size the skip carries.
func walkMember(t *testing.T, name string, data []byte, limits config.Limits) ackRun {
	run := walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{name, string(data)}), "a.zip", limits)
	run.fixtureSize = int64(len(data))
	return run
}

// smallLimits are distinct small numbers, so every limit a sentence names
// shows which field it came from.
var smallLimits = config.Limits{
	MaxFileSize:           1000,
	MaxUnpackedSize:       3000,
	MaxMemory:             120000, // containers: 10000 declared bytes
	MaxArchiveMemberCount: 7,
	MaxPDFPages:           5,
	MaxPDFFileSize:        64 * 1024,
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
	// One unpack limit, one sentence, for every archive type.
	"archive-unpack-limit": func(t *testing.T) ackRun {
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), // over 3000 at d.txt
			testkit.Member{"a.txt", strings.Repeat("a", 900)},
			testkit.Member{"b.txt", strings.Repeat("b", 900)},
			testkit.Member{"c.txt", strings.Repeat("c", 900)},
			testkit.Member{"d.txt", strings.Repeat("d", 900)},
		), "a.zip", smallLimits)
	},
	"archive-unpack-limit-tar-gz": func(t *testing.T) ackRun {
		path := filepath.Join(t.TempDir(), "flood.tar.gz")
		testkit.WriteTarGz(t, path, []testkit.Member{{"a.txt", strings.Repeat("x", 13000)}}...) // over 3000
		return walkAcks(path, "flood.tar.gz", smallLimits)
	},
	"archive-member-count": func(t *testing.T) ackRun {
		var members []testkit.Member
		for _, n := range []string{"1", "2", "3", "4", "5", "6", "7", "8"} {
			members = append(members, testkit.Member{n + ".txt", string([]byte("text " + n + "\n"))})
		}
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), members...), "many.zip", smallLimits)
	},
	"archive-pdf-time": func(t *testing.T) ackRun {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"a.pdf", string(testkit.PDF("text"))})
		u := newWalker(context.Background(), nil, archiveAt(path, "pdfs.zip"), WalkRequest{Limits: testMemberLimits})
		u.pdfTime = MaxArchivePDFTime
		drainMembers(u)
		return ackRun{skips: u.skips}
	},
	"archive-pdf-engine": func(t *testing.T) ackRun {
		savePDFRuntime(t)
		resetPDFRuntime()
		pdfInitCooldown = 10 * time.Second
		initFn = func() (*pdfWorkerPool, error) { return nil, errors.New("wasm init failed") }
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"a.pdf", string(testkit.PDF("text"))}), "pdfs.zip", testMemberLimits)
	},

	"member-pool": func(t *testing.T) ackRun {
		// A text member held whole needs 4 x 900 bytes.
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"big.txt", strings.Repeat("x", 900)})
		u := newWalker(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: smallLimits, Pool: NewMemoryPool(3599)})
		drainMembers(u)
		return ackRun{skips: u.skips}
	},
	"member-size": func(t *testing.T) ackRun {
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"dir/big.txt", strings.Repeat("x", 1500)}), "a.zip", smallLimits)
	},
	"member-binary": func(t *testing.T) ackRun {
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"),
			testkit.Member{"raw/blob.bin", "\x00\x01\x02\x00\xff\xfe"}), "a.zip", smallLimits)
	},
	"member-nameless": func(t *testing.T) ackRun {
		return walkAcks(namelessArchive(t, ".zip"), "nameless.zip", smallLimits)
	},
	"member-overrun": func(t *testing.T) ackRun {
		// Defense in depth against library bugs: no archive reaches it, so the
		// recording path is driven directly.
		u := newWalker(context.Background(), nil, archiveAt("/data/a.zip", "a.zip"), WalkRequest{Limits: smallLimits})
		u.skipMember(model.ReasonOverrun, "m.txt", 77, 0)
		return ackRun{skips: u.skips}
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
		u := newWalker(context.Background(), nil, archiveAt("/data/a.tar", "a.tar"), WalkRequest{Limits: smallLimits})
		u.recordReadSkip("m.txt", 5, &fs.PathError{Op: "read", Path: "/data/a.tar", Err: syscall.EIO})
		return ackRun{skips: u.skips}
	},
	"member-ooxml-declared": func(t *testing.T) ackRun {
		var raw bytes.Buffer
		zw := zip.NewWriter(&raw)
		w, err := zw.CreateRaw(&zip.FileHeader{Name: "xl/worksheets/sheet1.xml", Method: zip.Deflate, UncompressedSize64: 1 << 40, CompressedSize64: 8})
		require.NoError(t, err)
		_, err = w.Write([]byte{0x07, 0xff, 0xff, 0xff, 0, 0, 0, 0})
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"bomb.xlsx", raw.String()}), "a.zip", smallLimits)
	},
	"member-ooxml-unparsable": func(t *testing.T) ackRun {
		doc := testkit.Member{docxDocPart, docxBody(`<w:p><w:r><w:t>password</w:t></w:r></w:p>`)}
		return walkMember(t, "dup.docx", testkit.Zip(t, doc, doc), testMemberLimits)
	},
	"member-ooxml-incomplete-workbook": func(t *testing.T) ackRun {
		bad := `<row r="2"><c r="A2" t="s"><v>99</v></c><c r="B2" t="inlineStr"><is><t>secret</t></is></c></row>`
		xlsx := buildXLSX(t, zip.Deflate, `<sst><si><t>alpha</t></si></sst>`, []string{bad}, 1)
		return walkMember(t, "bad.xlsx", xlsx, testMemberLimits)
	},
	"member-ooxml-incomplete-document": func(t *testing.T) ackRun {
		docx := testkit.Zip(t, testkit.Member{docxDocPart, docxPara("password")}, testkit.Member{"word/header1.xml", ""})
		return walkMember(t, "report.docx", docx, testMemberLimits)
	},
	"member-ooxml-truncated": func(t *testing.T) ackRun {
		return walkMember(t, "big.xlsx", buildAmplifiedXLSX(t), testMemberLimits)
	},
	"member-pdf-too-large": func(t *testing.T) ackRun {
		limits := testMemberLimits
		limits.MaxPDFFileSize = 100
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"big.pdf", string(testkit.PDF("text"))}), "a.zip", limits)
	},
	"member-pdf-timeout": func(t *testing.T) ackRun {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"slow.pdf", string(testkit.PDF("some text"))})
		warm := newWalker(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: testMemberLimits})
		require.Contains(t, drainMembers(warm), "slow.pdf")
		u := newWalker(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: testMemberLimits})
		u.pdfTime = MaxArchivePDFTime - time.Nanosecond
		drainMembers(u)
		return ackRun{skips: u.skips}
	},
	"member-pdf-crashed": func(t *testing.T) ackRun {
		stubWorkerPool(t, stubDieMidJob)
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"a.pdf", string(testkit.PDF("text"))}), "a.zip", testMemberLimits)
	},
	"member-pdf-pages": func(t *testing.T) ackRun {
		limits := testMemberLimits
		limits.MaxPDFPages = 1
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"two.pdf", string(testkit.PDF("one", "two"))}), "a.zip", limits)
	},
	"member-pdf-unparsable": func(t *testing.T) ackRun {
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"bad.pdf", "%PDF-1.4\nthis is not a pdf body\n"}), "a.zip", testMemberLimits)
	},
	"member-pdf-no-text": func(t *testing.T) ackRun {
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"scan.pdf", string(testkit.PDF("", ""))}), "a.zip", testMemberLimits)
	},
	"member-pdf-truncated": func(t *testing.T) ackRun {
		limits := testMemberLimits
		limits.MaxPDFPages = 1
		return walkMember(t, "dense.pdf", densePDF(t), limits)
	},
}

// TestReaderAcksMatchGolden pins every skip the archive iterator records to
// the typed table the checks tests word into the golden sentences, and its
// subject and Transient flag to the golden table itself.
func TestReaderAcksMatchGolden(t *testing.T) {
	golden := testkit.LoadAckGolden(t, ackGoldenPath)
	typed := testkit.LoadTable(t, ackSkipsPath)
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
			assert.Equal(t, strings.Join(typed[id], "\t"), formatAckSkip(s, size), "typed skip of %q", id)
			assert.Equal(t, want.Transient, s.Transient)
			switch {
			case want.Subject == "archive":
				// The archive itself, or a member without a name, which has
				// nothing else to be named by; the typed table pins the level.
				assert.Empty(t, s.Member)
			case strings.HasPrefix(want.Subject, "member:"):
				assert.Equal(t, model.CauseMember, s.Level)
				assert.Equal(t, strings.TrimPrefix(want.Subject, "member:"), s.Member)
			default:
				t.Fatalf("subject %q is not one the iterator records", want.Subject)
			}
		})
	}
}

// poolLimits are testMemberLimits with a 4 KiB maxMemory (container budget
// 1 KiB); a PDF needs its size plus 3 x 10 MiB of text.
var poolLimits = func() config.Limits {
	l := testMemberLimits
	l.MaxMemory = 4096
	l.MaxPDFPages = 10
	return l
}()

// TestWalkReservesPerMember: each kind of member holds exactly its 3.2
// amount while yield runs, and the pool is empty after the walk.
func TestWalkReservesPerMember(t *testing.T) {
	text := strings.Repeat("plain text line\n", 40)
	four := func(s int64) int64 { return 4 * s }
	for _, m := range []struct {
		name, content string
		need          func(s int64) int64
	}{
		{"a.txt", text, four},
		{"doc.docx", string(testkit.Zip(t, testkit.Member{docxDocPart, docxBody(`<w:p><w:r><w:t>pw</w:t></w:r></w:p>`)})), func(s int64) int64 { return s + 1024 }},
		{"misnamed.xlsx", text, four}, // 4s over s + 1 KiB
		{"doc.pdf", string(testkit.PDF("pdf text")), poolLimits.PDFNeed},
		{"misnamed.pdf", text, four},
	} {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Member{m.name, m.content})
		need := m.need(int64(len(m.content)))
		pool := NewMemoryPool(need)
		var held []int64
		WalkArchive(t.Context(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: poolLimits, Pool: pool}, func(Member) bool {
			held = append(held, pool.Used())
			return true
		})
		assert.Equal(t, []int64{need}, held, m.name)
		assert.Zero(t, pool.Used(), m.name)
	}
}

// TestWalkCancelledWhileWaiting: a walk waiting on a full pool ends silently
// when its ctx is cancelled: the binary member after it is never met.
func TestWalkCancelledWhileWaiting(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Member{"a.txt", "text\n"}, testkit.Member{"b.bin", "\x00\x01\x02"})
	pool := NewMemoryPool(1 << 20)
	other, _ := pool.Reserve(t.Context(), 1<<20)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := newWalker(ctx, nil, archiveAt(path, "a.zip"), WalkRequest{Limits: poolLimits, Pool: pool})
	assert.Empty(t, w.drain(nil))
	assert.Empty(t, w.skips, "a cancelled walk records nothing")
	other.Release()
	assert.Zero(t, pool.Used())
}

// TestExtractTextReserves: a top-level container holds its 3.2 amount until the
// caller releases it; one that fails after its reservation holds nothing.
func TestExtractTextReserves(t *testing.T) {
	docx, pdf := docxBody(`<w:p><w:r><w:t>password</w:t></w:r></w:p>`), testkit.PDF("pdf text")
	for _, c := range []struct {
		name string
		data []byte
		need int64
	}{
		{"a.docx", testkit.Zip(t, testkit.Member{docxDocPart, docx}, testkit.Member{"docProps/app.xml", "<x/>"}), 3 * int64(len(docx))}, // docProps is not read
		{"a.pdf", pdf, poolLimits.PDFNeed(int64(len(pdf)))},
		{"bad.pdf", []byte("%PDF-1.4\nno body\n"), 0},
		{"dup.docx", testkit.Zip(t, testkit.Member{docxDocPart, docxBody("")}, testkit.Member{docxDocPart, docxBody("")}), 0},
	} {
		pool := NewMemoryPool(1 << 30)
		file := model.File{Path: testkit.WriteFile(t, filepath.Join(t.TempDir(), c.name), c.data), Name: c.name}
		_, held, _, ok := ExtractText(t.Context(), nil, file, poolLimits, pool)
		assert.True(t, ok, c.name)
		assert.Equal(t, c.need, pool.Used(), c.name)
		held.Release()
		assert.Zero(t, pool.Used(), c.name)
	}
}

func TestIsTransientReadError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"wrapped path error", fmt.Errorf("scan: %w", &fs.PathError{Op: "open", Path: "x", Err: fs.ErrPermission}), true},
		{"missing file", &fs.PathError{Op: "stat", Path: "x", Err: syscall.ENOENT}, true},
		{"directory read as a file", &fs.PathError{Op: "read", Path: "x", Err: syscall.EISDIR}, false},
		{"non-directory in the path", &fs.PathError{Op: "stat", Path: "x", Err: syscall.ENOTDIR}, false},
		{"name too long", &fs.PathError{Op: "open", Path: "x", Err: syscall.ENAMETOOLONG}, false},
		{"symlink loop", &fs.PathError{Op: "open", Path: "x", Err: syscall.ELOOP}, false},
		{"format error", zip.ErrFormat, false},
		{"nil", nil, false},
	}
	for _, tt := range tests {
		if got := IsTransientReadError(tt.err); got != tt.want {
			t.Errorf("%s: IsTransientReadError = %v, want %v", tt.name, got, tt.want)
		}
	}
}
