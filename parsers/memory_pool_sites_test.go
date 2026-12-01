package parsers

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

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
