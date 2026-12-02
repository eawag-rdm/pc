package pdf

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPDFWorkerRetiredWhenIdleTooLong(t *testing.T) {
	// A pool that went quiet must let its processes go on its own: nothing else
	// looks at them until the next PDF, which may never come.
	timings := testPDFPoolTimings()
	timings.idle = 10 * time.Millisecond
	timings.sweep = 10 * time.Millisecond
	pool := installPDFPool(t, newPDFWorkerPool(testExecutable(t), 1, timings))

	pages, _, err := Read(context.Background(), nil, testkit.PDF("idle page"), testPDFLimits)
	require.NoError(t, err)
	require.Len(t, pages, 1)
	require.Len(t, pool.idle, 1)

	// Nothing below touches the pool: the sweep has to happen by itself. The
	// permit is what completes it, so waiting for that also waits for the kill.
	deadline := time.Now().Add(5 * time.Second)
	for len(pool.spawn) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	assert.Empty(t, pool.idle, "an idle worker past its timeout must be killed without being asked for")
	assert.Len(t, pool.spawn, 1, "and its permit handed back, or the pool never recovers its size")
}

func TestRetireIdleEndsIdleWorkers(t *testing.T) {
	timings := testPDFPoolTimings()
	timings.idle, timings.retire = time.Hour, time.Minute // age under the idle timeout, as in production
	pool := installPDFPool(t, newPDFWorkerPool(testExecutable(t), 1, timings))
	RetireIdle()
	require.False(t, Started(), "RetireIdle must not start the pool")
	_, _, err := Read(context.Background(), nil, testkit.PDF("idle page"), testPDFLimits)
	require.NoError(t, err)

	RetireIdle()
	require.Len(t, pool.idle, 1, "a worker handed back just now is kept for the next PDF")
	w := <-pool.idle
	w.idleSince = time.Now().Add(-timings.retire)
	pool.idle <- w

	RetireIdle()
	assert.Empty(t, pool.idle)
	assert.Len(t, pool.spawn, 1, "the permit comes back")
	select {
	case <-w.exited:
	default:
		t.Error("the idle worker is still running")
	}
	pages, _, err := Read(context.Background(), nil, testkit.PDF("next page"), testPDFLimits)
	require.NoError(t, err, "the next Read starts a new worker")
	assert.Len(t, pages, 1)
}

// outsizedPDF is a valid one-page document just past config.PDFRecycleInput.
func outsizedPDF() []byte {
	doc := testkit.PDF("outsized page")
	xref := bytes.LastIndex(doc, []byte("\nxref\n")) + 1
	tail := bytes.LastIndex(doc, []byte("startxref\n"))
	pad := "%" + strings.Repeat("x", config.PDFRecycleInput) + "\n"
	return fmt.Appendf(nil, "%s%s%sstartxref\n%d\n%%%%EOF\n", doc[:xref], pad, doc[xref:tail], xref+len(pad))
}

func TestPDFWorkerRetiredAfterOutsizedDocument(t *testing.T) {
	// A worker keeps its high-water mark - wasm memory, job buffer, extracted
	// text - for the life of the process, so one that handled a big document is
	// replaced rather than kept warm.
	pool := singleWorkerPool(t)
	limits := testPDFLimits
	limits.MaxFileBytes = 8 << 20 // the recycle gate, not the admission gate, is the subject

	// A warm pool first, so the process that reads the outsized document below
	// is one this test holds and can watch afterwards.
	pages, _, err := Read(context.Background(), nil, testkit.PDF("recycle page"), limits)
	require.NoError(t, err)
	require.Len(t, pages, 1)
	w := <-pool.idle
	pool.idle <- w

	big := outsizedPDF()
	require.Greater(t, len(big), config.PDFRecycleInput, "the fixture must cross the recycle gate")
	pages, _, err = Read(context.Background(), nil, big, limits)
	require.NoError(t, err, "an outsized document is still extracted in full; only the worker is replaced")
	require.Len(t, pages, 1)
	require.Contains(t, string(pages[0]), "outsized page")

	select {
	case <-w.exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker that read an outsized document was left running")
	}
	assert.Empty(t, pool.idle, "the worker that read an outsized document must not be kept")
	assert.Len(t, pool.spawn, 1, "its permit must come back so the pool can start a fresh one")

	// The extracted text is the other way a worker grows past what it should
	// keep: a dense document is small on the wire in, large on the wire out.
	pages, _, err = Read(context.Background(), nil, testkit.PDF("recycle page"), testPDFLimits)
	require.NoError(t, err)
	require.Len(t, pages, 1)
	w = <-pool.idle
	dense := pdfExchange{res: pdfResult{Pages: [][]byte{make([]byte, config.PDFRecycleText+1)}}}
	pool.handBack(w, dense, 0, nil)
	assert.Empty(t, pool.idle, "the worker that extracted an outsized text must not be kept either")
	assert.Len(t, pool.spawn, 1)
}

func TestClosedPDFWorkerPoolRefusesJobs(t *testing.T) {
	// Shutdown is one-way: the drained pool must not quietly start the
	// processes the shutdown just ended.
	pool := singleWorkerPool(t)
	data := testkit.PDF("closed pool page")
	pages, _, err := Read(context.Background(), nil, data, testPDFLimits)
	require.NoError(t, err)
	require.Len(t, pages, 1)
	w := <-pool.idle
	pool.idle <- w

	Close()
	select {
	case <-w.exited:
	case <-time.After(5 * time.Second):
		t.Fatal("Close left an idle worker running")
	}

	Close() // second close must be safe

	_, _, err = Read(context.Background(), nil, data, testPDFLimits)
	assert.ErrorIs(t, err, ErrRuntime, "a job after the shutdown must be refused, not served by a new process")
	assert.Empty(t, pool.idle, "a closed pool must start nothing")
}
