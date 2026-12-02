package pdf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadPDFExtractsPerPageText(t *testing.T) {
	data := testkit.PDF("alpha secret on page one", "beta token on page two")
	pages, cut, err := Read(context.Background(), nil, data, testPDFLimits)
	assert.NoError(t, err)
	assert.Zero(t, cut)
	assert.Len(t, pages, 2)
	assert.Contains(t, string(pages[0]), "alpha secret")
	assert.Contains(t, string(pages[1]), "beta token")
}

func TestReadPDFPageCapRejectsWholeDocument(t *testing.T) {
	// All-or-nothing: over the ceiling, NOTHING is extracted - a partial
	// scan would report a long document as checked when most of it wasn't.
	data := testkit.PDF("page one text", "page two text", "page three hidden", "page four hidden", "page five hidden")
	limits := testPDFLimits
	limits.MaxPages = 2
	pages, cut, err := Read(context.Background(), nil, data, limits)
	assert.ErrorIs(t, err, ErrTooManyPages)
	assert.Nil(t, pages, "no page may be extracted from an over-length document")
	assert.Zero(t, cut)

	// Exactly at the ceiling is still scanned in full.
	limits.MaxPages = 5
	pages, cut, err = Read(context.Background(), nil, data, limits)
	assert.NoError(t, err)
	assert.Zero(t, cut)
	assert.Len(t, pages, 5)
}

func TestReadPDFFileSizeGate(t *testing.T) {
	data := testkit.PDF("some text")
	limits := testPDFLimits
	limits.MaxFileBytes = int64(len(data)) - 1
	_, _, err := Read(context.Background(), nil, data, limits)
	assert.ErrorIs(t, err, ErrTooLarge)

	limits.MaxFileBytes = int64(len(data)) // exactly at the gate passes
	pages, _, err := Read(context.Background(), nil, data, limits)
	assert.NoError(t, err)
	assert.Len(t, pages, 1)
}

func TestReadPDFDamagedMiddlePageKeepsIndexes(t *testing.T) {
	// Middle Kids entry points at a nonexistent object. Whether PDFium
	// surfaces that as a load error or as an empty page, the damaged page
	// must keep a placeholder so later pages keep their index.
	data := testkit.PDF("first page text", "second page text", "third page text")
	data = bytes.Replace(data, []byte("/Kids [3 0 R 5 0 R 7 0 R]"), []byte("/Kids [3 0 R 99 0 R 7 0 R]"), 1)
	pages, cut, err := Read(context.Background(), nil, data, testPDFLimits)
	assert.NoError(t, err)
	assert.Zero(t, cut)
	assert.Len(t, pages, 3)
	assert.Empty(t, pages[1])
	assert.Contains(t, string(pages[2]), "third page", "damaged page 2 must not shift page 3's index")
}

func TestReadPDFMalformed(t *testing.T) {
	// Magic present, body garbage: must error cleanly, never hang or crash.
	junk := append([]byte("%PDF-1.4\n"), bytes.Repeat([]byte{0x42, 0x00, 0x13}, 4096)...)
	_, _, err := Read(context.Background(), nil, junk, testPDFLimits)
	assert.Error(t, err)

	_, _, err = Read(context.Background(), nil, []byte("not a pdf at all"), testPDFLimits)
	assert.Error(t, err)
}

func TestReadPDFFailClosedLimits(t *testing.T) {
	data := testkit.PDF("text")
	_, _, err := Read(context.Background(), nil, data, Limits{MaxFileBytes: 1 << 20, MaxPages: 0, MaxPageText: 1024})
	assert.Error(t, err)
	_, _, err = Read(context.Background(), nil, data, Limits{MaxFileBytes: 1 << 20, MaxPages: 10, MaxPageText: 0})
	assert.Error(t, err)
	_, _, err = Read(context.Background(), nil, data, Limits{MaxFileBytes: 0, MaxPages: 10, MaxPageText: 1024})
	assert.Error(t, err, "a zero size limit must fail closed, never mean unlimited")
}

func TestReadPDFTooLargeFailsFast(t *testing.T) {
	// The zeroed pages are never touched: Read must reject on length
	// alone, before any runtime init or extraction work.
	data := make([]byte, config.PDFInputMax+1)
	_, _, err := Read(context.Background(), nil, data, testPDFLimits)
	assert.ErrorIs(t, err, ErrTooLarge)
}

func TestReadPDFTimeoutDiscardsContent(t *testing.T) {
	// A 1 ns budget is spent before the worker's first deadline check, so the outcome is
	// deterministic however extraction is scheduled, and the worker ends it inside the job.
	data := testkit.PDF("timeout page one", "timeout page two")
	limits := testPDFLimits
	limits.Timeout = time.Nanosecond
	pages, cut, err := Read(context.Background(), nil, data, limits)
	assert.ErrorIs(t, err, ErrTimeout)
	assert.Nil(t, pages, "timeout must discard partial content (determinism)")
	assert.Zero(t, cut)
}

// unusedPDFPool stands in for the worker pool where a test must not extract
// anything: nothing is started until a job asks for a worker, so an unused
// pool costs two channels.
func unusedPDFPool(t *testing.T) *pdfWorkerPool {
	t.Helper()
	pool := newPDFWorkerPool("", 1, testPDFPoolTimings())
	t.Cleanup(pool.Close)
	return pool
}

// readOutcome is one Read return, so a test can wait on the call with a
// bound instead of hanging the suite when a worker is never killed.
type readOutcome struct {
	pages [][]byte
	cut   Cut
	err   error
}

func readPDFAsync(ctx context.Context, data []byte, limits Limits) <-chan readOutcome {
	done := make(chan readOutcome, 1)
	go func() {
		pages, cut, err := Read(ctx, nil, data, limits)
		done <- readOutcome{pages: pages, cut: cut, err: err}
	}()
	return done
}

func TestReadPDFInitFailure(t *testing.T) {
	savePDFRuntime(t)
	resetPDFRuntime()
	initFn = func() (*pdfWorkerPool, error) { return nil, errors.New("wasm init failed") }
	_, _, err := Read(context.Background(), nil, testkit.PDF("text"), testPDFLimits)
	assert.ErrorIs(t, err, ErrRuntime, "an engine that cannot start must be reported as unavailable")
}

func TestReadPDFCancelledBeforeAnyWork(t *testing.T) {
	// A caller that has already given up must not pay for runtime init, nor
	// hold a worker for a result nobody will read.
	savePDFRuntime(t)
	resetPDFRuntime()
	calls := 0
	pool := unusedPDFPool(t)
	initFn = func() (*pdfWorkerPool, error) {
		calls++
		return pool, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pages, cut, err := Read(ctx, nil, testkit.PDF("never extracted"), testPDFLimits)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, pages)
	assert.Zero(t, cut)
	assert.Equal(t, 0, calls, "a cancelled call must not reach the pool at all")
}

// errAfter reports itself cancelled from the n-th Err() call on. Read consults ctx at fixed
// points on one goroutine, so the count cuts an extraction at an exact place. Done() stays the
// embedded context's: over a live context only Err() sees the cut.
type errAfter struct {
	context.Context
	calls int
	limit int
}

func (c *errAfter) Err() error {
	c.calls++
	if c.calls > c.limit {
		return context.Canceled
	}
	return nil
}

func TestReadPDFCancellationAbortsRunningScan(t *testing.T) {
	// Call 1 is the pre-pool gate, call 2 the gate taken with a worker held.
	// The cut lands on that second gate: past the queue, before the job.
	pool := stubWorkerPool(t, stubStopMidJob)
	data := testkit.PDF("first page text", "second page text", "third page text")
	// A warm worker in the pool, so acquisition never consults the context and
	// the cut lands where this test says it does. The stub answers this job.
	_, _, err := Read(context.Background(), nil, data, testPDFLimits)
	require.NoError(t, err)
	require.Len(t, pool.idle, 1)

	// A short job timeout, so a job that does reach the worker fails this test
	// in seconds rather than half a minute.
	limits := testPDFLimits
	limits.Timeout = time.Second
	cut := &errAfter{Context: context.Background(), limit: 1}
	pages, gotCut, extractTime, err := ReadTimed(cut, nil, data, limits)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, pages, "an aborted scan must return no content (determinism)")
	assert.Zero(t, gotCut)
	assert.Positive(t, extractTime, "the abort must land after acquisition, not on the pre-pool gate")
	assert.Len(t, pool.idle, 1, "the worker must go back to the pool untouched, without the job")
}

func TestReadPDFConcurrentBatch(t *testing.T) {
	// Double-checked lazy init plus pool under concurrency: more goroutines
	// than the pool has workers.
	data := testkit.PDF("concurrent page")
	done := make(chan error, 12)
	for i := 0; i < 12; i++ {
		go func() {
			pages, _, err := Read(context.Background(), nil, data, testPDFLimits)
			if err == nil && (len(pages) != 1 || !strings.Contains(string(pages[0]), "concurrent")) {
				err = fmt.Errorf("bad extraction: %q", pages)
			}
			done <- err
		}()
	}
	for i := 0; i < 12; i++ {
		assert.NoError(t, <-done)
	}
}

// stubWorkerPool is singleWorkerPool with the misbehaving worker of the given
// kind. The environment is set before any worker starts, so every child of this
// pool is the stub.
func stubWorkerPool(t *testing.T, kind string) *pdfWorkerPool {
	t.Helper()
	t.Setenv(pdfStubEnv, kind)
	return singleWorkerPool(t)
}

func TestPDFWorkerCrashIsRetriedOnAnotherWorker(t *testing.T) {
	// One dead worker is not yet a verdict: the document goes to another one,
	// and a worker that answers there is what the caller gets.
	t.Setenv(pdfStubMarkerEnv, filepath.Join(t.TempDir(), "died"))
	pool := stubWorkerPool(t, stubDieOnce)

	pages, _, err := Read(context.Background(), nil, testkit.PDF("retried page"), testPDFLimits)
	require.NoError(t, err, "the retry on another worker must answer for the crashed one")
	require.Len(t, pages, 1)
	assert.Equal(t, "stub page", string(pages[0]))
	assert.Len(t, pool.idle, 1, "the worker that answered goes back to the pool")
}

func TestPDFWorkerDeathIsCrash(t *testing.T) {
	// The retry on another worker dies too: that is the verdict.
	stubWorkerPool(t, stubDieMidJob)
	_, _, err := Read(context.Background(), nil, testkit.PDF("text"), testPDFLimits)
	assert.ErrorIs(t, err, ErrCrashed)
}

func TestPDFWorkerDeadlineKillsWedgedWorker(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: runs without -short (merge gate, CI)")
	}
	pool := singleWorkerPool(t)
	data := testkit.PDF("wedged worker page")

	pages, _, err := Read(context.Background(), nil, data, testPDFLimits)
	require.NoError(t, err)
	require.Len(t, pages, 1)

	// SIGSTOP stands in for a worker wedged inside wasm: it answers nothing and
	// never reaches its own deadline, so only the parent's SIGKILL gets the
	// call back - which is what the grace past the job timeout is for.
	w := <-pool.idle
	require.NoError(t, w.cmd.Process.Signal(syscall.SIGSTOP))
	pool.idle <- w

	limits := testPDFLimits
	limits.Timeout = 50 * time.Millisecond
	done := readPDFAsync(context.Background(), data, limits)
	select {
	case got := <-done:
		assert.ErrorIs(t, got.err, ErrTimeout)
		assert.Nil(t, got.pages, "a killed extraction must return no partial content (determinism)")
		assert.Zero(t, got.cut)
	case <-time.After(limits.Timeout + config.PDFWorkerGrace + 5*time.Second):
		t.Fatal("Read never returned: the wedged worker was not killed")
	}

	pages, _, err = Read(context.Background(), nil, data, testPDFLimits)
	assert.NoError(t, err)
	assert.Len(t, pages, 1)
}
