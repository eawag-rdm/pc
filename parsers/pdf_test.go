package parsers

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// TestMain asserts the lazy-init guarantee before any test runs, so -shuffle and -run cannot
// hide it: a run that never sees a PDF must never start the wasm runtime.
func TestMain(m *testing.M) {
	// The pool starts workers by re-executing this binary, so the child must run a worker loop,
	// not the suite. handlePDFStubWorker serves the children a test asks to misbehave.
	handlePDFStubWorker()
	HandlePDFWorkerSentinel()
	if pdfRuntimeInitialized() {
		fmt.Fprintln(os.Stderr, "FAIL: PDF runtime initialized before any test ran - lazy-init guarantee broken (package-level init touched the pool)")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

var testPDFLimits = pdfLimits{MaxFileBytes: 5 * 1024 * 1024, MaxPages: 500, MaxPageText: 1 << 20, Timeout: 30 * time.Second}

func TestReadPDFExtractsPerPageText(t *testing.T) {
	data := testkit.PDF("alpha secret on page one", "beta token on page two")
	pages, cut, err := readPDF(context.Background(), nil, data, testPDFLimits)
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
	pages, cut, err := readPDF(context.Background(), nil, data, limits)
	assert.ErrorIs(t, err, errPDFTooManyPages)
	assert.Nil(t, pages, "no page may be extracted from an over-length document")
	assert.Zero(t, cut)

	// Exactly at the ceiling is still scanned in full.
	limits.MaxPages = 5
	pages, cut, err = readPDF(context.Background(), nil, data, limits)
	assert.NoError(t, err)
	assert.Zero(t, cut)
	assert.Len(t, pages, 5)
}

func TestReadPDFFileSizeGate(t *testing.T) {
	data := testkit.PDF("some text")
	limits := testPDFLimits
	limits.MaxFileBytes = int64(len(data)) - 1
	_, _, err := readPDF(context.Background(), nil, data, limits)
	assert.ErrorIs(t, err, errPDFTooLarge)

	limits.MaxFileBytes = int64(len(data)) // exactly at the gate passes
	pages, _, err := readPDF(context.Background(), nil, data, limits)
	assert.NoError(t, err)
	assert.Len(t, pages, 1)
}

func TestReadPDFTextCapPerPage(t *testing.T) {
	long := "word " + strings.Repeat("filler ", 50)
	data := testkit.PDF("intro", long, "secret on page three", long)
	limits := testPDFLimits
	limits.MaxPageText = 24
	pages, cut, err := readPDF(context.Background(), nil, data, limits)
	require.NoError(t, err)
	assert.Equal(t, pdfCut{First: 2, Pages: 2}, cut)
	s, _ := pdfTextSkip(totalTextLen(pages), cut, limits)
	assert.Equal(t, model.Cause{Reason: model.ReasonPDFPagesTruncated, Limit: 24, Page: 2, More: 1}, s)
	require.Len(t, pages, 4)
	assert.Len(t, pages[1], 24, "the long page is read up to the cap")
	assert.Contains(t, string(pages[2]), "secret on page three", "the pages after a cut one are read")
}

func TestReadPDFDamagedMiddlePageKeepsIndexes(t *testing.T) {
	// Middle Kids entry points at a nonexistent object. Whether PDFium
	// surfaces that as a load error or as an empty page, the damaged page
	// must keep a placeholder so later pages keep their index.
	data := testkit.PDF("first page text", "second page text", "third page text")
	data = bytes.Replace(data, []byte("/Kids [3 0 R 5 0 R 7 0 R]"), []byte("/Kids [3 0 R 99 0 R 7 0 R]"), 1)
	pages, cut, err := readPDF(context.Background(), nil, data, testPDFLimits)
	assert.NoError(t, err)
	assert.Zero(t, cut)
	assert.Len(t, pages, 3)
	assert.Empty(t, pages[1])
	assert.Contains(t, string(pages[2]), "third page", "damaged page 2 must not shift page 3's index")
}

func TestReadPDFMalformed(t *testing.T) {
	// Magic present, body garbage: must error cleanly, never hang or crash.
	junk := append([]byte("%PDF-1.4\n"), bytes.Repeat([]byte{0x42, 0x00, 0x13}, 4096)...)
	_, _, err := readPDF(context.Background(), nil, junk, testPDFLimits)
	assert.Error(t, err)

	_, _, err = readPDF(context.Background(), nil, []byte("not a pdf at all"), testPDFLimits)
	assert.Error(t, err)
}

func TestReadPDFFailClosedLimits(t *testing.T) {
	data := testkit.PDF("text")
	_, _, err := readPDF(context.Background(), nil, data, pdfLimits{MaxFileBytes: 1 << 20, MaxPages: 0, MaxPageText: 1024})
	assert.Error(t, err)
	_, _, err = readPDF(context.Background(), nil, data, pdfLimits{MaxFileBytes: 1 << 20, MaxPages: 10, MaxPageText: 0})
	assert.Error(t, err)
	_, _, err = readPDF(context.Background(), nil, data, pdfLimits{MaxFileBytes: 0, MaxPages: 10, MaxPageText: 1024})
	assert.Error(t, err, "a zero size limit must fail closed, never mean unlimited")
}

func TestReadPDFTooLargeFailsFast(t *testing.T) {
	// The zeroed pages are never touched: readPDF must reject on length
	// alone, before any runtime init or extraction work.
	data := make([]byte, maxPDFInputBytes+1)
	_, _, err := readPDF(context.Background(), nil, data, testPDFLimits)
	assert.ErrorIs(t, err, errPDFTooLarge)
}

func TestReadPDFTimeoutDiscardsContent(t *testing.T) {
	// A 1 ns budget is spent before the worker's first deadline check, so the outcome is
	// deterministic however extraction is scheduled, and the worker ends it inside the job.
	data := testkit.PDF("timeout page one", "timeout page two")
	limits := testPDFLimits
	limits.Timeout = time.Nanosecond
	pages, cut, err := readPDF(context.Background(), nil, data, limits)
	assert.ErrorIs(t, err, errPDFTimeout)
	assert.Nil(t, pages, "timeout must discard partial content (determinism)")
	assert.Zero(t, cut)
}

// The three shapes that matter: per-job worker overhead (one page), extraction throughput
// (50 pages), and the near-gate document, the pipe cost at the shipped admission limit.
// Allocations count the parent only; extraction runs in another process.
func benchmarkReadPDF(b *testing.B, data []byte) {
	// Warm the pool outside the measurement: the first call starts a worker
	// process, which is not what any of these benchmarks is about.
	if _, _, err := readPDF(context.Background(), nil, data, testPDFLimits); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := readPDF(context.Background(), nil, data, testPDFLimits); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkPDFPages(pageCount int) []byte {
	texts := make([]string, pageCount)
	for i := range texts {
		texts[i] = strings.Repeat("benchmark page text with several words ", 20)
	}
	return testkit.PDF(texts...)
}

func BenchmarkReadPDF50Pages(b *testing.B) { benchmarkReadPDF(b, benchmarkPDFPages(50)) }

// unusedPDFPool stands in for the worker pool where a test must not extract
// anything: nothing is started until a job asks for a worker, so an unused
// pool costs two channels.
func unusedPDFPool(t *testing.T) *pdfWorkerPool {
	t.Helper()
	pool := newPDFWorkerPool("", 1, testPDFPoolTimings())
	t.Cleanup(pool.Close)
	return pool
}

// readOutcome is one readPDF return, so a test can wait on the call with a
// bound instead of hanging the suite when a worker is never killed.
type readOutcome struct {
	pages [][]byte
	cut   pdfCut
	err   error
}

func readPDFAsync(ctx context.Context, data []byte, limits pdfLimits) <-chan readOutcome {
	done := make(chan readOutcome, 1)
	go func() {
		pages, cut, err := readPDF(ctx, nil, data, limits)
		done <- readOutcome{pages: pages, cut: cut, err: err}
	}()
	return done
}

// savePDFRuntime hijacks the package-level runtime the real-PDF tests share,
// so its callers must never run parallel.
func savePDFRuntime(t *testing.T) {
	t.Helper()
	savedInit, savedBase := initFn, pdfInitCooldown
	savedReady := pdfRuntime.ready.Load()
	pdfRuntime.mu.Lock()
	savedPool, savedErr := pdfRuntime.pool, pdfRuntime.err
	savedAttempt, savedCooldown := pdfRuntime.lastAttempt, pdfRuntime.cooldown
	pdfRuntime.mu.Unlock()
	t.Cleanup(func() {
		initFn, pdfInitCooldown = savedInit, savedBase
		pdfRuntime.mu.Lock()
		pdfRuntime.pool, pdfRuntime.err = savedPool, savedErr
		pdfRuntime.lastAttempt, pdfRuntime.cooldown = savedAttempt, savedCooldown
		pdfRuntime.mu.Unlock()
		pdfRuntime.ready.Store(savedReady)
	})
}

// resetPDFRuntime starts from an uninitialized runtime whatever earlier tests
// left behind.
func resetPDFRuntime() {
	pdfRuntime.ready.Store(nil)
	pdfRuntime.mu.Lock()
	defer pdfRuntime.mu.Unlock()
	pdfRuntime.pool, pdfRuntime.err = nil, nil
	pdfRuntime.lastAttempt, pdfRuntime.cooldown = time.Time{}, 0
}

// pdfRuntimeInitialized reports whether the lazy runtime was ever started,
// failed attempts included: every attempt stamps lastAttempt.
func pdfRuntimeInitialized() bool {
	pdfRuntime.mu.Lock()
	defer pdfRuntime.mu.Unlock()
	return !pdfRuntime.lastAttempt.IsZero()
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
	pages, cut, err := readPDF(ctx, nil, testkit.PDF("never extracted"), testPDFLimits)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, pages)
	assert.Zero(t, cut)
	assert.Equal(t, 0, calls, "a cancelled call must not reach the pool at all")
}

// errAfter reports itself cancelled from the n-th Err() call on. readPDF consults ctx at fixed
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
	_, _, err := readPDF(context.Background(), nil, data, testPDFLimits)
	require.NoError(t, err)
	require.Len(t, pool.idle, 1)

	// A short job timeout, so a job that does reach the worker fails this test
	// in seconds rather than half a minute.
	limits := testPDFLimits
	limits.Timeout = time.Second
	cut := &errAfter{Context: context.Background(), limit: 1}
	pages, gotCut, extractTime, err := readPDFTimed(cut, nil, data, limits)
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
			pages, _, err := readPDF(context.Background(), nil, data, testPDFLimits)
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
