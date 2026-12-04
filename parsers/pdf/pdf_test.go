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
	data := testkit.PDF("page one text", "page two text", "page three hidden", "page four hidden", "page five hidden")
	limits := testPDFLimits
	limits.MaxPages = 2
	pages, cut, err := Read(context.Background(), nil, data, limits)
	assert.ErrorIs(t, err, ErrTooManyPages)
	assert.Nil(t, pages, "no page may be extracted from an over-length document")
	assert.Zero(t, cut)

	limits.MaxPages = 5
	pages, cut, err = Read(context.Background(), nil, data, limits)
	assert.NoError(t, err)
	assert.Zero(t, cut)
	assert.Len(t, pages, 5)
}

func TestReadPDFDamagedMiddlePageKeepsIndexes(t *testing.T) {
	data := testkit.PDF("first page text", "second page text", "third page text")
	data = bytes.Replace(data, []byte("/Kids [3 0 R 5 0 R 7 0 R]"), []byte("/Kids [3 0 R 99 0 R 7 0 R]"), 1)
	pages, cut, err := Read(context.Background(), nil, data, testPDFLimits)
	assert.NoError(t, err)
	assert.Zero(t, cut)
	assert.Len(t, pages, 3)
	assert.Empty(t, pages[1])
	assert.Contains(t, string(pages[2]), "third page", "damaged page 2 must not shift page 3's index")
}

func TestReadPDFTimeoutDiscardsContent(t *testing.T) {
	// 1 ns is spent before the worker's first deadline check: the outcome does not depend on timing.
	data := testkit.PDF("timeout page one", "timeout page two")
	limits := testPDFLimits
	limits.Timeout = time.Nanosecond
	pages, cut, err := Read(context.Background(), nil, data, limits)
	assert.ErrorIs(t, err, ErrTimeout)
	assert.Nil(t, pages, "timeout must discard partial content (determinism)")
	assert.Zero(t, cut)
}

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

// errAfter reports itself cancelled after limit Err() calls; Done() stays the
// embedded context's, so only Err() sees the cut.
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
	pool := stubWorkerPool(t, stubStopMidJob)
	data := testkit.PDF("first page text", "second page text", "third page text")
	// A warm worker, so acquisition never consults the context.
	_, _, err := Read(context.Background(), nil, data, testPDFLimits)
	require.NoError(t, err)
	require.Len(t, pool.idle, 1)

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
	// More goroutines than workers: the only concurrent use of the pool.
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

// stubWorkerPool is singleWorkerPool whose worker is the stub of kind.
func stubWorkerPool(t *testing.T, kind string) *pdfWorkerPool {
	t.Helper()
	t.Setenv(pdfStubEnv, kind)
	return singleWorkerPool(t)
}

func TestPDFWorkerCrash(t *testing.T) {
	t.Run("one crash is retried on another worker", func(t *testing.T) {
		t.Setenv(pdfStubMarkerEnv, filepath.Join(t.TempDir(), "died"))
		pool := stubWorkerPool(t, stubDieOnce)
		pages, _, err := Read(context.Background(), nil, testkit.PDF("retried page"), testPDFLimits)
		require.NoError(t, err)
		assert.Equal(t, [][]byte{[]byte("stub page")}, pages)
		assert.Len(t, pool.idle, 1, "the worker that answered goes back to the pool")
	})
	t.Run("a second crash is the verdict", func(t *testing.T) {
		stubWorkerPool(t, stubDieMidJob)
		_, _, err := Read(context.Background(), nil, testkit.PDF("text"), testPDFLimits)
		assert.ErrorIs(t, err, ErrCrashed)
	})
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

	// SIGSTOP stands in for a worker wedged inside pdfium: only the parent's kill ends it.
	w := <-pool.idle
	require.NoError(t, w.cmd.Process.Signal(syscall.SIGSTOP))
	// The stop lands later than the signal is sent: under load the worker could still answer a job.
	var status syscall.WaitStatus
	_, err = syscall.Wait4(w.cmd.Process.Pid, &status, syscall.WUNTRACED, nil)
	require.NoError(t, err)
	require.True(t, status.Stopped())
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

func TestReadPDFInitFailure(t *testing.T) {
	savePDFRuntime(t)
	resetPDFRuntime()
	initFn = func() (*pdfWorkerPool, error) { return nil, errors.New("wasm init failed") }
	_, _, err := Read(context.Background(), nil, testkit.PDF("text"), testPDFLimits)
	assert.ErrorIs(t, err, ErrRuntime, "an engine that cannot start must be reported as unavailable")
}
