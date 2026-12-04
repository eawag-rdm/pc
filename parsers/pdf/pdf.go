// Package pdf extracts the text of PDF documents in worker processes that run
// PDFium (WebAssembly, or native with the pdfium_native build tag): the pool
// re-executes the running binary, so every main calls RunWorker first.
package pdf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// Limits bounds PDF text extraction. Like config.Limits it fails closed:
// non-positive limits mean nothing is extracted.
type Limits struct {
	MaxFileBytes int64
	MaxPages     int
	MaxPageText  int64 // text read of each page; the rest of the page is cut
	Timeout      time.Duration
}

// magic / MagicWindow: PDFium accepts the "%PDF" magic at any offset up
// to 1024, so 1028 bytes is the exact window - verified against the engine at
// both boundaries (offset 1024 parses, 1025 does not).
var magic = []byte("%PDF")

// HasMagic reports whether the first MagicWindow bytes of b hold the PDF magic.
func HasMagic(b []byte) bool { return bytes.Contains(b[:min(len(b), MagicWindow)], magic) }

const MagicWindow = 1028

var (
	// ErrTimeout marks extraction hitting the wall-time backstop. No
	// partial content is returned - partial-on-timeout would make findings
	// depend on machine speed.
	ErrTimeout = errors.New("pdf extraction timed out")
	// ErrTooLarge marks documents rejected by the size gate before any extraction work.
	ErrTooLarge = errors.New("pdf too large")
	// ErrTooManyPages marks documents past the page ceiling. Nothing is
	// extracted: a page cap that truncated would report a long document as
	// scanned when most of it never was.
	ErrTooManyPages = errors.New("pdf has too many pages")
	// ErrRuntime marks an engine that could not serve the document.
	ErrRuntime = errors.New("pdf engine unavailable")
	// ErrCrashed marks a worker that died after the whole job was
	// written to it - a small job landing in the pipe buffer counts - and, time
	// permitting, another worker that did the same on the retry.
	ErrCrashed = errors.New("pdf worker crashed")
)

// errPDFCancelled stands in when a context reports itself done without an
// error of its own: an abandoned extraction must never return as content-free
// success, and callers match the cancellation rather than this text.
var errPDFCancelled = fmt.Errorf("%w: pdf extraction abandoned", context.Canceled)

// ctxCause is ctx.Err() with a guaranteed non-nil result: a Done channel that
// closed without an error must not surface as success with no content.
func ctxCause(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errPDFCancelled
}

// Read extracts the text of each page, one entry per page in document order;
// callers scan the pages joined into one body.
func Read(ctx context.Context, logger *model.Logger, data []byte, limits Limits) (pages [][]byte, cut Cut, err error) {
	pages, cut, _, err = ReadTimed(ctx, logger, data, limits)
	return pages, cut, err
}

// pdfExchange is one job's trip over the wire: the worker's answer, or the
// stream error that ended it.
type pdfExchange struct {
	res pdfResult
	err error
}

// ReadTimed additionally reports how long extraction itself took, EXCLUDING
// the pool wait.
func ReadTimed(ctx context.Context, logger *model.Logger, data []byte, limits Limits) (pages [][]byte, cut Cut, extractTime time.Duration, err error) {
	if err := preflight(ctx, data, limits); err != nil {
		return nil, Cut{}, 0, err
	}
	pool, err := pdfPool()
	if err != nil {
		return nil, Cut{}, 0, fmt.Errorf("%w: %v", ErrRuntime, err)
	}

	timeout := limits.Timeout
	if timeout <= 0 {
		timeout = config.PDFTimeout
	}
	return readRetried(ctx, logger, pool, data, limits, timeout)
}

// preflight turns a document away before the pool: an oversized one must not be what first
// starts a worker, nor cross a pipe to be rejected on the far side (config.PDFInputMax is the
// sandbox backstop), and a caller that has given up must not pay for runtime init or a worker.
func preflight(ctx context.Context, data []byte, limits Limits) error {
	if limits.MaxPages <= 0 || limits.MaxPageText <= 0 || limits.MaxFileBytes <= 0 {
		return fmt.Errorf("pdf limits must be positive")
	}
	if int64(len(data)) > min(limits.MaxFileBytes, config.PDFInputMax) {
		return ErrTooLarge
	}
	return ctx.Err()
}

// readRetried reads on one worker and after a crash once more on another, within what is left
// of the timeout: one dead worker proves less than two. A retry that found no worker in its time
// leaves the crash as the verdict, unless the caller's context has ended: that outranks both.
func readRetried(ctx context.Context, logger *model.Logger, pool *pdfWorkerPool, data []byte, limits Limits, timeout time.Duration) (pages [][]byte, cut Cut, extractTime time.Duration, err error) {
	pages, cut, extractTime, err = readPDFOnce(ctx, logger, pool, data, limits, timeout, time.Time{})
	if errors.Is(err, ErrCrashed) {
		if remaining := timeout - extractTime; remaining > pool.timings.grace {
			retryStart := time.Now()
			retryPages, retryCut, _, retryErr := readPDFOnce(ctx, logger, pool, data, limits, remaining, retryStart)
			extractTime += time.Since(retryStart)
			switch {
			case !errors.Is(retryErr, context.DeadlineExceeded):
				pages, cut, err = retryPages, retryCut, retryErr
			case ctx.Err() != nil:
				err = ctx.Err()
			}
		}
	}
	return pages, cut, extractTime, err
}

// readPDFOnce is one attempt on one worker; timeout is the document's, or for a retry what is left of it.
func readPDFOnce(ctx context.Context, logger *model.Logger, pool *pdfWorkerPool, data []byte, limits Limits, timeout time.Duration, since time.Time) (pages [][]byte, cut Cut, extractTime time.Duration, err error) {
	w, err := acquireWorker(ctx, logger, pool, timeout, since)
	if err != nil {
		return nil, Cut{}, 0, err
	}
	start := time.Now()
	timeout = heldTimeout(timeout, since, start)

	// The pre-flight gate is stale once a worker is held: a context that ended while we queued must not pay for a parse.
	if cerr := ctx.Err(); cerr != nil {
		pool.release(w) // untouched, so still fit for the next job
		return nil, Cut{}, time.Since(start), cerr
	}

	done := exchange(w, pdfJob{
		Data:         data,
		MaxPages:     limits.MaxPages,
		MaxPageText:  limits.MaxPageText,
		TimeoutNanos: int64(timeout),
	})
	timer := time.NewTimer(answerWait(timeout, pool.timings.grace, len(data)))
	defer timer.Stop()

	select {
	case ex := <-done:
		pool.handBack(w, ex, len(data), logger)
		// Answer and cancellation can both be ready: the cancellation outranks the answer, decided here, not by scheduling.
		if cerr := ctx.Err(); cerr != nil {
			return nil, Cut{}, time.Since(start), cerr
		}
		if ex.err != nil {
			return nil, Cut{}, time.Since(start), ex.err
		}
		return ex.res.Pages, ex.res.Cut, time.Duration(ex.res.ExtractNanos), pdfErrFromWire(ex.res.ErrCode, ex.res.Detail)
	case <-ctx.Done():
		cerr := ctxCause(ctx)
		settleCancelled(pool, w, done, len(data), logger)
		return nil, Cut{}, time.Since(start), cerr
	case <-timer.C:
		pool.discard(w, "killed: no answer within the job timeout", logger)
		<-done
		return nil, Cut{}, time.Since(start), ErrTimeout
	}
}

// acquireWorker waits for a worker: a first attempt on the caller's context alone, a retry until
// its deadline less the grace. A pool that failed for its own reasons around a cancellation is
// named beside the cancellation, which would otherwise hide it.
func acquireWorker(ctx context.Context, logger *model.Logger, pool *pdfWorkerPool, timeout time.Duration, since time.Time) (*pdfWorker, error) {
	acquireCtx, cancel := ctx, func() {}
	if !since.IsZero() {
		acquireCtx, cancel = context.WithDeadline(ctx, since.Add(timeout-pool.timings.grace))
	}
	w, err := pool.acquire(acquireCtx, logger)
	cancel()
	if err == nil {
		return w, nil
	}
	if cerr := ctx.Err(); cerr != nil {
		if errors.Is(err, cerr) {
			return nil, cerr
		}
		return nil, fmt.Errorf("%w (worker: %v)", cerr, err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, err
	}
	return nil, fmt.Errorf("%w: %v", ErrRuntime, err)
}

// heldTimeout is the job's timeout once a worker is held at start. A first attempt's clock
// starts only then, for the same reason its acquisition waits on the caller's context alone;
// a retry's wait is taken out of its timeout.
func heldTimeout(timeout time.Duration, since, start time.Time) time.Duration {
	if !since.IsZero() {
		timeout -= start.Sub(since)
	}
	return timeout
}

// exchange runs the job's trip over the wire on its own goroutine, so a wedged worker cannot
// pin the caller: a job too big for the pipe buffer blocks until the worker reads it, and the
// answer blocks until it replies.
func exchange(w *pdfWorker, job pdfJob) <-chan pdfExchange {
	done := make(chan pdfExchange, 1)
	go func() {
		if werr := w.writeJob(job); werr != nil {
			done <- pdfExchange{err: fmt.Errorf("%w: %v", ErrRuntime, werr)}
			return
		}
		var res pdfResult
		if rerr := w.dec.Decode(&res); rerr != nil {
			cause := ErrRuntime
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
				cause = ErrCrashed
			}
			done <- pdfExchange{err: fmt.Errorf("%w: %v", cause, rerr)}
			return
		}
		done <- pdfExchange{res: res}
	}()
	return done
}

// answerWait is how long the answer may take from the job write, not from acquisition: the
// worker greeted the parent before it was handed out, so only the extraction and the document's
// trip through the pipe are inside. Past it the worker is stuck: nothing but the signal ends it.
func answerWait(timeout, grace time.Duration, size int) time.Duration {
	return timeout + grace + time.Duration(size)*time.Second/config.PDFPipeRate
}

// settleCancelled ends a cancelled job's worker. The content is discarded either way, but an
// answer already on its way keeps the worker: a cancelled request is routine and must not cost
// a process. Only a worker still silent after the grace is killed.
func settleCancelled(pool *pdfWorkerPool, w *pdfWorker, done <-chan pdfExchange, size int, logger *model.Logger) {
	select {
	case ex := <-done:
		pool.handBack(w, ex, size, logger)
	case <-time.After(pool.timings.grace):
		pool.retire(w)
		<-done
	}
}
