// Package pdf extracts the text of PDF documents in worker processes that run
// PDFium on wasm: the pool re-executes the running binary, so every main calls
// RunWorker first.
package pdf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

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

// DefaultTimeout backstops a single file's extraction; deliberately a
// constant, not config - a knob would tune nondeterminism into the scan.
const DefaultTimeout = 30 * time.Second

// magic / MagicWindow: PDFium accepts the "%PDF" magic at any offset up
// to 1024, so 1028 bytes is the exact window - verified against the engine at
// both boundaries (offset 1024 parses, 1025 does not).
var magic = []byte("%PDF")

// HasMagic reports whether b holds the PDF magic.
func HasMagic(b []byte) bool { return bytes.Contains(b, magic) }

const MagicWindow = 1028

// pdfWasmMemoryLimitPages caps each sandbox instance at 1 GiB (64 KiB pages).
const pdfWasmMemoryLimitPages = 16384

// maxPDFInputBytes rejects documents that cannot fit the wasm sandbox
// alongside pdfium's working set (512 MiB, half the memory ceiling).
// Callers with the size at hand can gate before reading the file at all.
const maxPDFInputBytes = pdfWasmMemoryLimitPages * 65536 / 2

var (
	// ErrTimeout marks extraction hitting the wall-time backstop. No
	// partial content is returned - partial-on-timeout would make findings
	// depend on machine speed.
	ErrTimeout = errors.New("pdf extraction timed out")
	// ErrTooLarge marks documents rejected by the size gate before any
	// extraction work (distinct ack: "parse error" would mislead).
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
	if limits.MaxPages <= 0 || limits.MaxPageText <= 0 || limits.MaxFileBytes <= 0 {
		return nil, Cut{}, 0, fmt.Errorf("pdf limits must be positive")
	}
	// Before the pool: an oversized document must not be what first starts a
	// worker, nor cross a pipe to be rejected on the far side. maxPDFInputBytes
	// is the sandbox backstop; the configured gate is normally far stricter.
	if int64(len(data)) > min(limits.MaxFileBytes, maxPDFInputBytes) {
		return nil, Cut{}, 0, ErrTooLarge
	}
	// Checked before the pool: a caller that has already given up must not pay
	// for runtime init or occupy a worker.
	if cerr := ctx.Err(); cerr != nil {
		return nil, Cut{}, 0, cerr
	}
	pool, err := pdfPool()
	if err != nil {
		return nil, Cut{}, 0, fmt.Errorf("%w: %v", ErrRuntime, err)
	}

	timeout := limits.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	pages, cut, extractTime, err = readPDFOnce(ctx, logger, pool, data, limits, timeout, time.Time{})
	// One dead worker proves less than two: the document gets one more on
	// another worker, within what is left of its timeout after the first
	// attempt.
	if errors.Is(err, ErrCrashed) {
		if remaining := timeout - extractTime; remaining > pool.timings.grace {
			retryStart := time.Now()
			retryPages, retryCut, _, retryErr := readPDFOnce(ctx, logger, pool, data, limits, remaining, retryStart)
			extractTime += time.Since(retryStart)
			// A retry that found no worker in its time leaves the crash as the
			// verdict, unless the caller's context has ended: that outranks both.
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

// readPDFOnce is one attempt on one worker, with timeout the document's
// timeout, or for a retry what is left of it.
func readPDFOnce(ctx context.Context, logger *model.Logger, pool *pdfWorkerPool, data []byte, limits Limits, timeout time.Duration, since time.Time) (pages [][]byte, cut Cut, extractTime time.Duration, err error) {
	acquireCtx, cancel := ctx, func() {}
	if !since.IsZero() {
		acquireCtx, cancel = context.WithDeadline(ctx, since.Add(timeout-pool.timings.grace))
	}
	w, err := pool.acquire(acquireCtx, logger)
	cancel()
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			if errors.Is(err, cerr) {
				return nil, Cut{}, 0, cerr
			}
			// A pool that failed for its own reasons around a cancellation
			// would otherwise be invisible.
			return nil, Cut{}, 0, fmt.Errorf("%w (worker: %v)", cerr, err)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, Cut{}, 0, err
		}
		return nil, Cut{}, 0, fmt.Errorf("%w: %v", ErrRuntime, err)
	}
	// A first attempt's clock starts only once a worker is held, for the same
	// reason its acquisition waits on the caller's context alone; a retry's wait
	// is taken out of its timeout here.
	start := time.Now()
	if !since.IsZero() {
		timeout -= start.Sub(since)
	}

	// The pre-flight gate is stale by the time a worker is held: a context that
	// ended while we queued must not pay for a document parse.
	if cerr := ctx.Err(); cerr != nil {
		pool.release(w) // untouched, so still fit for the next job
		return nil, Cut{}, time.Since(start), cerr
	}

	job := pdfJob{
		Data:         data,
		MaxPages:     limits.MaxPages,
		MaxPageText:  limits.MaxPageText,
		TimeoutNanos: int64(timeout),
	}
	// The exchange runs on its own goroutine so a wedged worker cannot pin the
	// caller: a job too big for the pipe buffer blocks until the worker reads
	// it, and the answer blocks until it replies.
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
	// From the job write, not from acquisition: the worker greeted the parent
	// before it was handed out, so nothing but the extraction and the
	// document's own trip through the pipe is inside this.
	timer := time.NewTimer(timeout + pool.timings.grace + time.Duration(len(data))*time.Second/(64<<20))
	defer timer.Stop()

	select {
	case ex := <-done:
		pool.handBack(w, ex, len(data), logger)
		// The answer and the cancellation can both be ready here, and the select
		// above would report either: the cancellation outranks the extraction's
		// own outcome, so it is decided here rather than by scheduling.
		if cerr := ctx.Err(); cerr != nil {
			return nil, Cut{}, time.Since(start), cerr
		}
		if ex.err != nil {
			return nil, Cut{}, time.Since(start), ex.err
		}
		return ex.res.Pages, ex.res.Cut, time.Duration(ex.res.ExtractNanos), pdfErrFromWire(ex.res.ErrCode, ex.res.Detail)
	case <-ctx.Done():
		cerr := ctxCause(ctx)
		// The content is discarded either way, but an answer already on its way
		// keeps the worker: a cancelled request is routine, and must not cost a
		// process. Only a worker still silent after the grace is killed.
		select {
		case ex := <-done:
			pool.handBack(w, ex, len(data), logger)
		case <-time.After(pool.timings.grace):
			pool.retire(w)
			<-done
		}
		return nil, Cut{}, time.Since(start), cerr
	case <-timer.C:
		// Past its own deadline plus the grace, the worker is not extracting
		// any more, it is stuck: nothing but the signal ends it.
		pool.discard(w, "killed: no answer within the job timeout", logger)
		<-done
		return nil, Cut{}, time.Since(start), ErrTimeout
	}
}
