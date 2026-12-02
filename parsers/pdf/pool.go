package pdf

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eawag-rdm/pc/model"
)

// pdfWorkerGrace is the slack the parent gives a worker on both ends of a job.
const pdfWorkerGrace = time.Second

// pdfHelloTimeout bounds the wait for a new worker's greeting. Generous
// because the first worker on a machine compiles the wasm module, which costs
// seconds where a warm start costs milliseconds.
const pdfHelloTimeout = 30 * time.Second

// pdfWorkerIdleTimeout retires a worker unused for this long, and
// pdfIdleSweepEvery is how often that is checked - so a worker outlives its
// last job by between one and two of these.
const (
	pdfWorkerIdleTimeout = 60 * time.Second
	pdfIdleSweepEvery    = 60 * time.Second
)

// pdfSpawnBackoff is the first window in which a pool that could not start a
// worker refuses to try again, doubling per consecutive failure up to
// pdfSpawnBackoffMax.
const (
	pdfSpawnBackoff    = 60 * time.Second
	pdfSpawnBackoffMax = time.Hour
)

// pdfRecycleInputBytes / pdfRecycleTextBytes retire a worker after an outsized
// document: its wasm memory and its own heap stay at the high-water mark for
// the life of the process, where a warm respawn costs ~57 ms.
const (
	pdfRecycleInputBytes = 4 << 20
	pdfRecycleTextBytes  = 16 << 20
)

// pdfWorkerLogBytes bounds the tail of worker stderr the parent keeps per
// worker, so a chatty child cannot grow the parent's heap.
const pdfWorkerLogBytes = 8 << 10

// errPDFPoolClosed ends jobs that arrive after the shutdown drained the pool.
var errPDFPoolClosed = errors.New("pdf worker pool is closed")

// pdfInitCooldown is the delay before a failed runtime init is retried; it
// doubles per consecutive failure up to pdfInitCooldownMax.
var pdfInitCooldown = 60 * time.Second

const pdfInitCooldownMax = time.Hour

// pdfRuntime is the lazily-initialized shared worker pool. A run without PDFs
// never pays for it.
var pdfRuntime struct {
	ready       atomic.Pointer[pdfWorkerPool] // fast path: no mutex once initialized
	mu          sync.Mutex
	pool        *pdfWorkerPool
	err         error
	lastAttempt time.Time
	cooldown    time.Duration
}

// initFn builds the pool; a var so tests can inject init failures.
var initFn = defaultInit

// pdfPool is on the hot path (once per PDF, from GOMAXPROCS workers), so the
// initialized case must stay lock-free: only the retry path takes the mutex.
func pdfPool() (*pdfWorkerPool, error) {
	if p := pdfRuntime.ready.Load(); p != nil {
		return p, nil
	}
	return pdfPoolSlow()
}

func pdfPoolSlow() (*pdfWorkerPool, error) {
	pdfRuntime.mu.Lock()
	defer pdfRuntime.mu.Unlock()

	// Another goroutine may have won the race while we waited.
	if pdfRuntime.err == nil && pdfRuntime.pool != nil {
		return pdfRuntime.pool, nil
	}
	if pdfRuntime.err != nil && time.Since(pdfRuntime.lastAttempt) < pdfRuntime.cooldown {
		return nil, pdfRuntime.err
	}

	pool, err := initFn()
	// Stamped after the attempt: a slow init must not burn its own cooldown
	// (a failure taking longer than the window would be retried immediately).
	pdfRuntime.lastAttempt = time.Now()
	if err == nil && pool == nil {
		err = errors.New("pdf runtime returned no pool")
	}
	if err != nil {
		pdfRuntime.err = err
		pdfRuntime.cooldown = min(max(2*pdfRuntime.cooldown, pdfInitCooldown), pdfInitCooldownMax)
		return nil, err
	}
	// Clear the memoized failure and the backoff: a retry that succeeded must
	// not keep serving the stale error, nor mis-arm a future re-init.
	pdfRuntime.err = nil
	pdfRuntime.cooldown = 0
	pdfRuntime.pool = pool
	pdfRuntime.ready.Store(pool)
	return pool, nil
}

// defaultInit resolves the worker binary and builds the pool around it. The
// pool itself cannot fail - the processes it manages start lazily, on the first
// PDF - so the one init failure left is a binary that cannot name itself.
func defaultInit() (*pdfWorkerPool, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("pdf worker binary: %w", err)
	}
	// Small fixed pool, not one worker per check worker: check workers block on
	// acquisition as backpressure, and each live worker costs a wasm runtime.
	return newPDFWorkerPool(exe, min(4, runtime.GOMAXPROCS(0)), defaultPDFPoolTimings()), nil
}

// pdfPoolTimings are the pool's clocks. Fields rather than package variables
// because the janitor goroutine reads them: a test that shortened a global
// would be writing state another goroutine is reading.
type pdfPoolTimings struct {
	hello        time.Duration // how long a new worker may take to greet
	idle         time.Duration // how long an unused worker is kept
	sweep        time.Duration // how often idle workers are looked at
	spawnBackoff time.Duration // first refusal window after a failed start
	grace        time.Duration // slack on both ends of a job
}

func defaultPDFPoolTimings() pdfPoolTimings {
	return pdfPoolTimings{
		hello:        pdfHelloTimeout,
		idle:         pdfWorkerIdleTimeout,
		sweep:        pdfIdleSweepEvery,
		spawnBackoff: pdfSpawnBackoff,
		grace:        pdfWorkerGrace,
	}
}

// pdfWorkerPool hands out extraction subprocesses.
type pdfWorkerPool struct {
	exe     string
	size    int
	timings pdfPoolTimings
	idle    chan *pdfWorker
	spawn   chan struct{}
	// warmed is the cold start: until one worker has greeted the parent only
	// that one may start, because the first pays for compiling the wasm module
	// and four processes doing it at once cost four times the wall-clock.
	warmed atomic.Bool
	// done is closed by Close, which is what releases callers already queued.
	done      chan struct{}
	closeOnce sync.Once

	// mu guards the fields below and serializes Close against the janitor.
	mu            sync.Mutex
	closed        bool
	spawnErr      error
	spawnCooldown time.Duration
	noSpawnBefore time.Time
}

func newPDFWorkerPool(exe string, size int, timings pdfPoolTimings) *pdfWorkerPool {
	p := &pdfWorkerPool{
		exe:     exe,
		size:    size,
		timings: timings,
		idle:    make(chan *pdfWorker, size),
		spawn:   make(chan struct{}, size),
		done:    make(chan struct{}),
	}
	p.spawn <- struct{}{} // the cold-start permit; the rest follow the first hello
	go p.janitor()
	return p
}

// acquire blocks until a worker is free, the pool may start one, or the caller
// gives up.
func (p *pdfWorkerPool) acquire(ctx context.Context, logger *model.Logger) (*pdfWorker, error) {
	for {
		if p.isClosed() {
			return nil, errPDFPoolClosed
		}
		// Started workers first, and only then the choice between waiting and
		// starting one: a single select would pick either at random and grow
		// the pool to its full size under a workload that never needed two.
		select {
		case w := <-p.idle:
			if p.stale(w, time.Now()) {
				p.retire(w)
				continue
			}
			return w, nil
		case <-p.done:
			return nil, errPDFPoolClosed
		default:
		}
		select {
		case w := <-p.idle:
			if p.stale(w, time.Now()) {
				p.retire(w)
				continue
			}
			return w, nil
		case <-p.spawn:
			w, err := p.startWorker(ctx, logger)
			if err != nil {
				p.spawn <- struct{}{} // the permit outlives the failed start
				return nil, err
			}
			return w, nil
		case <-p.done:
			return nil, errPDFPoolClosed
		case <-ctx.Done():
			return nil, ctxCause(ctx)
		}
	}
}

// startWorker starts one worker under the pool's spawn policy: no attempt
// inside the backoff window, none at all after Close, and a failure recorded
// before the permit goes back, so the next holder is refused with it.
func (p *pdfWorkerPool) startWorker(ctx context.Context, logger *model.Logger) (*pdfWorker, error) {
	p.mu.Lock()
	switch {
	case p.closed:
		p.mu.Unlock()
		return nil, errPDFPoolClosed
	case p.spawnErr != nil && time.Now().Before(p.noSpawnBefore):
		err := p.spawnErr
		p.mu.Unlock()
		return nil, err
	}
	p.mu.Unlock()

	w, err := spawnPDFWorker(ctx, logger, p.exe, p.timings.hello)

	p.mu.Lock()
	switch {
	case err == nil:
		p.spawnErr, p.spawnCooldown, p.noSpawnBefore = nil, 0, time.Time{}
	case ctx.Err() == nil:
		// Doubling per consecutive failure: a machine that cannot start a
		// worker at all must not be asked once per PDF, and one that recovers
		// must not stay locked out for an hour.
		p.spawnErr = err
		p.spawnCooldown = min(max(2*p.spawnCooldown, p.timings.spawnBackoff), pdfSpawnBackoffMax)
		p.noSpawnBefore = time.Now().Add(p.spawnCooldown)
	}
	p.mu.Unlock()

	if err == nil {
		p.warm()
	}
	return w, err
}

func (p *pdfWorkerPool) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

// warm releases the permits held back for the cold start, once one worker has
// proved it can start and left a warm compilation cache behind.
func (p *pdfWorkerPool) warm() {
	if p.warmed.CompareAndSwap(false, true) {
		for i := 0; i < p.size-1; i++ {
			p.spawn <- struct{}{}
		}
	}
}

// release hands a worker back for the next job and starts its idle clock. The
// lock is held across the handover so a worker cannot land in a pool Close
// already drained.
func (p *pdfWorkerPool) release(w *pdfWorker) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		w.kill()
		return
	}
	w.idleSince = time.Now()
	p.idle <- w
}

// retire kills a healthy worker and frees its permit: one that sat idle, one
// whose document left it holding more memory than it should keep, or one whose
// answer nobody is waiting for any more. Silent - nothing failed.
func (p *pdfWorkerPool) retire(w *pdfWorker) {
	w.kill()
	p.spawn <- struct{}{}
}

// discard retires a worker that FAILED and says so once, with its exit status
// and the tail of its stderr: otherwise a wasm compile failure, an OOM kill or
// a race report inside the child would leave no trace anywhere.
func (p *pdfWorkerPool) discard(w *pdfWorker, cause string, logger *model.Logger) {
	w.kill()
	logger.Warn("PDF worker %s%s", cause, w.epitaph())
	p.spawn <- struct{}{}
}

// handBack decides a worker's fate from its answer: a broken engine or a lost
// stream is discarded, a document big enough to have grown the process retires
// it, and everything else goes back warm.
func (p *pdfWorkerPool) handBack(w *pdfWorker, ex pdfExchange, dataLen int, logger *model.Logger) {
	switch {
	case errors.Is(ex.err, ErrCrashed):
		p.discard(w, "died on the job", logger)
	case ex.err != nil:
		p.discard(w, "failed the exchange", logger)
	case ex.res.ErrCode == pdfErrRuntime:
		p.discard(w, "reported an engine failure", logger)
	case int64(dataLen) > pdfRecycleInputBytes || totalPageBytes(ex.res.Pages) > pdfRecycleTextBytes:
		p.retire(w)
	default:
		p.release(w)
	}
}

// stale reports a worker that must not be handed a job: one that died while
// idle, or one idle long enough that its memory is worth more than its warmth.
func (p *pdfWorkerPool) stale(w *pdfWorker, now time.Time) bool {
	select {
	case <-w.exited:
		return true
	default:
	}
	return now.Sub(w.idleSince) >= p.timings.idle
}

// janitor retires idle workers on a timer. Without it a pool that went quiet
// keeps every process it ever started, and only the next PDF - which may never
// come - would notice.
func (p *pdfWorkerPool) janitor() {
	ticker := time.NewTicker(p.timings.sweep)
	defer ticker.Stop()
	for {
		select {
		case <-p.done:
			return
		case now := <-ticker.C:
			p.sweepIdle(now)
		}
	}
}

// sweepIdle retires every idle worker that is stale and puts the rest back.
// Workers out on a job are not here to be touched.
func (p *pdfWorkerPool) sweepIdle(now time.Time) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return // Close already killed them all
	}
	keep := make([]*pdfWorker, 0, p.size)
	var stale []*pdfWorker
drain:
	for {
		select {
		case w := <-p.idle:
			if p.stale(w, now) {
				stale = append(stale, w)
			} else {
				keep = append(keep, w)
			}
		default:
			break drain
		}
	}
	for _, w := range keep {
		p.idle <- w
	}
	p.mu.Unlock()

	for _, w := range stale {
		p.retire(w)
	}
}

// Close stops the janitor and kills every idle worker.
func (p *pdfWorkerPool) Close() {
	p.closeOnce.Do(func() { close(p.done) })
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for {
		select {
		case w := <-p.idle:
			w.kill()
		default:
			return
		}
	}
}

// Close shuts the PDF worker pool down if one was ever started, for a
// server draining before exit.
func Close() {
	pdfRuntime.mu.Lock()
	pool := pdfRuntime.pool
	pdfRuntime.mu.Unlock()
	if pool != nil {
		pool.Close()
	}
}

// Started reports whether the pool was ever tried, failed attempts included.
// It exists for the lazy-start tests.
func Started() bool {
	pdfRuntime.mu.Lock()
	defer pdfRuntime.mu.Unlock()
	return !pdfRuntime.lastAttempt.IsZero()
}

// pdfWorker is one extraction subprocess: this binary re-executed with the
// worker sentinel, answering one job at a time over a gob stream.
type pdfWorker struct {
	cmd  *exec.Cmd
	jobs *os.File // parent -> worker
	res  *os.File // worker -> parent
	dec  *gob.Decoder
	log  pdfWorkerLog
	// exited closes when the reaper goroutine has waited on the process, so a
	// worker that died on its own is reaped at once rather than at its next
	// job, and waitErr is safe to read from there on.
	exited    chan struct{}
	waitErr   error
	idleSince time.Time
}

func spawnPDFWorker(ctx context.Context, logger *model.Logger, exe string, helloTimeout time.Duration) (*pdfWorker, error) {
	// A binary that never installed the sentinel would re-run its own program
	// instead of extracting, and one already running as a worker would fork a
	// tree of them.
	if !pdfWorkerSentinelInstalled.Load() {
		return nil, errors.New("this binary does not dispatch the pdf worker sentinel")
	}
	if pdfWorkerSelf.Load() {
		return nil, errors.New("refusing to start a pdf worker from a pdf worker")
	}
	jobR, jobW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	resR, resW, err := os.Pipe()
	if err != nil {
		_ = jobR.Close()
		_ = jobW.Close()
		return nil, err
	}

	w := &pdfWorker{
		cmd:  exec.Command(exe, pdfWorkerArg),
		jobs: jobW,
		res:  resR,
		// Buffered: gob reads a message header a byte at a time, which is a
		// syscall each on a bare pipe.
		dec:    gob.NewDecoder(bufio.NewReader(resR)),
		exited: make(chan struct{}),
	}
	w.cmd.Stdin = jobR
	w.cmd.Stdout = resW
	// Stderr is kept, bounded, rather than discarded: it is the only channel a
	// worker has for the cause of its own death.
	w.cmd.Stderr = &w.log
	// One job at a time, so a worker's runtime needs no more than a core.
	w.cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	// A parent killed outright (SIGKILL, OOM killer) closes no pipes, so a
	// worker wedged inside wasm would never see EOF and would outlive it.
	setPDFWorkerDeathSignal(w.cmd)
	if err := w.cmd.Start(); err != nil {
		_ = jobR.Close()
		_ = jobW.Close()
		_ = resR.Close()
		_ = resW.Close()
		return nil, err
	}
	// The child owns its ends now. The parent must drop them, or the worker
	// never sees EOF and its death never closes the result pipe.
	_ = jobR.Close()
	_ = resW.Close()
	go func() {
		w.waitErr = w.cmd.Wait()
		close(w.exited)
	}()

	// The handshake waits on its own goroutine so the caller's context bounds it
	// too: a worker still compiling must not hold a scan that has ended for the
	// rest of the hello timeout. Killing the worker is what ends the decode.
	hello := make(chan error, 1)
	go func() { hello <- w.waitHello(helloTimeout, logger) }()
	select {
	case err := <-hello:
		if err != nil {
			w.kill()
			return nil, fmt.Errorf("%v%s", err, w.epitaph())
		}
	case <-ctx.Done():
		w.kill()
		return nil, ctxCause(ctx)
	}
	return w, nil
}

// pdfCacheNoteOnce keeps a worker's non-fatal startup note to one line per
// process: every worker of a run reports the same one, and one per PDF would
// bury the scan's own output.
var pdfCacheNoteOnce sync.Once

// waitHello blocks until the worker reports a runtime it can extract with.
func (w *pdfWorker) waitHello(timeout time.Duration, logger *model.Logger) error {
	if err := w.res.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("pdf worker handshake: %v", err)
	}
	var hello pdfHello
	if err := w.dec.Decode(&hello); err != nil {
		return fmt.Errorf("pdf worker did not start: %v", err)
	}
	if err := w.res.SetReadDeadline(time.Time{}); err != nil {
		return fmt.Errorf("pdf worker handshake: %v", err)
	}
	if hello.Err != "" {
		return errors.New(hello.Err)
	}
	if hello.ProtocolVersion != pdfProtocolVersion {
		return fmt.Errorf("pdf worker speaks protocol %d, this binary speaks %d", hello.ProtocolVersion, pdfProtocolVersion)
	}
	// A worker that started, but not on the terms it wanted: usable, and this
	// is the only place an operator hears what it settled for.
	if hello.Note != "" {
		pdfCacheNoteOnce.Do(func() { logger.Warn("PDF worker: %s", hello.Note) })
	}
	return nil
}

// writeJob frames one job onto the pipe: the fixed header, then the document
// bytes as they are. Nothing copies the document into an encoder buffer.
func (w *pdfWorker) writeJob(job pdfJob) error {
	var hdr [pdfJobHeaderBytes]byte
	binary.LittleEndian.PutUint64(hdr[0:], uint64(len(job.Data)))
	binary.LittleEndian.PutUint64(hdr[8:], uint64(job.MaxPages))
	binary.LittleEndian.PutUint64(hdr[16:], uint64(job.MaxPageText))
	binary.LittleEndian.PutUint64(hdr[24:], uint64(job.TimeoutNanos))
	if _, err := w.jobs.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.jobs.Write(job.Data)
	return err
}

// kill ends a worker and waits for it to be reaped. Closing both pipes unblocks
// the exchange goroutine that may still be writing a job or waiting for its
// answer.
func (w *pdfWorker) kill() {
	_ = w.cmd.Process.Kill()
	_ = w.jobs.Close()
	_ = w.res.Close()
	<-w.exited
}

// epitaph is the worker's exit status and the tail of its stderr, empty when it
// left neither. Only meaningful once the process has been reaped.
func (w *pdfWorker) epitaph() string {
	var b strings.Builder
	var exitErr *exec.ExitError
	if errors.As(w.waitErr, &exitErr) {
		fmt.Fprintf(&b, " (%v)", exitErr)
	}
	if tail := w.log.tail(); tail != "" {
		fmt.Fprintf(&b, ": %s", tail)
	}
	return b.String()
}

// pdfWorkerLog keeps the last pdfWorkerLogBytes a worker wrote to stderr: a
// wasm compile failure or a runtime's dying words are worth reporting, an
// unbounded child's output is not worth holding.
type pdfWorkerLog struct {
	mu  sync.Mutex
	buf []byte
}

func (l *pdfWorkerLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, p...)
	if len(l.buf) > pdfWorkerLogBytes {
		l.buf = append(l.buf[:0], l.buf[len(l.buf)-pdfWorkerLogBytes:]...)
	}
	return len(p), nil
}

func (l *pdfWorkerLog) tail() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.TrimSpace(string(l.buf))
}

// totalPageBytes sums the extracted text, which is what decides whether a
// worker kept enough memory to be worth replacing.
func totalPageBytes(pages [][]byte) int64 {
	var n int64
	for _, p := range pages {
		n += int64(len(p))
	}
	return n
}
