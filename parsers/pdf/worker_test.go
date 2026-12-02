package pdf

import (
	"bufio"
	"bytes"
	"context"
	"encoding/gob"
	"fmt"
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
	"github.com/eawag-rdm/pc/testkit"
)

// pdfStubEnv selects a worker that misbehaves on purpose.
const pdfStubEnv = "PC_PDF_STUB_WORKER"

// pdfStubMarkerEnv names the file the die-once stubs race to create: the pool
// starts a fresh process per worker, so "the first job" has to be decided by
// something that outlives the worker that took it.
const pdfStubMarkerEnv = "PC_PDF_STUB_MARKER"

const (
	stubEngineFailure = "engine-failure" // greets, then fails every job
	stubDieMidJob     = "die-mid-job"    // greets, takes a job, dies unanswered
	stubRefuseJob     = "refuse-job"     // greets with its job pipe already closed
	stubGarbleAnswer  = "garble-answer"  // greets, takes a job, answers with a greeting
	stubDieOnce       = "die-once"       // the test's first job dies unanswered, later ones answer
	stubSlowDieOnce   = "slow-die-once"  // the test's first job dies after stubSlowDie, later workers greet late, record their timeout and hang
	stubStopMidJob    = "stop-mid-job"   // answers once, then stops itself mid-job
	stubNoHello       = "no-hello"       // never greets
	stubBadVersion    = "bad-version"    // greets in a protocol nobody speaks
)

// stubSlowDie is how much of the document's timeout the slow-die-once stub
// spends before dying.
const stubSlowDie = 300 * time.Millisecond

// stubSlowHello is how long a slow-die-once worker started after the death
// takes to greet, so the retry's wait for a worker is measurable.
const stubSlowHello = 600 * time.Millisecond

// stubTimeoutSuffix names the file, beside the marker, where a slow-die-once
// worker that took a retry records the timeout it was given.
const stubTimeoutSuffix = ".timeout"

// handlePDFStubWorker turns this process into one of the workers the real
// one never is: silent, wrong-versioned, or broken.
func handlePDFStubWorker() {
	if len(os.Args) < 2 || os.Args[1] != pdfWorkerArg {
		return
	}
	enc := gob.NewEncoder(os.Stdout)
	kind := os.Getenv(pdfStubEnv)
	switch kind {
	case stubEngineFailure:
		if err := enc.Encode(&pdfHello{ProtocolVersion: pdfProtocolVersion}); err != nil {
			os.Exit(1)
		}
		in := bufio.NewReader(os.Stdin)
		var buf []byte
		for {
			if _, err := readPDFJob(in, &buf); err != nil {
				os.Exit(0)
			}
			res := pdfResult{ErrCode: pdfErrRuntime, Detail: "stub engine failure"}
			if err := enc.Encode(&res); err != nil {
				os.Exit(1)
			}
		}
	case stubDieMidJob:
		if err := enc.Encode(&pdfHello{ProtocolVersion: pdfProtocolVersion}); err != nil {
			os.Exit(1)
		}
		var buf []byte
		_, _ = readPDFJob(bufio.NewReader(os.Stdin), &buf)
		os.Exit(1) // the job is read, the answer never comes
	case stubRefuseJob:
		// Closed before the greeting, so the job write that follows it always
		// fails rather than landing in the pipe buffer.
		_ = os.Stdin.Close()
		if err := enc.Encode(&pdfHello{ProtocolVersion: pdfProtocolVersion}); err != nil {
			os.Exit(1)
		}
		time.Sleep(time.Hour)
	case stubGarbleAnswer:
		if err := enc.Encode(&pdfHello{ProtocolVersion: pdfProtocolVersion}); err != nil {
			os.Exit(1)
		}
		var buf []byte
		_, _ = readPDFJob(bufio.NewReader(os.Stdin), &buf)
		// A pdfHello shares no field with a pdfResult, so the parent's decode
		// fails on a stream that is still open.
		_ = enc.Encode(&pdfHello{ProtocolVersion: pdfProtocolVersion})
		time.Sleep(time.Hour)
	case stubDieOnce, stubSlowDieOnce:
		if kind == stubSlowDieOnce {
			if _, err := os.Stat(os.Getenv(pdfStubMarkerEnv)); err == nil {
				time.Sleep(stubSlowHello)
			}
		}
		if err := enc.Encode(&pdfHello{ProtocolVersion: pdfProtocolVersion}); err != nil {
			os.Exit(1)
		}
		in := bufio.NewReader(os.Stdin)
		var buf []byte
		for {
			job, err := readPDFJob(in, &buf)
			if err != nil {
				os.Exit(0)
			}
			marker, err := os.OpenFile(os.Getenv(pdfStubMarkerEnv), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err == nil {
				_ = marker.Close()
				if kind == stubSlowDieOnce {
					time.Sleep(stubSlowDie)
				}
				os.Exit(1) // the job is read, the answer never comes
			}
			if kind == stubSlowDieOnce {
				_ = os.WriteFile(os.Getenv(pdfStubMarkerEnv)+stubTimeoutSuffix, []byte(strconv.FormatInt(job.TimeoutNanos, 10)), 0o600)
				time.Sleep(time.Hour)
			}
			if err := enc.Encode(&pdfResult{Pages: [][]byte{[]byte("stub page")}}); err != nil {
				os.Exit(1)
			}
		}
	case stubStopMidJob:
		if err := enc.Encode(&pdfHello{ProtocolVersion: pdfProtocolVersion}); err != nil {
			os.Exit(1)
		}
		in := bufio.NewReader(os.Stdin)
		var buf []byte
		for job := 0; ; job++ {
			if _, err := readPDFJob(in, &buf); err != nil {
				os.Exit(0)
			}
			if job > 0 {
				// Wedged from the second job on: nothing this worker does can
				// race the caller's own abort, and only a signal ends it. The
				// first job is answered so the pool can be warmed first.
				_ = syscall.Kill(os.Getpid(), syscall.SIGSTOP)
				time.Sleep(time.Hour)
			}
			if err := enc.Encode(&pdfResult{Pages: [][]byte{[]byte("stub page")}}); err != nil {
				os.Exit(1)
			}
		}
	case stubNoHello:
		// Sleeping, not blocking on nothing: a Go process whose goroutines are
		// all parked dies of its own deadlock detector, which would hand the
		// parent an EOF instead of the silence this stub exists to produce.
		time.Sleep(time.Hour)
	case stubBadVersion:
		_ = enc.Encode(&pdfHello{ProtocolVersion: pdfProtocolVersion + 1})
		time.Sleep(time.Hour)
	}
}

// testPDFPoolTimings are the shipped clocks with the handshake shortened: a
// test that hands the pool a worker which never greets must not wait 30 s to
// find out.
func testPDFPoolTimings() pdfPoolTimings {
	timings := defaultPDFPoolTimings()
	timings.hello = 5 * time.Second
	return timings
}

// installPDFPool makes the given pool the shared runtime for one test and kills
// its workers afterwards, whatever they were left doing.
func installPDFPool(t *testing.T, pool *pdfWorkerPool) *pdfWorkerPool {
	t.Helper()
	savePDFRuntime(t)
	resetPDFRuntime()
	t.Cleanup(pool.Close)
	initFn = func() (*pdfWorkerPool, error) { return pool, nil }
	return pool
}

// singleWorkerPool installs a pool of exactly one worker, so the tests below
// know which process serves the next job.
func singleWorkerPool(t *testing.T) *pdfWorkerPool {
	t.Helper()
	return installPDFPool(t, newPDFWorkerPool(testExecutable(t), 1, testPDFPoolTimings()))
}

// stubWorkerPool is singleWorkerPool with the misbehaving worker of the given
// kind. The environment is set before any worker starts, so every child of this
// pool is the stub.
func stubWorkerPool(t *testing.T, kind string) *pdfWorkerPool {
	t.Helper()
	t.Setenv(pdfStubEnv, kind)
	return singleWorkerPool(t)
}

func testExecutable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	return exe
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

func TestSweepStaleCacheTemps(t *testing.T) {
	// wazero renames a compiled module into place, so a worker SIGKILLed
	// mid-compile strands the temp file it was writing and nothing else ever
	// removes it. A compile still running in another process must survive.
	root := t.TempDir()
	version := filepath.Join(root, "wazero-v1.2.3-amd64-linux")
	require.NoError(t, os.MkdirAll(version, 0o755))

	write := func(name string, age time.Duration) string {
		path := filepath.Join(version, name)
		require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
		when := time.Now().Add(-age)
		require.NoError(t, os.Chtimes(path, when, when))
		return path
	}
	stale := write("module.123.tmp", 2*time.Hour)
	fresh := write("module.456.tmp", time.Minute)
	cached := write("0102030405060708", 2*time.Hour)

	sweepStaleCacheTemps(root)

	assert.NoFileExists(t, stale, "an abandoned temp file must be removed")
	assert.FileExists(t, fresh, "a temp file this young may still be a compile in flight")
	assert.FileExists(t, cached, "a cache entry is not a temp file")
}

func TestPDFResultRoundTripsEveryErrorCode(t *testing.T) {
	// The wire is the only link between extraction and errors.Is: a code that lost its sentinel
	// would turn a timeout or page limit into a parse failure, so each code is checked here.
	for _, test := range []struct {
		name     string
		code     uint8
		detail   string
		sentinel error
		want     string
	}{
		{"ok", pdfErrNone, "", nil, ""},
		{"timeout", pdfErrTimeout, "", ErrTimeout, "pdf extraction timed out"},
		{"too many pages", pdfErrTooManyPages, "7 pages", ErrTooManyPages, "pdf has too many pages: 7 pages"},
		{"runtime", pdfErrRuntime, "wasm init failed", ErrRuntime, "pdf engine unavailable: wasm init failed"},
		{"other", pdfErrOther, "could not open document", nil, "could not open document"},
	} {
		t.Run(test.name, func(t *testing.T) {
			sent := pdfResult{
				Pages:        [][]byte{nil, []byte("page two")},
				Cut:          Cut{First: 2, Pages: 1},
				ExtractNanos: 42,
				ErrCode:      test.code,
				Detail:       test.detail,
			}
			var buf bytes.Buffer
			require.NoError(t, gob.NewEncoder(&buf).Encode(&sent))
			var got pdfResult
			require.NoError(t, gob.NewDecoder(&buf).Decode(&got))

			assert.Len(t, got.Pages, 2, "empty page placeholders must survive the wire")
			assert.Equal(t, "page two", string(got.Pages[1]))
			assert.Equal(t, Cut{First: 2, Pages: 1}, got.Cut)
			assert.Equal(t, int64(42), got.ExtractNanos)

			err := pdfErrFromWire(got.ErrCode, got.Detail)
			if test.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, test.want, "the cause must arrive as the worker wrote it")
			if test.sentinel != nil {
				assert.ErrorIs(t, err, test.sentinel, "a sentinel must stay matchable across the wire")
			}
		})
	}
}
