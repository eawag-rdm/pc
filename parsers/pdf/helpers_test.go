package pdf

import (
	"bufio"
	"encoding/gob"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestMain asserts the lazy-init guarantee before any test runs, so -shuffle and -run cannot
// hide it: a run that never sees a PDF must never start the wasm runtime.
func TestMain(m *testing.M) {
	// The pool starts workers by re-executing this binary, so the child must run a worker loop,
	// not the suite. handlePDFStubWorker serves the children a test asks to misbehave.
	handlePDFStubWorker()
	RunWorker()
	if Started() {
		fmt.Fprintln(os.Stderr, "FAIL: PDF runtime initialized before any test ran - lazy-init guarantee broken (package-level init touched the pool)")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

var testPDFLimits = Limits{MaxFileBytes: 5 * 1024 * 1024, MaxPages: 500, MaxPageText: 1 << 20, Timeout: 30 * time.Second}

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

func testExecutable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	return exe
}
