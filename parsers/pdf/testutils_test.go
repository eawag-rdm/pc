package pdf

import (
	"bufio"
	"encoding/gob"
	"fmt"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Loading the package must not start the PDF runtime: checked before any test runs.
func TestMain(m *testing.M) {
	// Workers are this binary re-executed: a child runs a worker loop (or a stub), not the suite.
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

func resetPDFRuntime() {
	pdfRuntime.ready.Store(nil)
	pdfRuntime.mu.Lock()
	defer pdfRuntime.mu.Unlock()
	pdfRuntime.pool, pdfRuntime.err = nil, nil
	pdfRuntime.lastAttempt, pdfRuntime.cooldown = time.Time{}, 0
}

// pdfStubEnv selects a worker that misbehaves on purpose.
const pdfStubEnv = "PC_PDF_STUB_WORKER"

// pdfStubMarkerEnv names the file the die-once stub creates: "the first job"
// must outlive the worker process that took it.
const pdfStubMarkerEnv = "PC_PDF_STUB_MARKER"

const (
	stubDieMidJob  = "die-mid-job"  // greets, takes a job, dies unanswered
	stubDieOnce    = "die-once"     // the test's first job dies unanswered, later ones answer
	stubStopMidJob = "stop-mid-job" // answers once, then stops itself mid-job
)

// handlePDFStubWorker turns this process into a worker that breaks on purpose.
func handlePDFStubWorker() {
	if len(os.Args) < 2 || os.Args[1] != pdfWorkerArg {
		return
	}
	enc := gob.NewEncoder(os.Stdout)
	switch os.Getenv(pdfStubEnv) {
	case stubDieMidJob:
		if err := enc.Encode(&pdfHello{ProtocolVersion: pdfProtocolVersion}); err != nil {
			os.Exit(1)
		}
		var buf []byte
		_, _ = readPDFJob(bufio.NewReader(os.Stdin), &buf)
		os.Exit(1) // the job is read, the answer never comes
	case stubDieOnce:
		if err := enc.Encode(&pdfHello{ProtocolVersion: pdfProtocolVersion}); err != nil {
			os.Exit(1)
		}
		in := bufio.NewReader(os.Stdin)
		var buf []byte
		for {
			if _, err := readPDFJob(in, &buf); err != nil {
				os.Exit(0)
			}
			marker, err := os.OpenFile(os.Getenv(pdfStubMarkerEnv), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err == nil {
				_ = marker.Close()
				os.Exit(1)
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
			if job > 0 { // wedged from the second job on; the first warms the pool
				_ = syscall.Kill(os.Getpid(), syscall.SIGSTOP)
				time.Sleep(time.Hour)
			}
			if err := enc.Encode(&pdfResult{Pages: [][]byte{[]byte("stub page")}}); err != nil {
				os.Exit(1)
			}
		}
	}
}

// installPDFPool makes pool the shared runtime for one test and closes it after.
func installPDFPool(t *testing.T, pool *pdfWorkerPool) *pdfWorkerPool {
	t.Helper()
	savePDFRuntime(t)
	resetPDFRuntime()
	t.Cleanup(pool.Close)
	initFn = func() (*pdfWorkerPool, error) { return pool, nil }
	return pool
}

// singleWorkerPool installs a pool of one worker: the tests know which process serves a job.
func singleWorkerPool(t *testing.T) *pdfWorkerPool {
	t.Helper()
	return installPDFPool(t, newPDFWorkerPool(testExecutable(t), 1, defaultPDFPoolTimings()))
}

func testExecutable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	return exe
}
