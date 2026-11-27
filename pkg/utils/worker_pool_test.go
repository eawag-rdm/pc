package utils

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/eawag-rdm/pc/pkg/checks"
	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// TestNewWorkerPool_RespectsCappedGOMAXPROCS pins the sizing SOURCE: GOMAXPROCS
// equals NumCPU unless lowered, so only a lowered value tells the two apart.
func TestNewWorkerPool_RespectsCappedGOMAXPROCS(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("needs a budget above 1: at GOMAXPROCS=1 the assertion is vacuous")
	}
	// Not parallel: GOMAXPROCS is process-wide. Setting it also pins the
	// runtime's automatic (cgroup-aware) updating off for the rest of the test
	// binary, which no test depends on.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	pool := newWorkerPool(context.Background(), &diagSink{}, 0)
	defer pool.stop()

	if pool.numWorkers != 1 {
		t.Errorf("pool sized %d workers under GOMAXPROCS=1, want 1", pool.numWorkers)
	}
}

// TestArchiveWorkers pins the sizing with real semantics behind it: half the
// budget for memory reasons, but never below two extractions and never above
// the budget itself. Plain halving returns 1 at a budget of 2 or 3.
func TestArchiveWorkers(t *testing.T) {
	cases := []struct{ procs, want int }{
		{1, 1}, // never more than the budget
		{2, 2}, // plain halving would serialise here
		{3, 2},
		{4, 2},
		{8, 4},
		{16, 8},
	}
	for _, tc := range cases {
		if got := archiveWorkers(tc.procs); got != tc.want {
			t.Errorf("archiveWorkers(%d) = %d, want %d", tc.procs, got, tc.want)
		}
	}
}

func TestWorkerPool_ProcessWork(t *testing.T) {
	pool := newWorkerPool(context.Background(), &diagSink{}, 2)
	pool.start()
	defer pool.stop()

	// Mock check
	testCheck := mockEntry("testCheck", func(file structs.File) []structs.Message {
		return []structs.Message{
			{Content: "Test message", Source: file},
		}
	})

	// Create test work item
	testFile := structs.File{Name: "test.txt", Path: "/test/test.txt"}
	workItem := workItem{File: testFile, Checks: []checks.PlanEntry{testCheck}}

	// Submit work
	success := pool.submit(workItem)
	if !success {
		t.Fatal("Failed to submit work item")
	}

	// Get result
	select {
	case result := <-pool.results():
		if len(result.Messages) != 1 {
			t.Errorf("Expected 1 message, got %d", len(result.Messages))
		}

		if result.Messages[0].Content != "Test message" {
			t.Errorf("Expected 'Test message', got '%s'", result.Messages[0].Content)
		}

	case <-time.After(5 * time.Second):
		t.Fatal("Timeout waiting for result")
	}
}

func TestWorkerPool_MultipleChecks(t *testing.T) {
	pool := newWorkerPool(context.Background(), &diagSink{}, 1)
	pool.start()
	defer pool.stop()

	// Multiple checks
	check1 := mockEntry("check1", func(file structs.File) []structs.Message {
		return []structs.Message{{Content: "Check1 message", Source: file}}
	})

	check2 := mockEntry("check2", func(file structs.File) []structs.Message {
		return []structs.Message{{Content: "Check2 message", Source: file}}
	})

	check3 := mockEntry("check3", func(file structs.File) []structs.Message {
		return []structs.Message{} // No messages
	})

	testFile := structs.File{Name: "test.txt", Path: "/test/test.txt"}
	workItem := workItem{File: testFile, Checks: []checks.PlanEntry{check1, check2, check3}}

	pool.submit(workItem)

	result := <-pool.results()
	if len(result.Messages) != 2 {
		t.Errorf("Expected 2 messages, got %d", len(result.Messages))
	}
}

func TestWorkerPool_ConcurrentProcessing(t *testing.T) {
	pool := newWorkerPool(context.Background(), &diagSink{}, 4)
	pool.start()
	defer pool.stop()

	testCheck := mockEntry("testCheck", func(file structs.File) []structs.Message {
		// Simulate some processing time
		time.Sleep(10 * time.Millisecond)
		return []structs.Message{{Content: "Message for " + file.Name, Source: file}}
	})

	numJobs := 10
	submitted := 0

	// Submit multiple work items
	for i := 0; i < numJobs; i++ {
		testFile := structs.File{Name: fmt.Sprintf("test%d.txt", i), Path: "/test/"}
		if pool.submit(workItem{File: testFile, Checks: []checks.PlanEntry{testCheck}}) {
			submitted++
		}
	}

	// Collect results
	results := 0
	timeout := time.After(5 * time.Second)

	for results < submitted {
		select {
		case result := <-pool.results():
			if len(result.Messages) != 1 {
				t.Errorf("Expected 1 message, got %d", len(result.Messages))
			}
			results++

		case <-timeout:
			t.Fatalf("Timeout waiting for results. Got %d/%d", results, submitted)
		}
	}
}

func TestWorkerPool_ChannelFullHandling(t *testing.T) {
	// Create pool with small buffer (but start workers so it processes)
	pool := newWorkerPool(context.Background(), &diagSink{}, 1)

	testFile := structs.File{Name: "test.txt", Path: "/test/test.txt"}
	testCheck := mockEntry("testCheck", func(file structs.File) []structs.Message {
		return []structs.Message{}
	})

	workItem := workItem{File: testFile, Checks: []checks.PlanEntry{testCheck}}

	// Submit should succeed when workers are running
	success := pool.submit(workItem)
	if !success {
		t.Error("Expected Submit to return true when pool is running")
	}

	// Test that Submit returns false after Stop is called
	pool.stop()

	// After stop, context is cancelled so Submit should return false
	success = pool.submit(workItem)
	if success {
		t.Error("Expected Submit to return false after pool is stopped")
	}
}

// TestWorkerPool_CancelReleasesBlockedSubmit pins the path stop's invariant
// relies on: a submit parked on a full work channel, behind a worker stuck in
// a check, returns false once the pool's context is cancelled. synctest.Wait
// makes "parked" certain, so without the ctx.Done case in submit's blocking
// select the bubble deadlocks instead of passing by luck.
func TestWorkerPool_CancelReleasesBlockedSubmit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		pool := newWorkerPool(ctx, &diagSink{}, 1)
		release := make(chan struct{})
		stuck := mockEntry("stuck", func(structs.File) []structs.Message {
			<-release
			return nil
		})
		pool.start()

		accepted := make(chan int)
		go func() {
			n := 0
			for i := 0; i < 10 && pool.submit(workItem{File: structs.File{Name: "f"}, Checks: []checks.PlanEntry{stuck}}); i++ {
				n++
			}
			accepted <- n
		}()
		synctest.Wait() // the worker holds one item, the buffer is full, the next submit is parked
		cancel()
		if n := <-accepted; n >= 10 {
			t.Errorf("submit accepted all %d items, want the parked one refused on cancel", n)
		}
		close(release)
		pool.stop()
	})
}

// TestWorkerPool_PanickingCheck_DoesNotKillProcess asserts the defence-in-depth
// contract behind the boot-time checks-config validation: even if a check
// panics inside a worker-pool goroutine (where no request-level recover can
// reach), the panic is converted into a logged failure - the pool keeps
// working, the other checks' messages survive, the panicking check is
// acknowledged as skipped on that file, and the process stays alive.
// Without safeRunCheck this test would crash the whole test binary.
func TestWorkerPool_PanickingCheck_DoesNotKillProcess(t *testing.T) {
	output.GlobalLogger.SetJSONMode(true)
	output.GlobalLogger.ClearMessages()

	panicking := mockEntry("panicking", func(structs.File) []structs.Message {
		panic("boom: simulated check bug")
	})
	healthy := mockEntry("healthy", func(file structs.File) []structs.Message {
		return []structs.Message{{Content: "healthy ran", Source: file}}
	})

	sink := &diagSink{}
	pool := newWorkerPool(context.Background(), sink, 2)
	pool.start()
	defer pool.stop()

	file := structs.File{Name: "a.txt", Path: "/tmp/a.txt"}
	if !pool.submit(workItem{File: file, Checks: []checks.PlanEntry{panicking, healthy}}) {
		t.Fatal("submit failed")
	}

	result := <-pool.results()
	if len(result.Messages) != 2 || result.Messages[1].Content != "healthy ran" {
		t.Fatalf("expected the panicking check's skip and the healthy check's message, got %v", result.Messages)
	}
	assertPanicSkip(t, result.Messages[0], "panicking", file, checkPanicReason)

	// The failure must be acknowledged as a short, path-free error diagnostic on
	// the RUN's sink - not silently swallowed, and not written to the process
	// global, which pkg/utils no longer touches.
	found := false
	for _, d := range sink.drain() {
		if d.Level == structs.DiagError && strings.Contains(d.Message, "internal error") {
			found = true
			if d.Subject != file.GetDisplayName() {
				t.Errorf("panic notice must be tagged with the file's display name, got %q", d.Subject)
			}
			if strings.Contains(d.Message, "/tmp/") {
				t.Errorf("panic notice must not leak the file path, got %q", d.Message)
			}
		}
	}
	if !found {
		t.Error("expected an error-level diagnostic acknowledging the failed check")
	}
	assertNotInGlobal(t, "internal error")
}
