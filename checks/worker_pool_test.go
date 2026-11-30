package checks

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/eawag-rdm/pc/model"
)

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

// TestRunItems_MultipleChecks pins that every check of an item runs, in order,
// with its messages stamped - inline (one worker) and pooled alike.
func TestRunItems_MultipleChecks(t *testing.T) {
	check1 := mockEntry("check1", func(file model.File) []model.Message {
		return []model.Message{{Content: "Check1 message", Source: file}}
	})
	check2 := mockEntry("check2", func(file model.File) []model.Message {
		return []model.Message{{Content: "Check2 message", Source: file}}
	})
	check3 := mockEntry("check3", func(file model.File) []model.Message {
		return []model.Message{} // No messages
	})
	items := []workItem{
		{File: model.File{Name: "a.txt"}, Checks: []PlanEntry{check1, check2, check3}},
		{File: model.File{Name: "b.txt"}, Checks: []PlanEntry{check1, check2, check3}},
	}

	for _, workers := range []int{1, 2} {
		messages := runItems(context.Background(), &diagSink{}, items, workers, nil)
		if len(messages) != 4 {
			t.Fatalf("workers=%d: expected 4 messages, got %d: %v", workers, len(messages), messages)
		}
		if workers == 1 {
			// Inline: input order, checks in their order within an item.
			for i, want := range []string{"check1", "check2", "check1", "check2"} {
				if messages[i].TestName != want {
					t.Errorf("inline message %d is from %q, want %q", i, messages[i].TestName, want)
				}
			}
		}
	}
}

// TestRunItems_ConcurrentProcessing pins the worker limit from both sides: each
// check waits until `workers` of them are inside, so a runner that runs fewer
// at once deadlocks the bubble instead of passing, and the peak count must not
// exceed it either - the limit is what maxCores sets.
func TestRunItems_ConcurrentProcessing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const workers = 4
		var mu sync.Mutex
		inside, entered, peak := 0, 0, 0
		allInside := make(chan struct{})
		barrier := mockEntry("barrier", func(file model.File) []model.Message {
			mu.Lock()
			inside++
			peak = max(peak, inside)
			if entered++; entered == workers {
				close(allInside)
			}
			mu.Unlock()
			<-allInside
			mu.Lock()
			inside--
			mu.Unlock()
			return []model.Message{{Content: "Message for " + file.Name, Source: file}}
		})
		var items []workItem
		for i := range 2 * workers {
			items = append(items, workItem{File: model.File{Name: fmt.Sprintf("test%d.txt", i)}, Checks: []PlanEntry{barrier}})
		}
		if messages := runItems(context.Background(), &diagSink{}, items, workers, nil); len(messages) != len(items) {
			t.Errorf("expected %d messages, got %d", len(items), len(messages))
		}
		if peak != workers {
			t.Errorf("peak concurrency %d, want exactly %d workers", peak, workers)
		}
	})
}

// TestRunItems_CancelStopsTakingItems pins the cancellation contract: once ctx
// is done no item starts, the items already running finish and keep their
// messages, and runItems returns only after its workers have exited -
// synctest.Test fails on a goroutine left behind.
func TestRunItems_CancelStopsTakingItems(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const workers = 2
		ctx, cancel := context.WithCancel(context.Background())
		release := make(chan struct{})
		var mu sync.Mutex
		ran := 0
		stuck := mockEntry("stuck", func(file model.File) []model.Message {
			mu.Lock()
			ran++
			mu.Unlock()
			<-release
			return []model.Message{{Content: "done", Source: file}}
		})
		var items []workItem
		for i := range 10 {
			items = append(items, workItem{File: model.File{Name: fmt.Sprintf("f%d", i)}, Checks: []PlanEntry{stuck}})
		}

		done := make(chan []model.Message)
		go func() { done <- runItems(ctx, &diagSink{}, items, workers, nil) }()
		synctest.Wait() // both workers hold one item each
		cancel()
		close(release)
		messages := <-done
		if ran != workers {
			t.Errorf("%d items started, want only the %d running at the cancel", ran, workers)
		}
		if len(messages) != workers {
			t.Errorf("got %d messages, want the %d of the items that finished", len(messages), workers)
		}
	})
}

// TestRunItems_PanickingCheck_DoesNotKillProcess asserts the defence-in-depth
// contract behind the boot-time checks-config validation: even if a check
// panics inside a worker goroutine (where no request-level recover can
// reach), the panic is converted into a logged failure - the runner keeps
// working, the other checks' messages survive, the panicking check is
// acknowledged as skipped on that file, and the process stays alive.
// Without safeRunCheck this test would crash the whole test binary.
func TestRunItems_PanickingCheck_DoesNotKillProcess(t *testing.T) {
	panicking := mockEntry("panicking", func(model.File) []model.Message {
		panic("boom: simulated check bug")
	})
	healthy := mockEntry("healthy", func(file model.File) []model.Message {
		return []model.Message{{Content: "healthy ran", Source: file}}
	})

	sink := &diagSink{logger: &model.Logger{}}
	file := model.File{Name: "a.txt", Path: "/tmp/a.txt"}
	// Two items, so the pooled path runs them on worker goroutines.
	items := []workItem{
		{File: file, Checks: []PlanEntry{panicking, healthy}},
		{File: file, Checks: []PlanEntry{panicking, healthy}},
	}
	messages := runItems(context.Background(), sink, items, 2, nil)
	if len(messages) != 4 {
		t.Fatalf("expected each item's panic skip and healthy message, got %v", messages)
	}
	for i := 0; i < len(messages); i += 2 {
		assertPanicSkip(t, messages[i], "panicking", file, checkPanicReason)
		if messages[i+1].Content != "healthy ran" {
			t.Errorf("expected the healthy check's message after the skip, got %v", messages[i+1])
		}
	}

	// The failure must be acknowledged as a short, path-free error diagnostic on
	// the RUN's sink - not silently swallowed.
	found := false
	for _, d := range sink.logger.Drain() {
		if d.Level == model.DiagError && strings.Contains(d.Message, "internal error") {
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
}
