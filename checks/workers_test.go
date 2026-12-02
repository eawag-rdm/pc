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

// TestRunItems_CancelStopsTakingItems pins the cancellation contract: once ctx is done
// no item starts, running items finish, and runItems returns after its workers exit.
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
		go func() { done <- runItems(ctx, &Session{}, items, workers, nil) }()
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

// TestRunItems_PanickingCheck_DoesNotKillProcess pins that a panic inside a worker
// goroutine becomes a logged failure: the other messages survive and the check is
// acknowledged as skipped on that file. Without safeRunCheck this would crash the binary.
func TestRunItems_PanickingCheck_DoesNotKillProcess(t *testing.T) {
	panicking := mockEntry("panicking", func(model.File) []model.Message {
		panic("boom: simulated check bug")
	})
	healthy := mockEntry("healthy", func(file model.File) []model.Message {
		return []model.Message{{Content: "healthy ran", Source: file}}
	})

	sess := &Session{logger: &model.Logger{}}
	file := model.File{Name: "a.txt", Path: "/tmp/a.txt"}
	// Two items, so the pooled path runs them on worker goroutines.
	items := []workItem{
		{File: file, Checks: []PlanEntry{panicking, healthy}},
		{File: file, Checks: []PlanEntry{panicking, healthy}},
	}
	messages := runItems(context.Background(), sess, items, 2, nil)
	if len(messages) != 4 {
		t.Fatalf("expected each item's panic skip and healthy message, got %v", messages)
	}
	for i := 0; i < len(messages); i += 2 {
		assertPanicSkip(t, messages[i], "panicking", file, "panicking skipped: internal error in the check.")
		if messages[i+1].Content != "healthy ran" {
			t.Errorf("expected the healthy check's message after the skip, got %v", messages[i+1])
		}
	}

	// The failure must be acknowledged as a short, path-free error diagnostic on
	// the run's logger - not silently swallowed.
	found := false
	for _, d := range sess.logger.Drain() {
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
