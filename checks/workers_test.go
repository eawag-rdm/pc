package checks

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/eawag-rdm/pc/model"
)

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
