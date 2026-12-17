package checks

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

func TestRunItems_CancelStopsTakingItems(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const workers = 2
		ctx, cancel := context.WithCancel(context.Background())
		release := make(chan struct{})
		var mu sync.Mutex
		ran := 0
		stuck := fakeCheck("stuck", ScopesOf(ScopeFile), func(file model.File) []model.Message {
			mu.Lock()
			ran++
			mu.Unlock()
			<-release
			return []model.Message{{Content: "done", Source: file}}
		})
		entries := compileFakes(t, config.Config{}, stuck).scopes[ScopeFile]
		var items []workItem
		for i := range 10 {
			items = append(items, workItem{File: model.File{Name: fmt.Sprintf("f%d", i)}, Checks: entries})
		}

		done := make(chan []model.Message)
		go func() { done <- runItems(ctx, items, workers, nil) }()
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

func TestSafeRunCheck_CrashArrivesInDiagnostics(t *testing.T) {
	crash := fakeCheck("crash", ScopesOf(ScopeFile), func(model.File) []model.Message { panic("boom") })

	res := Run(context.Background(), &model.Logger{}, compileFakes(t, config.Config{}, crash), []model.File{{Name: "a.txt"}}, nil, nil, nil)

	want := "Check crash on file 'a.txt' panicked: boom\ngoroutine "
	if len(res.Diagnostics) != 1 || !strings.HasPrefix(res.Diagnostics[0], want) {
		t.Errorf("diagnostics %q, want one line starting %q", res.Diagnostics, want)
	}
}
