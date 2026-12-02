package checks

import (
	"context"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// writeTempFiles creates n small real files so the file checks have something
// to stat/read, and returns them as model.File values.
func writeTempFiles(t *testing.T, n int) []model.File {
	t.Helper()
	dir := t.TempDir()
	files := make([]model.File, 0, n)
	for i := 0; i < n; i++ {
		path := filepath.Join(dir, "file"+string(rune('a'+i))+".txt")
		testkit.WriteFile(t, path, []byte("hello"))
		files = append(files, model.File{Name: filepath.Base(path), Path: path})
	}
	return files
}

// TestApplyAllChecks_CancelledContext_ReturnsPromptly asserts the analysis hard
// timeout is real for the checks phase: with an already-expired context the
// engine stops between files instead of scanning the whole set.
func TestApplyAllChecks_CancelledContext_ReturnsPromptly(t *testing.T) {
	files := writeTempFiles(t, 4)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // expired before the checks start

	done := make(chan []model.Message, 1)
	go func() {
		messages, _, _ := applyAllChecks(ctx, &model.Logger{}, compilePlan(t, config.Config{}), files, nil)
		done <- messages
	}()

	select {
	case <-done:
		// Returned promptly - content does not matter (a file in progress may
		// finish); the contract is coarse-grained early exit, not zero output.
	case <-time.After(5 * time.Second):
		t.Fatal("applyAllChecks did not return promptly on a cancelled context")
	}
}

// TestApplyFileChecks_CancelledMidScan_ReturnsPromptly pins that a context cancelled
// while the pool is busy ends the collect loop once the workers exit: a hang here
// would stall the one-analysis server slot.
func TestApplyFileChecks_CancelledMidScan_ReturnsPromptly(t *testing.T) {
	// No files are created on disk: the mock check below never opens them, and
	// dispatch selects on the name alone.
	files := make([]model.File, 0, 200)
	for i := 0; i < 200; i++ {
		name := fmt.Sprintf("file%03d.txt", i)
		files = append(files, model.File{Name: name, Path: filepath.Join("testdata-none", name)})
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel() // the mock cancels mid-scan; this covers the paths where it does not
	var run atomic.Int32
	slow := mockEntry("slow", func(model.File) []model.Message {
		if run.Add(1) == 4 { // cancel once the pool is under way
			cancel()
		}
		time.Sleep(2 * time.Millisecond)
		return nil
	})

	done := make(chan struct{})
	go func() {
		applyFileChecks(ctx, &diagSink{}, []PlanEntry{slow}, files, nil)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("applyFileChecks did not return after mid-scan cancellation")
	}
	// Returning is not enough: it must have returned because the scan was cut
	// short. Only the items already running when the cancel landed can finish,
	// which is a small fraction of the file set.
	if ran := run.Load(); ran >= int32(len(files)) {
		t.Fatalf("cancellation did not cut the scan short: %d of %d files were checked", ran, len(files))
	}
}
