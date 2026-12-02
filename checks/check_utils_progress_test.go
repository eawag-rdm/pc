package checks

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/eawag-rdm/pc/model"
)

// progressFiles builds n files in memory. Nothing is written to disk: the mock
// check never opens them and dispatch selects on the name alone.
func progressFiles(n int) []model.File {
	files := make([]model.File, 0, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("file%04d.txt", i)
		files = append(files, model.File{Name: name, Path: filepath.Join("testdata-none", name)})
	}
	return files
}

// TestApplyAllChecks_ReportsPhasesAndFileCounts pins what the engine reports: the
// phase of each report, the Start flag, and the file phase's counts, which open at
// nothing done and end on the size of the dispatched work list.
func TestApplyAllChecks_ReportsPhasesAndFileCounts(t *testing.T) {
	files := progressFiles(6)
	plan := NewPlan(map[Scope][]PlanEntry{
		ScopeFile: {mockEntry("counted", func(model.File) []model.Message { return nil })},
	})

	// Reports arrive on the collect loop's goroutine, which is this one, so an
	// unguarded slice is safe here.
	var reports []model.Progress
	applyAllChecks(context.Background(), &model.Logger{}, plan, files, func(p model.Progress) {
		reports = append(reports, p)
	})

	opened := 0
	var ticks []int
	var tail []model.ProgressPhase
	for _, p := range reports {
		if p.Phase != model.PhaseFileChecks {
			tail = append(tail, p.Phase)
			continue
		}
		if p.Total != len(files) {
			t.Fatalf("a file phase report announced a total of %d, want the %d dispatched items", p.Total, len(files))
		}
		if p.Start {
			opened++
			if p.Current != 0 {
				t.Fatalf("the file phase opened with %d items already done", p.Current)
			}
			continue
		}
		ticks = append(ticks, p.Current)
	}

	if opened != 1 {
		t.Fatalf("the file phase must announce itself exactly once, got %d reports with nothing done", opened)
	}
	if len(ticks) == 0 {
		t.Fatal("the file phase never reported a count - a frontend cannot reconstruct one")
	}
	previous := 0
	for i, tick := range ticks {
		if tick <= previous {
			t.Fatalf("count %d did not advance: %d after %d", i, tick, previous)
		}
		previous = tick
	}
	if last := ticks[len(ticks)-1]; last != len(files) {
		t.Fatalf("the file phase ended at %d of %d dispatched items", last, len(files))
	}

	// The phases behind the file phase report once each, in dispatch order.
	want := []model.ProgressPhase{model.PhaseArchiveFileList, model.PhaseArchiveContent, model.PhaseRepository, model.PhaseFinalizing}
	if !slices.Equal(tail, want) {
		t.Fatalf("phases reported after the file phase: got %v, want %v", tail, want)
	}
}
