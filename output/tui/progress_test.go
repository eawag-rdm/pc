package tui

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/model"
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// plain is s as a dynamic-colour TextView shows it.
func plain(s string) string {
	return tview.NewTextView().SetDynamicColors(true).SetText(s).GetText(true)
}

func TestProgressLine(t *testing.T) {
	half := &model.Progress{Phase: model.PhaseFileChecks, Current: 5, Total: 10}
	tests := []struct {
		name  string
		p     *model.Progress
		width int
		want  string
	}{
		{"before the first report", nil, 80, "⠙ Preparing to scan...  1:05"},
		{"no total yet", &model.Progress{}, 80, "⠙ Preparing to scan...  1:05"},
		{"bar at 80 columns", half, 80, "⠙ " + strings.Repeat("█", 15) + strings.Repeat("░", 15) + " 5/10  50%  Running file tests...  1:05"},
		{"bar shrinks", half, 60, "⠙ " + strings.Repeat("█", 9) + strings.Repeat("░", 9) + " 5/10  50%  Running file tests...  1:05"},
		{"no room for a bar", half, 40, "⠙ 5/10  50%  Running file tests...  1:05"},
		{"current past total", &model.Progress{Phase: model.PhaseFinalizing, Current: 12, Total: 10}, 40, "⠙ 10/10 100%  Finalizing results...  1:05"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := plain(progressLine(tt.p, 1, 65*time.Second, tt.width)); got != tt.want {
				t.Errorf("progressLine = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestProgressReportsDoNotDraw pins the redraw policy: a report is stored,
// not drawn. No event loop runs here, so a report that queued a redraw would
// never return.
func TestProgressReportsDoNotDraw(t *testing.T) {
	a := NewScanningApp()
	before := a.progressBar.GetText(false)
	for i := range 1000 {
		a.UpdateScanProgress(model.Progress{Phase: model.PhaseFileChecks, Current: i, Total: 1000})
	}
	if got := a.progressBar.GetText(false); got != before {
		t.Errorf("a progress report changed the progress line to %q", got)
	}
	a.frame()
	if got := a.progressBar.GetText(true); !strings.Contains(got, "999/1000  99%  Running file tests...") {
		t.Errorf("the frame shows %q, want the latest report", got)
	}
}

// TestFrameAfterTheScanChangesNothing pins that a frame queued before the
// scan ended does not draw over its result.
func TestFrameAfterTheScanChangesNothing(t *testing.T) {
	a := NewScanningApp()
	a.showReport(buildReport(nil, localFile("only.txt")))
	want := a.progressBar.GetText(false)
	a.frame()
	if got := a.progressBar.GetText(false); got != want {
		t.Errorf("progress line = %q, want %q", got, want)
	}
}

// TestAnimationDrawsPerFrame runs the event loop on a simulation screen under
// a flood of progress reports and counts the draws: one per frame at most (and
// the first draw), never one per report. It also pins that a failed scan ends
// the animation with its error.
func TestAnimationDrawsPerFrame(t *testing.T) {
	a := NewScanningApp()
	screen := tcell.NewSimulationScreen("UTF-8")
	a.app.SetScreen(screen)
	var draws atomic.Int64
	a.app.SetAfterDrawFunc(func(tcell.Screen) { draws.Add(1) })

	runErr := make(chan error, 1)
	go func() { runErr <- a.Run() }()

	const reports = 200_000
	start := time.Now()
	for i := range reports {
		a.UpdateScanProgress(model.Progress{Phase: model.PhaseFileChecks, Current: i, Total: reports})
	}
	time.Sleep(3 * frameTime)
	a.ScanFailed(errors.New("disk [gone]"))
	frames := int64(time.Since(start)/frameTime) + 1

	var line string
	a.app.QueueUpdate(func() { line = a.progressBar.GetText(true) })
	a.app.Stop()
	if err := <-runErr; err != nil {
		t.Fatalf("Run: %v", err)
	}

	// The first draw, one per frame and the failure.
	if n := draws.Load(); n < 2 || n > frames+2 {
		t.Errorf("%d draws for %d reports in %d frames", n, reports, frames)
	}
	if want := "Scan failed: disk [" + tagBreak + "gone]"; line != want {
		t.Errorf("progress line = %q, want %q", line, want)
	}
	if a.scanning() {
		t.Error("the animation runs after the scan failed")
	}
}

// TestProgressLabelWordsEveryPhase pins the progress line's wording BYTE FOR
// BYTE. The engine reports a phase and counters and nothing else; this mapping
// is the only place they become words, so it alone decides what a user reads
// while a scan runs, and these are the strings the line has always shown. The
// count of tests stands apart, for every phase (progressLine).
//
// The last two cases cover what the switch does with a phase it has no arm for:
// a zero-valued report from a wiring slip and a phase added later must both
// leave the line labelled rather than blank.
func TestProgressLabelWordsEveryPhase(t *testing.T) {
	tests := []struct {
		name     string
		progress model.Progress
		want     string
	}{
		{"file phase opens", model.Progress{Phase: model.PhaseFileChecks, Current: 0, Total: 12, Start: true}, "Running file checks..."},
		{"file phase counts", model.Progress{Phase: model.PhaseFileChecks, Current: 3, Total: 12}, "Running file tests..."},
		{"archive file list", model.Progress{Phase: model.PhaseArchiveFileList, Current: 12, Total: 12, Start: true}, "Running archive file list tests..."},
		{"archive content", model.Progress{Phase: model.PhaseArchiveContent, Current: 12, Total: 12, Start: true}, "Running archive content tests..."},
		{"repository", model.Progress{Phase: model.PhaseRepository, Current: 12, Total: 12, Start: true}, "Running repository tests..."},
		{"finalizing", model.Progress{Phase: model.PhaseFinalizing, Current: 14, Total: 14, Start: true}, "Finalizing results..."},
		{"unset report", model.Progress{}, "Scanning..."},
		{"unknown phase", model.Progress{Phase: model.PhaseFinalizing + 1, Start: true}, "Scanning..."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := progressLabel(tt.progress); got != tt.want {
				t.Errorf("progressLabel(%+v) = %q, want %q", tt.progress, got, tt.want)
			}
		})
	}

	// Coverage of the phase set itself. ProgressPhase.String() names exactly the
	// declared phases and falls back to "phase(N)" past them, so this walks the
	// set without hard-coding its size: a phase added to the engine's boundary
	// type and forgotten here would fall through to the neutral label. The walk
	// is bounded because ProgressPhase is a uint8 and the fallback's wording is
	// another package's to change: unbounded, a reworded fallback would wrap the
	// counter and hang CI instead of failing here.
	for p := model.ProgressPhase(1); p < 64; p++ {
		if strings.HasPrefix(p.String(), "phase(") {
			break
		}
		if label := progressLabel(model.Progress{Phase: p, Start: true}); label == "Scanning..." {
			t.Errorf("phase %s has no wording of its own, got the fallback %q", p, label)
		}
	}
}

// TestShowReportEndsTheProgressBar pins that the finished report replaces the
// last progress text: without it the line stays on "Finalizing results...".
func TestShowReportEndsTheProgressBar(t *testing.T) {
	a := NewScanningApp()
	a.progressBar.SetText("Finalizing results...")
	a.showReport(buildReport(nil, localFile("only.txt")))
	if got, want := a.progressBar.GetText(false), "[green]Scan complete:[-] 1 file"; got != want {
		t.Errorf("progress line = %q, want %q", got, want)
	}
}
