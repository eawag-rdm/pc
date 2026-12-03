package tui

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/model"
	"github.com/gdamore/tcell/v2"
)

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

func TestProgressReportsDoNotDraw(t *testing.T) {
	// No event loop runs here: a report that queued a redraw would block.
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

func TestScanFailed(t *testing.T) {
	a := NewScanningApp()
	a.app.SetScreen(tcell.NewSimulationScreen("UTF-8"))
	runErr := make(chan error, 1)
	go func() { runErr <- a.Run() }()
	a.ScanFailed(errors.New("disk [gone]"))
	var line string
	var scanning bool
	a.app.QueueUpdate(func() { line, scanning = a.progressBar.GetText(true), a.scanning() })
	a.app.Stop()
	if err := <-runErr; err != nil {
		t.Fatalf("Run: %v", err)
	}
	if want := "Scan failed: disk [" + tagBreak + "gone]"; line != want {
		t.Errorf("progress line = %q, want %q", line, want)
	}
	if scanning {
		t.Error("the animation runs after the scan failed")
	}
}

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

	// Coverage of the phase set itself.
	for p := model.ProgressPhase(1); p < 64; p++ {
		if strings.HasPrefix(p.String(), "phase(") {
			break
		}
		if label := progressLabel(model.Progress{Phase: p, Start: true}); label == "Scanning..." {
			t.Errorf("phase %s has no wording of its own, got the fallback %q", p, label)
		}
	}
}

func TestShowReportEndsTheProgressBar(t *testing.T) {
	a := NewScanningApp()
	a.progressBar.SetText("Finalizing results...")
	a.showReport(buildReport(nil, localFile("only.txt")))
	a.frame() // queued before the scan ended
	if got, want := a.progressBar.GetText(false), "[green]Scan complete:[-] 1 file"; got != want {
		t.Errorf("progress line = %q, want %q", got, want)
	}
}

func TestLayoutWhileScanning(t *testing.T) {
	a := NewScanningApp()
	a.UpdateScanProgress(model.Progress{Phase: model.PhaseFileChecks, Current: 3, Total: 12})
	draw(t, a, 80, 24) // the frame reads the line's width
	a.frame()
	lines := draw(t, a, 80, 24)
	if want := "⠹ " + strings.Repeat("█", 7) + strings.Repeat("░", 23) + " 3/12  25%  Running file tests...  0:00"; lines[22] != want {
		t.Errorf("progress line %q, want %q", lines[22], want)
	}
}

func TestAnimationDrawsPerFrame(t *testing.T) {
	a := NewScanningApp()
	a.app.SetScreen(tcell.NewSimulationScreen("UTF-8"))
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
	frames := int64(time.Since(start)/frameTime) + 1
	a.app.Stop()
	if err := <-runErr; err != nil {
		t.Fatalf("Run: %v", err)
	}
	if n := draws.Load(); n < 2 || n > frames+2 {
		t.Errorf("%d draws for %d reports in %d frames", n, reports, frames)
	}
}
