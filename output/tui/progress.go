package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/eawag-rdm/pc/model"
)

// frameTime is the time between two frames of the wait animation: the
// progress line is redrawn this often while the scan runs, however many
// progress reports arrive.
const frameTime = 100 * time.Millisecond

var spinner = [...]string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// UpdateScanProgress records one progress report from the scan engine. It is
// called on the scan goroutine and only stores the report: the next frame
// draws the latest one.
func (a *App) UpdateScanProgress(p model.Progress) {
	a.progress.Store(&p)
}

// ScanFailed ends the wait animation with the scan's error, from any
// goroutine.
func (a *App) ScanFailed(err error) {
	a.app.QueueUpdateDraw(func() {
		a.settle()
		a.progressBar.SetText("[red]Scan failed: " + safeText(err.Error()) + "[-]")
	})
}

// scanning reports whether the wait animation still runs.
func (a *App) scanning() bool {
	select {
	case <-a.settled:
		return false
	default:
		return true
	}
}

// settle ends the wait animation.
func (a *App) settle() {
	a.settleOnce.Do(func() { close(a.settled) })
}

// animate draws one frame per frameTime until the scan has ended or the
// viewer has closed. A frame queued when the viewer closes is never drawn and
// leaves this goroutine waiting; the process exits right after.
func (a *App) animate() {
	t := time.NewTicker(frameTime)
	defer t.Stop()
	for {
		select {
		case <-a.settled:
			return
		case <-t.C:
			a.app.QueueUpdateDraw(a.frame)
		}
	}
}

// frame draws the next frame of the wait animation; it runs on the event
// loop.
func (a *App) frame() {
	if !a.scanning() {
		return // queued before the scan ended
	}
	a.frames++
	_, _, width, _ := a.progressBar.GetInnerRect()
	a.progressBar.SetText(progressLine(a.progress.Load(), a.frames, time.Since(a.started), width))
}

// progressLine is the progress line of a running scan for a line of width
// cells: spinner, bar (when it fits), tests run of the total, percent, the
// phase's wording and the time since the start. p is nil before the first
// report.
func progressLine(p *model.Progress, frame int, elapsed time.Duration, width int) string {
	spin := spinner[frame%len(spinner)]
	secs := int(elapsed.Seconds())
	clock := fmt.Sprintf("[::d]%d:%02d[::-]", secs/60, secs%60)
	if p == nil || p.Total <= 0 {
		return fmt.Sprintf("[yellow]%s[-] Preparing to scan...  %s", spin, clock)
	}
	current := min(max(p.Current, 0), p.Total)
	count := fmt.Sprintf("%d/%d", current, p.Total)
	label := progressLabel(*p)
	bar := ""
	if n := min(width-len(count)-len(label)-17, 30); n >= 10 {
		filled := n * current / p.Total
		bar = "[green]" + strings.Repeat("█", filled) + "[-::d]" + strings.Repeat("░", n-filled) + "[::-] "
	}
	return fmt.Sprintf("[yellow]%s[-] %s%s %3d%%  %s  %s", spin, bar, count, 100*current/p.Total, label, clock)
}

// progressLabel words one progress report for the progress line.
func progressLabel(p model.Progress) string {
	switch p.Phase {
	case model.PhaseFileChecks:
		// The phase announces itself before anything of it has run, then
		// reports the tests it has behind it.
		if p.Start {
			return "Running file checks..."
		}
		return "Running file tests..."
	case model.PhaseArchiveFileList:
		return "Running archive file list tests..."
	case model.PhaseArchiveContent:
		return "Running archive content tests..."
	case model.PhaseRepository:
		return "Running repository tests..."
	case model.PhaseFinalizing:
		return "Finalizing results..."
	default:
		// A phase this build does not know still has to leave the line labelled.
		return "Scanning..."
	}
}
