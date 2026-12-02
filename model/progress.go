package model

import "fmt"

// ProgressPhase names the part of a scan a progress report comes from.
type ProgressPhase uint8

const (
	PhaseFileChecks      ProgressPhase = iota + 1 // the per-file phase
	PhaseArchiveFileList                          // the member-name walk of every archive
	PhaseArchiveContent                           // the member-content scan of every archive
	PhaseRepository                               // the repository-wide checks
	PhaseFinalizing                               // every phase has run

	// phaseEnd is one past the last phase and never a phase the engine reports:
	// it counts the block above so the pin below can.
	phaseEnd
)

var progressPhaseNames = [...]string{"file", "archive-file-list", "archive-content", "repository", "finalizing"}

// Compile-time check: progressPhaseNames has exactly one name per phase.
var _ = [1]struct{}{}[len(progressPhaseNames)-(int(phaseEnd)-1)]

// String returns the phase's debug name, for test failures: the tui and
// analysis tests print it, and the tui test walks the phase set by it. The
// text a user reads is worded by the frontend.
func (p ProgressPhase) String() string {
	if i := int(p) - 1; i >= 0 && i < len(progressPhaseNames) {
		return progressPhaseNames[i]
	}
	return fmt.Sprintf("phase(%d)", uint8(p))
}

// Progress is one report of a scan's progress: the phase it comes from and the
// run's counters, Current of Total tests, which is what a progress bar is drawn
// from.
type Progress struct {
	Phase   ProgressPhase
	Current int
	Total   int
	// Start marks the report that opens a phase, as opposed to a count from
	// inside one.
	Start bool
}
