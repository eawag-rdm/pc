package checks

import (
	"github.com/eawag-rdm/pc/model"
)

// diagSink is the run-scoped diagnostic state of ONE scan. It is created by
// the entry point (applyAllChecks), threaded to every frame that can emit, and
// read once the scan is over - it is never package-level: what the engine
// reports about a run travels back to the caller instead of through a process
// global that only one frontend drains.
//
// A sink is never nil, and runItems panics on one: a nil sink is a CRASH,
// not a silent loss - logPanic runs inside a deferred recover, where a nil
// dereference is a second panic while unwinding that no recover catches.
//
// logger is the run's one diagnostics buffer: the engine (a recovered panic,
// an unreadable archive file list) reports to it as the checks and parsers do
// through the run's Session, so its diagnostics are in the order they were
// emitted. A nil logger discards them - the zero value most tests and
// benchmarks use. rules carries the marks the selection passes leave behind,
// which become diagnostics of their own when the run ends; a nil rules is
// reporting OFF. pdfs is the run's PDF list (pdf_files in the report); its
// zero value is an empty tracker, so every sink has one.
type diagSink struct {
	logger *model.Logger
	rules  *ruleReport
	pdfs   fileTracker
}
