package utils

import (
	"fmt"
	"sync"
	"time"

	"github.com/eawag-rdm/pc/pkg/helpers"
	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// diagSink collects the run-scoped diagnostics of ONE scan. It is created by
// the entry point (ApplyAllChecks), threaded to every frame that can emit, and
// drained once the scan is over - it is never package-level, which is the
// whole point: what the engine reports about a run travels back to the caller
// by value instead of through a process global that only one frontend drains.
//
// A sink is never nil, and newWorkerPool panics on one: a nil sink is a CRASH,
// not a silent loss - logPanic runs inside a deferred recover, where a nil
// dereference is a second panic while unwinding that no recover catches.
//
// The lock is taken only when a diagnostic is actually emitted - a recovered
// panic or an unreadable archive file list - so a clean scan never touches it.
//
// It is the run's whole diagnostic state, not just its list: rules carries the
// marks the selection passes leave behind, which become diagnostics of their own
// when the run ends. A nil rules is reporting OFF - the zero value every test
// and benchmark sink has. pdfs is the run's PDF list (pdf_files in the
// report); its zero value is an empty tracker, so every sink has one. logger
// is what the run's checks and readers report to, through its Session.
type diagSink struct {
	mu     sync.Mutex
	items  []structs.Diagnostic
	rules  *ruleReport
	pdfs   helpers.FileTracker
	logger output.Logger
}

// newDiagnostic is the single construction site of a structs.Diagnostic in this
// package: the type is the wire shape of the JSON response, so a field added to
// it ships to the caller from wherever the value is built - one site is one
// place to fill it in, two are one that gets forgotten. It stamps the emission
// time itself.
func newDiagnostic(level structs.DiagLevel, subject, message string) structs.Diagnostic {
	return newDiagnosticAt(level, subject, message, time.Now().Format(time.RFC3339))
}

// newDiagnosticAt is newDiagnostic with the RFC3339 stamp supplied by the
// caller, for a batch of verdicts that are all reached at one instant and must
// carry one time (ruleReport.diagnostics).
func newDiagnosticAt(level structs.DiagLevel, subject, message, stamp string) structs.Diagnostic {
	return structs.Diagnostic{
		Level:     level,
		Message:   message,
		Timestamp: stamp,
		Subject:   subject,
	}
}

// add records one diagnostic. file is the file it is about, nil for run-wide
// diagnostics: the subject is its display name (never a path), and the
// diagnostic carries a copy of it without MemberNames, which would pin the
// member-name collector until the report is built; see structs.Diagnostic for
// the audience protocol.
func (d *diagSink) add(level structs.DiagLevel, file *structs.File, format string, args ...interface{}) {
	var subject string
	if file != nil {
		subject = file.GetDisplayName()
	}
	item := newDiagnostic(level, subject, fmt.Sprintf(format, args...))
	if file != nil {
		f := *file
		f.MemberNames = nil
		item.File = &f
	}
	d.mu.Lock()
	d.items = append(d.items, item)
	d.mu.Unlock()
}

// drain returns the collected diagnostics and hands ownership of the slice to
// the caller: items is nilled under the lock, so a late add cannot append into
// the backing array the caller now holds.
func (d *diagSink) drain() []structs.Diagnostic {
	d.mu.Lock()
	defer d.mu.Unlock()
	items := d.items
	d.items = nil
	return items
}
