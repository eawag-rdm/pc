package model

import (
	"fmt"
	"sync"
	"time"
)

// Logger buffers the diagnostics of one run: each run makes its own and hands
// it to whatever reports during the run - collectors, checks, parsers - and
// the run's entry point drains it into its result. The zero value is ready to
// use, and it is safe for concurrent use. A nil *Logger discards what it is
// given: for callers that report to no run. The buffered items are plain
// Diagnostic values; Diagnostic documents which of them may reach a
// depositor-facing response.
type Logger struct {
	messages []Diagnostic
	mu       sync.Mutex
}

// log buffers one message.
func (l *Logger) log(level DiagLevel, subject string, file *File, format string, args ...interface{}) {
	if l == nil {
		return
	}
	message := fmt.Sprintf(format, args...)
	l.mu.Lock()
	l.messages = append(l.messages, Diagnostic{
		Level:     level,
		Message:   message,
		Timestamp: time.Now().Format(time.RFC3339),
		Subject:   subject,
		File:      file,
	})
	l.mu.Unlock()
}

// Warning buffers a warning.
func (l *Logger) Warning(format string, args ...interface{}) {
	l.log(DiagWarning, "", nil, format, args...)
}

// FileWarningOf is Warning about one file: the subject is its display name
// (never a path), and the diagnostic carries the File, so the server can
// acknowledge that file and two files of one name stay two. The copy it keeps
// has no MemberNames: a diagnostic must not pin a member-name collector.
func (l *Logger) FileWarningOf(file File, format string, args ...interface{}) {
	l.Log(DiagWarning, &file, format, args...)
}

// Log buffers a message at level. file is the file it is about, kept as
// FileWarningOf keeps it, or nil for a run-wide message.
func (l *Logger) Log(level DiagLevel, file *File, format string, args ...interface{}) {
	if file == nil {
		l.log(level, "", nil, format, args...)
		return
	}
	f := *file
	f.MemberNames = nil
	l.log(level, f.GetDisplayName(), &f, format, args...)
}

// Drain takes the captured messages and clears the buffer in one critical
// section, so a diagnostic emitted by a still-running goroutine is either in
// this drain or left for the next one, never dropped. The run entry point
// turns the drained buffer into part of its returned Result.
func (l *Logger) Drain() []Diagnostic {
	l.mu.Lock()
	defer l.mu.Unlock()
	messages := l.messages
	l.messages = nil
	return messages
}
