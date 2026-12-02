package model

import (
	"fmt"
	"sync"
	"time"
)

// Logger buffers the diagnostics of one run: each run makes its own and hands
// it to whatever reports during the run - collectors, checks, parsers - and the
// run's entry point drains it into its result.
type Logger struct {
	messages []Diagnostic
	mu       sync.Mutex
}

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
// acknowledge that file and two files of one name stay two.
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
// this drain or left for the next one, never dropped.
func (l *Logger) Drain() []Diagnostic {
	l.mu.Lock()
	defer l.mu.Unlock()
	messages := l.messages
	l.messages = nil
	return messages
}

// DiagLevel is the severity of a Diagnostic.
type DiagLevel string

const (
	DiagError   DiagLevel = "error"
	DiagWarning DiagLevel = "warning"
	DiagInfo    DiagLevel = "info"
)

// Diagnostic is an operator-facing note about the run, not about the data. One
// with a File may be shown to the depositor; one without is for the operator
// only.
type Diagnostic struct {
	Level   DiagLevel
	Message string
	// Timestamp is RFC3339, stamped when the diagnostic is emitted.
	Timestamp string
	Subject   string
	// File is the file a per-file diagnostic is about, nil when the producer
	// had only its name.
	File *File
}
