package output

import (
	"fmt"
	"sync"
	"time"

	"github.com/eawag-rdm/pc/pkg/structs"
)

// LogMessage is the buffered diagnostic. It is an ALIAS of structs.Diagnostic,
// not a second type: the check engine returns structs.Diagnostic values and
// they arrive here unconverted. structs.Diagnostic
// carries the field documentation, including which diagnostics may reach a
// depositor-facing response.
type LogMessage = structs.Diagnostic

// Logger buffers the diagnostics of one run: each run makes its own and hands
// it to whatever reports during the run - collectors, checks, readers - and
// the run's entry point drains it into its result. The zero value is ready to
// use, and it is safe for concurrent use. A nil *Logger discards what it is
// given: for callers that report to no run.
type Logger struct {
	messages []LogMessage
	mu       sync.Mutex
}

// log buffers one message.
func (l *Logger) log(level structs.DiagLevel, subject string, file *structs.File, format string, args ...interface{}) {
	if l == nil {
		return
	}
	message := fmt.Sprintf(format, args...)
	l.mu.Lock()
	l.messages = append(l.messages, LogMessage{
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
	l.log(structs.DiagWarning, "", nil, format, args...)
}

// FileWarningOf is Warning about one file: the subject is its display name
// (never a path), and the diagnostic carries the File, so the server can
// acknowledge that file and two files of one name stay two. The copy it keeps
// has no MemberNames: a diagnostic must not pin a member-name collector.
func (l *Logger) FileWarningOf(file structs.File, format string, args ...interface{}) {
	file.MemberNames = nil
	l.log(structs.DiagWarning, file.GetDisplayName(), &file, format, args...)
}

// Drain takes the captured messages and clears the buffer in one critical
// section, so a diagnostic emitted by a still-running goroutine is either in
// this drain or left for the next one, never dropped. The run entry point
// turns the drained buffer into part of its returned Result.
func (l *Logger) Drain() []LogMessage {
	l.mu.Lock()
	defer l.mu.Unlock()
	messages := l.messages
	l.messages = nil
	return messages
}
