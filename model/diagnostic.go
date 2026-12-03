package model

import (
	"fmt"
	"sync"
)

// Logger buffers the run-wide lines of one run for the operator: each run
// makes its own and hands it to whatever reports during the run - checks,
// parsers - and the run's entry point drains it.
type Logger struct {
	messages []string
	mu       sync.Mutex
}

// Warn buffers a run-wide line for the operator; a problem with one file
// is a note on that file instead.
func (l *Logger) Warn(format string, args ...interface{}) {
	if l == nil {
		return
	}
	message := fmt.Sprintf(format, args...)
	l.mu.Lock()
	l.messages = append(l.messages, message)
	l.mu.Unlock()
}

// Drain takes the captured messages and clears the buffer in one critical
// section, so a diagnostic emitted by a still-running goroutine is either in
// this drain or left for the next one, never dropped.
func (l *Logger) Drain() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	messages := l.messages
	l.messages = nil
	return messages
}
