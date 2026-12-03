package model

import (
	"sync"
	"testing"
)

func TestLoggerConcurrentAccess(t *testing.T) {
	logger := &Logger{}
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			logger.Warn("Warning from %d", i)
			logger.WarnFile(File{Name: "a.txt"}, "File warning from %d", i)
		})
	}
	wg.Wait()
	if n := len(logger.Drain()); n != 200 {
		t.Errorf("Expected 200 messages, got %d", n)
	}
}

func TestWarnFile(t *testing.T) {
	logger := &Logger{}
	file := File{Path: "/scan/a/notes.txt", Name: "notes.txt", RelPath: "a/notes.txt", DisplayName: "notes.txt"}
	withNames := file
	withNames.MemberNames = NewMemberList(1)

	logger.WarnFile(withNames, "Error reading file '%s': %v", file.Path, "boom")
	logger.Warn("plain warning")

	msgs := logger.Drain()
	if len(msgs) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(msgs))
	}
	if m := msgs[0]; m.Level != DiagWarning || m.Subject != "notes.txt" || m.Message != "Error reading file '/scan/a/notes.txt': boom" || m.File == nil || *m.File != file {
		t.Errorf("WarnFile mis-buffered: %+v (file %+v)", m, m.File)
	}
	if msgs[1].Subject != "" || msgs[1].File != nil {
		t.Errorf("plain Warn must stay subject-less: %+v", msgs[1])
	}
}

func TestDrain(t *testing.T) {
	logger := &Logger{}
	logger.Warn("first run")

	drained := logger.Drain()
	if len(drained) != 1 || drained[0].Message != "first run" {
		t.Fatalf("Drain did not return the buffered message: %v", drained)
	}
	if again := logger.Drain(); len(again) != 0 {
		t.Errorf("second Drain re-reported %v", again)
	}

	logger.Warn("second run")
	if got := logger.Drain(); len(got) != 1 || got[0].Message != "second run" {
		t.Errorf("buffer did not restart cleanly, got %v", got)
	}
	if drained[0].Message != "first run" {
		t.Errorf("the first drain's slice was mutated: %v", drained)
	}
}
