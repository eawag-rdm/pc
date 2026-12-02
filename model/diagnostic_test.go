package model

import (
	"sync"
	"testing"
)

func TestLogger_ConcurrentAccess(t *testing.T) {
	logger := &Logger{}
	var wg sync.WaitGroup
	numGoroutines := 100

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			logger.Warning("Warning from %d", id)
			logger.FileWarningOf(File{Name: "a.txt"}, "File warning from %d", id)
		}(i)
	}

	wg.Wait()

	messages := logger.Drain()
	if len(messages) != numGoroutines*2 {
		t.Errorf("Expected %d messages, got %d", numGoroutines*2, len(messages))
	}
}

// TestFileWarning_SubjectTagging asserts FileWarningOf buffers the same
// message text as Warning but tagged with a subject, and that a plain
// Warning stays subject-less (the omitempty JSON contract).
func TestFileWarning_SubjectTagging(t *testing.T) {
	logger := &Logger{}

	logger.FileWarningOf(File{Path: "/some/path", Name: "data.csv"}, "Error reading file '%s': %v", "/some/path", "boom")
	logger.Warning("plain warning")

	msgs := logger.Drain()
	if len(msgs) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(msgs))
	}
	if msgs[0].Subject != "data.csv" || msgs[0].Level != "warning" || msgs[0].Message != "Error reading file '/some/path': boom" {
		t.Errorf("FileWarningOf mis-buffered: %+v", msgs[0])
	}
	if msgs[1].Subject != "" {
		t.Errorf("plain Warning must stay subject-less: %+v", msgs[1])
	}
}

// TestDrain_TakesAndClearsAtomically pins that Drain returns what was
// buffered AND empties the buffer in one critical section, so a second Drain
// cannot re-report the same diagnostic into another run's results.
func TestDrain_TakesAndClearsAtomically(t *testing.T) {
	logger := &Logger{}
	logger.Warning("first run")

	drained := logger.Drain()
	if len(drained) != 1 || drained[0].Message != "first run" {
		t.Fatalf("Drain did not return the buffered message: %v", drained)
	}
	if len(logger.messages) != 0 {
		t.Errorf("Drain left the buffer loaded: %v", logger.messages)
	}
	if again := logger.Drain(); len(again) != 0 {
		t.Errorf("second Drain re-reported %v", again)
	}

	logger.Warning("second run")
	if got := logger.Drain(); len(got) != 1 || got[0].Message != "second run" {
		t.Errorf("buffer did not restart cleanly, got %v", got)
	}
	if drained[0].Message != "first run" {
		t.Errorf("the first drain's slice was mutated: %v", drained)
	}
}

// TestFileWarningOf_CarriesFile asserts FileWarningOf tags the display name
// as the subject and carries a copy of the File without its MemberNames.
func TestFileWarningOf_CarriesFile(t *testing.T) {
	logger := &Logger{}
	file := File{Path: "/scan/a/notes.txt", Name: "notes.txt", RelPath: "a/notes.txt", DisplayName: "notes.txt"}
	withNames := file
	withNames.MemberNames = NewArchiveNameCollector(1)

	logger.FileWarningOf(withNames, "Error reading file '%s'", file.Path)

	msgs := logger.Drain()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if m := msgs[0]; m.Level != DiagWarning || m.Subject != "notes.txt" || m.File == nil || *m.File != file {
		t.Errorf("mis-buffered: %+v (file %+v)", m, m.File)
	}
}
