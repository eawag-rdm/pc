package output

import (
	"github.com/eawag-rdm/pc/pkg/structs"
	"sync"
	"testing"
	"time"
)

func TestLogger_SetJSONMode(t *testing.T) {
	logger := &Logger{jsonMode: false, messages: []LogMessage{}}

	// Test enabling JSON mode
	logger.SetJSONMode(true)
	if !logger.jsonMode {
		t.Error("Expected JSON mode to be enabled")
	}

	// Test disabling JSON mode
	logger.SetJSONMode(false)
	if logger.jsonMode {
		t.Error("Expected JSON mode to be disabled")
	}
}

func TestLogger_Warning_JSONMode(t *testing.T) {
	logger := &Logger{jsonMode: true, messages: []LogMessage{}}

	logger.Warning("Test warning: %s", "example")

	if len(logger.messages) != 1 {
		t.Fatalf("Expected 1 message, got %d", len(logger.messages))
	}

	msg := logger.messages[0]
	if msg.Level != "warning" {
		t.Errorf("Expected level 'warning', got '%s'", msg.Level)
	}

	expectedMessage := "Test warning: example"
	if msg.Message != expectedMessage {
		t.Errorf("Expected message '%s', got '%s'", expectedMessage, msg.Message)
	}

	if msg.Timestamp == "" {
		t.Error("Timestamp should not be empty")
	}

	// Verify timestamp format
	_, err := time.Parse(time.RFC3339, msg.Timestamp)
	if err != nil {
		t.Errorf("Invalid timestamp format: %v", err)
	}
}

func TestLogger_MultipleMessages(t *testing.T) {
	logger := &Logger{jsonMode: true, messages: []LogMessage{}}

	logger.Warning("Warning 1")
	logger.FileWarningOf(structs.File{Name: "a.txt"}, "Warning 2")
	logger.Warning("Warning 3")

	if len(logger.messages) != 3 {
		t.Fatalf("Expected 3 messages, got %d", len(logger.messages))
	}

	// Verify message order
	for i, expected := range []string{"Warning 1", "Warning 2", "Warning 3"} {
		if logger.messages[i].Message != expected {
			t.Errorf("Message %d: expected '%s', got '%s'", i, expected, logger.messages[i].Message)
		}
	}
}

func TestLogger_ClearMessages(t *testing.T) {
	logger := &Logger{jsonMode: true, messages: []LogMessage{}}

	logger.Warning("Test message")
	logger.Warning("Test warning")

	if len(logger.messages) != 2 {
		t.Fatalf("Expected 2 messages before clear, got %d", len(logger.messages))
	}

	logger.ClearMessages()

	if len(logger.messages) != 0 {
		t.Fatalf("Expected 0 messages after clear, got %d", len(logger.messages))
	}
}

func TestLogger_NonJSONMode(t *testing.T) {
	logger := &Logger{jsonMode: false, messages: []LogMessage{}}

	// In non-JSON mode, messages should not be stored
	logger.Warning("Test warning")
	logger.FileWarningOf(structs.File{Name: "a.txt"}, "Test file warning")

	if len(logger.messages) != 0 {
		t.Errorf("Expected 0 stored messages in non-JSON mode, got %d", len(logger.messages))
	}
}

func TestGlobalLogger(t *testing.T) {
	// Test that GlobalLogger is initialized
	if GlobalLogger == nil {
		t.Fatal("GlobalLogger is nil")
	}

	// Reset GlobalLogger state for test
	GlobalLogger.ClearMessages()
	GlobalLogger.SetJSONMode(true)

	GlobalLogger.Warning("Global test message")

	messages := GlobalLogger.Drain()
	if len(messages) != 1 {
		t.Fatalf("Expected 1 message in GlobalLogger, got %d", len(messages))
	}

	if messages[0].Message != "Global test message" {
		t.Errorf("Expected 'Global test message', got '%s'", messages[0].Message)
	}

	// Clean up
	GlobalLogger.ClearMessages()
	GlobalLogger.SetJSONMode(false)
}

func TestLogger_FormattingEdgeCases(t *testing.T) {
	logger := &Logger{jsonMode: true, messages: []LogMessage{}}

	// Test with no formatting
	logger.Warning("Simple message")
	if len(logger.messages) != 1 {
		t.Fatalf("Expected 1 message, got %d", len(logger.messages))
	}

	// Test with multiple format parameters
	logger.Warning("Warning %s %d %v", "test", 42, true)
	if len(logger.messages) != 2 {
		t.Fatalf("Expected 2 messages, got %d", len(logger.messages))
	}

	expectedMessage := "Warning test 42 true"
	if logger.messages[1].Message != expectedMessage {
		t.Errorf("Expected formatted message '%s', got '%s'", expectedMessage, logger.messages[1].Message)
	}

	// Test with empty format string
	logger.Warning("")
	if len(logger.messages) != 3 {
		t.Fatalf("Expected 3 messages, got %d", len(logger.messages))
	}

	if logger.messages[2].Message != "" {
		t.Errorf("Expected empty message, got '%s'", logger.messages[2].Message)
	}
}

func TestLogger_ConcurrentAccess(t *testing.T) {
	logger := &Logger{jsonMode: true, messages: []LogMessage{}}
	var wg sync.WaitGroup
	numGoroutines := 100

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			logger.Warning("Warning from %d", id)
			logger.FileWarningOf(structs.File{Name: "a.txt"}, "File warning from %d", id)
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
	logger := &Logger{jsonMode: true, messages: []LogMessage{}}

	logger.FileWarningOf(structs.File{Path: "/some/path", Name: "data.csv"}, "Error reading file '%s': %v", "/some/path", "boom")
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
	logger := &Logger{jsonMode: true}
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
	logger := &Logger{jsonMode: true, messages: []LogMessage{}}
	file := structs.File{Path: "/scan/a/notes.txt", Name: "notes.txt", RelPath: "a/notes.txt", DisplayName: "notes.txt"}
	withNames := file
	withNames.MemberNames = structs.NewArchiveNameCollector(1)

	logger.FileWarningOf(withNames, "Error reading file '%s'", file.Path)

	msgs := logger.Drain()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if m := msgs[0]; m.Level != structs.DiagWarning || m.Subject != "notes.txt" || m.File == nil || *m.File != file {
		t.Errorf("mis-buffered: %+v (file %+v)", m, m.File)
	}
}
