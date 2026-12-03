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
		})
	}
	wg.Wait()
	if n := len(logger.Drain()); n != 100 {
		t.Errorf("Expected 100 messages, got %d", n)
	}
}

func TestDrain(t *testing.T) {
	logger := &Logger{}
	logger.Warn("first run")

	drained := logger.Drain()
	if len(drained) != 1 || drained[0] != "first run" {
		t.Fatalf("Drain did not return the buffered message: %v", drained)
	}
	if again := logger.Drain(); len(again) != 0 {
		t.Errorf("second Drain re-reported %v", again)
	}

	logger.Warn("second run")
	if got := logger.Drain(); len(got) != 1 || got[0] != "second run" {
		t.Errorf("buffer did not restart cleanly, got %v", got)
	}
	if drained[0] != "first run" {
		t.Errorf("the first drain's slice was mutated: %v", drained)
	}
}
