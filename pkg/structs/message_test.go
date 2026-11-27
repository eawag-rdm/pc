package structs

import (
	"reflect"
	"testing"
)

func TestMessage_NonSkipDefaults(t *testing.T) {
	// The zero value of Message must be a non-skip message (Skipped false) so
	// ordinary check output is never mis-routed as a size-skip.
	var message Message
	if message.Skipped {
		t.Error("zero-value Message.Skipped must be false")
	}
}

func TestMessage_SourceInterface(t *testing.T) {
	// Test that both File and Repository are usable as a Message Source.
	// Compile-time check: these assignments verify interface satisfaction.
	var _ Source = File{Name: "test.txt"}
	var _ Source = Repository{Files: []File{}}
}

func TestSkip(t *testing.T) {
	file := File{Name: "big.bin", Path: "/path/to/big.bin"}
	got := Skip(file, "too big")
	want := Message{Content: "too big", Source: file, Skipped: true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Skip = %+v, want %+v", got, want)
	}
}
