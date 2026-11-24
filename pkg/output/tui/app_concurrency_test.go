package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

// TestUpdatesFromScanGoroutineWhileKeysArrive drives the real event loop on a
// simulation screen and calls UpdateProgress and UpdateData from another
// goroutine, as main.go does, while key presses are handled.
func TestUpdatesFromScanGoroutineWhileKeysArrive(t *testing.T) {
	// Guards against a data race: only meaningful under -race (CI runs it that way).
	const timeout = 10 * time.Second

	a := NewScanningApp()
	screen := tcell.NewSimulationScreen("UTF-8")
	a.app.SetScreen(screen)
	screen.SetSize(120, 40)

	runErr := make(chan error, 1)
	go func() { runErr <- a.Run() }()

	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		a.app.Stop()
		select {
		case err := <-runErr:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(timeout):
			t.Fatal("Run did not return after Stop")
		}
	}
	defer stop()

	data := &ScanResult{Timestamp: "2024-01-14T10:30:00Z"}
	for i := range 30 {
		name := fmt.Sprintf("file%02d.txt", i)
		data.Scanned = append(data.Scanned, ScannedFile{
			Filename: name,
			Issues:   []CheckSummary{{Checkname: "HasOnlyASCII", IssueCount: 1}},
		})
		data.DetailsSubjectFocused = append(data.DetailsSubjectFocused, SubjectDetails{
			Subject: name,
			Issues:  []CheckIssue{{Checkname: "HasOnlyASCII", Message: "non-ASCII"}},
		})
	}
	data.DetailsCheckFocused = []CheckDetails{{Checkname: "HasOnlyASCII"}, {Checkname: "IsValidName"}}

	updatesDone := make(chan struct{})
	go func() {
		defer close(updatesDone)
		for i := range 20 {
			a.UpdateProgress(i, 20, "Running file tests...")
		}
		a.UpdateData(data)
	}()

	quit := make(chan struct{})
	defer close(quit) // ends key injection on the failure paths too
	keysDone := make(chan struct{})
	go func() {
		defer close(keysDone)
		keys := []tcell.Key{tcell.KeyRight, tcell.KeyDown, tcell.KeyLeft, tcell.KeyUp, tcell.KeyTab, tcell.KeyDown, tcell.KeyTab}
		for i := 0; ; i++ {
			select {
			case <-updatesDone:
				return
			case <-quit:
				return
			default:
			}
			screen.InjectKey(keys[i%len(keys)], 0, tcell.ModNone)
			if i%5 == 0 {
				screen.InjectKey(tcell.KeyRune, 's', tcell.ModNone)
			}
		}
	}()

	select {
	case <-updatesDone:
	case err := <-runErr:
		stopped = true
		t.Fatalf("Run returned before the updates finished: %v", err)
	case <-time.After(timeout):
		t.Fatal("updates did not finish")
	}
	select {
	case <-keysDone:
	case <-time.After(timeout):
		t.Fatal("key injection did not finish")
	}

	// Read the UI state on the event loop, after UpdateData has returned.
	var subjects, checks int
	var info string
	checked := make(chan struct{})
	go func() {
		a.app.QueueUpdate(func() {
			subjects = a.subjectsList.GetItemCount()
			checks = a.checksList.GetItemCount()
			info = a.info.GetText(true)
		})
		close(checked)
	}()
	select {
	case <-checked:
	case <-time.After(timeout):
		t.Fatal("state check did not run on the event loop")
	}
	stop()

	if subjects != len(data.Scanned) {
		t.Errorf("subjects list has %d items, want %d", subjects, len(data.Scanned))
	}
	if checks != len(data.DetailsCheckFocused) {
		t.Errorf("checks list has %d items, want %d", checks, len(data.DetailsCheckFocused))
	}
	if !strings.Contains(info, data.Timestamp) {
		t.Errorf("summary does not show the new timestamp: %q", info)
	}
}
