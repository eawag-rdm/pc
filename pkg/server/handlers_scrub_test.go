package server

import (
	"context"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// TestConvertScanDiagnostics asserts the server-mode split of raw scan
// diagnostics: one soft skip acknowledgement per distinct affected file
// (Subject, for diagnostics that carry no File), and subject-less diagnostics log-only. It covers both
// sources, since analysis.Run hands the handler one merged set: diagnostics the
// engine returned by value, and diagnostics it drained from the global.
func TestConvertScanDiagnostics(t *testing.T) {
	output.GlobalLogger.SetJSONMode(true)
	output.GlobalLogger.ClearMessages()

	// Two diagnostics for the SAME file, one for another file, one subject-less.
	// data.csv's File is named by its name alone, like a name-only diagnostic's.
	dataCSV := structs.File{Path: "data.csv", Name: "data.csv", RelPath: "data.csv"}
	output.GlobalLogger.FileWarningOf(dataCSV, "Error getting file info '/nfsmount/ckan/default/resources/aaa/bbb/ccc': stat: permission denied")
	output.GlobalLogger.FileWarningOf(dataCSV, "Error reading file '/nfsmount/ckan/default/resources/aaa/bbb/ccc': read: i/o error")
	output.GlobalLogger.Warning("CKAN request failed with status code 500")

	// analysis.Run hands the handler the run's WHOLE diagnostic set: what it
	// drained from the global (the three above) plus what the check engine
	// returned by value (the two name-only ones below). Both classes must be
	// split the same way.
	nameOnly := func(subject, message string) structs.Diagnostic {
		return structs.Diagnostic{Level: structs.DiagError, Message: message, Subject: subject, Timestamp: "2026-08-13T00:00:00Z"}
	}
	diags := append(output.GlobalLogger.Drain(),
		nameOnly("archive.zip", "Processing archive 'archive.zip' failed: internal error"),
		nameOnly("broken.zip", "Check IsFreeOfKeywords on file 'broken.zip' failed: internal error"),
	)

	h := NewHandler(&config.Config{}, Config{}, discardLogger(), testPlan(&config.Config{}))
	soft := h.convertScanDiagnostics(context.Background(), "pkg-x", diags)

	if len(soft) != 3 {
		t.Fatalf("expected 3 deduplicated soft skips, got %d: %v", len(soft), soft)
	}
	subjects := map[string]bool{}
	for _, m := range soft {
		if !m.Skipped {
			t.Errorf("soft acknowledgement must be a skip entry, got %+v", m)
		}
		if m.Content != unscannedReason {
			t.Errorf("soft acknowledgement must use the soft reason, got %+v", m)
		}
		f, ok := m.Source.(structs.File)
		if !ok {
			t.Fatalf("soft acknowledgement source must be a File, got %T", m.Source)
		}
		// Known by name only: the name is its path too (the report shows the
		// path relative, never Path).
		if f.Path != f.Name || f.RelPath != f.Name {
			t.Errorf("name-only acknowledgement must be named by its name alone, got %+v", f)
		}
		if strings.Contains(m.Content, "/nfsmount") || strings.Contains(m.Content, "Error") {
			t.Errorf("soft acknowledgement leaks raw diagnostic text: %+v", m)
		}
		subjects[f.Name] = true
	}
	if !subjects["data.csv"] || !subjects["archive.zip"] {
		t.Errorf("expected soft skips for data.csv and archive.zip, got %v", subjects)
	}
	// The engine-returned diagnostic must be acknowledged exactly like a
	// global-sourced one - the value channel is not a second-class input.
	if !subjects["broken.zip"] {
		t.Errorf("engine-returned diagnostic produced no soft skip, got %v", subjects)
	}
}

// TestConvertScanDiagnostics_SameNameTwoFiles: two files of one display name
// are two files, and each gets its own acknowledgement sourced at it (Q10);
// two diagnostics about one file still give one, and a member is not its
// archive.
func TestConvertScanDiagnostics_SameNameTwoFiles(t *testing.T) {
	notesA := structs.File{Path: "/store/a/notes.txt", Name: "notes.txt", RelPath: "a/notes.txt", DisplayName: "notes.txt"}
	notesB := structs.File{Path: "/store/b/notes.txt", Name: "notes.txt", RelPath: "b/notes.txt", DisplayName: "notes.txt"}
	archive := structs.File{Path: "/store/data.zip", Name: "data.zip", RelPath: "data.zip", DisplayName: "data.zip"}
	member := structs.NewMember(archive, "data.zip", 1)
	diag := func(f structs.File, msg string) structs.Diagnostic {
		return structs.Diagnostic{Level: structs.DiagWarning, Message: msg, Subject: f.GetDisplayName(), File: &f}
	}
	diags := []structs.Diagnostic{
		diag(notesA, "first"), diag(notesB, "second"), diag(notesA, "again"),
		diag(archive, "archive"), diag(member, "member"),
	}

	h := NewHandler(&config.Config{}, Config{}, discardLogger(), testPlan(&config.Config{}))
	soft := h.convertScanDiagnostics(context.Background(), "pkg-x", diags)

	var got []string
	for _, m := range soft {
		f := m.Source.(structs.File)
		if m.Content != unscannedReason {
			t.Errorf("acknowledgement text changed: %q", m.Content)
		}
		got = append(got, f.ArchiveName+"|"+f.RelPath)
	}
	want := []string{"|a/notes.txt", "|b/notes.txt", "|data.zip", "data.zip|data.zip"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("acknowledgements = %q, want %q", got, want)
	}
}
