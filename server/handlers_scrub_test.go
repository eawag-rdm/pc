package server

import (
	"context"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// unscannedReason is the response's acknowledgement of a file a diagnostic
// names (checks.UnscannedSkip), as docs/content/docs/server.md promises it.
const unscannedReason = "The file could not be fully scanned."

// TestConvertScanDiagnostics asserts the server-mode split of raw scan
// diagnostics: one soft skip acknowledgement per distinct affected file
// (Subject, for diagnostics that carry no File), and subject-less diagnostics log-only. It covers both
// shapes checks.Run hands the handler in one set: diagnostics that carry their
// File, and name-only ones.
func TestConvertScanDiagnostics(t *testing.T) {
	var logger model.Logger

	// Two diagnostics for the SAME file, one for another file, one subject-less.
	// data.csv's File is named by its name alone, like a name-only diagnostic's.
	dataCSV := model.File{Path: "data.csv", Name: "data.csv", RelPath: "data.csv"}
	logger.FileWarningOf(dataCSV, "Error getting file info '/nfsmount/ckan/default/resources/aaa/bbb/ccc': stat: permission denied")
	logger.FileWarningOf(dataCSV, "Error reading file '/nfsmount/ckan/default/resources/aaa/bbb/ccc': read: i/o error")
	logger.Warning("CKAN request failed with status code 500")

	// checks.Run hands the handler the run's WHOLE diagnostic set: the three
	// above plus the two name-only ones below. Both classes must be split the
	// same way.
	nameOnly := func(subject, message string) model.Diagnostic {
		return model.Diagnostic{Level: model.DiagError, Message: message, Subject: subject, Timestamp: "2026-08-13T00:00:00Z"}
	}
	diags := append(logger.Drain(),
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
		f, ok := m.Source.(model.File)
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
	// A name-only diagnostic must be acknowledged exactly like one that
	// carries its File.
	if !subjects["broken.zip"] {
		t.Errorf("name-only diagnostic produced no soft skip, got %v", subjects)
	}
}

// TestConvertScanDiagnostics_SameNameTwoFiles: two files of one display name
// are two files, and each gets its own acknowledgement sourced at it (Q10);
// two diagnostics about one file still give one, and a member is not its
// archive.
func TestConvertScanDiagnostics_SameNameTwoFiles(t *testing.T) {
	notesA := model.File{Path: "/store/a/notes.txt", Name: "notes.txt", RelPath: "a/notes.txt", DisplayName: "notes.txt"}
	notesB := model.File{Path: "/store/b/notes.txt", Name: "notes.txt", RelPath: "b/notes.txt", DisplayName: "notes.txt"}
	archive := model.File{Path: "/store/data.zip", Name: "data.zip", RelPath: "data.zip", DisplayName: "data.zip"}
	member := model.NewMember(archive, "data.zip", 1)
	diag := func(f model.File, msg string) model.Diagnostic {
		return model.Diagnostic{Level: model.DiagWarning, Message: msg, Subject: f.GetDisplayName(), File: &f}
	}
	diags := []model.Diagnostic{
		diag(notesA, "first"), diag(notesB, "second"), diag(notesA, "again"),
		diag(archive, "archive"), diag(member, "member"),
	}

	h := NewHandler(&config.Config{}, Config{}, discardLogger(), testPlan(&config.Config{}))
	soft := h.convertScanDiagnostics(context.Background(), "pkg-x", diags)

	var got []string
	for _, m := range soft {
		f := m.Source.(model.File)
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
