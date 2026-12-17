package model

import (
	"testing"
)

func TestNoteKindAndType(t *testing.T) {
	if got := NewNote(Repository{}, NameChecks, Cause{Reason: ReasonZipDirectory}).Type(); got != "SkippedNameChecks" {
		t.Errorf("Type() = %q", got)
	}
	for _, c := range []Cause{{Reason: ReasonDamaged}, {Reason: ReasonUnpackLimit}} {
		if got := NewNote(nil, ContentScan, c).Type(); got != "IncompleteContentScan" {
			t.Errorf("partial %v: Type() = %q", c.Reason, got)
		}
	}
	if got := NewNote(nil, ContentScan, Cause{Reason: ReasonUnreadable}).Type(); got != "FailedContentScan" {
		t.Errorf("Type() = %q", got)
	}
	if got := NewFinding(nil, "x").Type(); got != "" {
		t.Errorf("a finding's Type() = %q", got)
	}
	types := map[Subtype]string{
		ContentScan: "SkippedContentScan", SecretsScan: "SkippedSecretsScan", NameChecks: "SkippedNameChecks",
		ContentAndNameChecks: "SkippedContentAndNameChecks", TOCCheck: "SkippedTOCCheck", AllChecks: "SkippedAllChecks",
		CheckRun: "SkippedCheck", FolderContents: "SkippedFolderContents", Resource: "SkippedResource", PublisherCheck: "SkippedPublisherCheck",
	}
	for st := ContentScan; int(st) < len(subtypeNames); st++ {
		if got := (Message{Kind: Warning, Subtype: st}).Type(); got != types[st] {
			t.Errorf("subtype %d: Type() = %q, want %q", st, got, types[st])
		}
	}
}

func TestCauseNotesSubject(t *testing.T) {
	archive := File{Path: "/p/a.zip", Name: "a.zip", DisplayName: "Data"}
	notes := CauseNotes(ContentScan, archive, []Cause{
		{Reason: ReasonBinary, Level: CauseMember, Member: "x/b.bin", Size: 6},
		{Reason: ReasonNameless, Level: CauseMember, Size: 6},
	})
	if want := NewMember(archive, "x/b.bin", 6); notes[0].Source != Source(want) {
		t.Errorf("member note on %+v, want %+v", notes[0].Source, want)
	}
	if notes[1].Source != Source(archive) {
		t.Errorf("nameless member note on %+v, want the archive", notes[1].Source)
	}
}
