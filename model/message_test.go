package model

import (
	"testing"
)

func TestNoteKindAndType(t *testing.T) {
	skip := NewSkip(Repository{}, NameChecks, Cause{Reason: ReasonUnpackLimit, Limit: 1024, Transient: true})
	if skip.Content != "Member-name checks skipped: unpacked data larger than maxUnpackedSize (1 KiB)." || !skip.Transient {
		t.Errorf("NewSkip drops the not-done part and keeps Transient: %+v", skip)
	}
	if got := skip.Type(); got != "SkippedNameChecks" {
		t.Errorf("Type() = %q", got)
	}
	if got := NewWarning(nil, ContentScan, Cause{Reason: ReasonDamaged}).Type(); got != "IncompleteContentScan" {
		t.Errorf("Type() = %q", got)
	}
	if got := NewFinding(nil, "x").Type(); got != "" {
		t.Errorf("a finding's Type() = %q", got)
	}
	types := map[Subtype]string{
		ContentScan: "SkippedContentScan", SecretsScan: "SkippedSecretsScan", NameChecks: "SkippedNameChecks",
		ContentAndNameChecks: "SkippedContentAndNameChecks", TOCCheck: "SkippedTOCCheck", AllChecks: "SkippedAllChecks",
		SomeChecks: "SkippedSomeChecks", CheckRun: "SkippedCheck", FolderContents: "SkippedFolderContents", Resource: "SkippedResource",
	}
	for st := ContentScan; int(st) < len(subtypeNames); st++ {
		if got := (Message{Kind: Skip, Subtype: st}).Type(); got != types[st] {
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
