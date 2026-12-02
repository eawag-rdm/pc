package model

import (
	"strings"
	"testing"
)

// TestNoteTexts pins every reason's sentence, and that a reason with a "not
// done" part makes CauseNotes a warning.
func TestNoteTexts(t *testing.T) {
	const mib = 1 << 20
	tests := []struct {
		what Subtype
		c    Cause
		want string
	}{
		{ContentScan, Cause{Reason: ReasonUnreadable}, "Content scan skipped: the file could not be read."},
		{ContentScan, Cause{Reason: ReasonUnreadable, Level: CauseArchive}, "Content scan skipped: the archive could not be read."},
		{SecretsScan, Cause{Reason: ReasonUnreadable, Level: CauseMember}, "Secrets scan skipped: the member could not be read."},
		{ContentScan, Cause{Reason: ReasonCorrupt}, "Content scan skipped: the archive is corrupt or not a valid archive."},
		{ContentScan, Cause{Reason: ReasonDamaged}, "Content scan incomplete: the archive is damaged; members after the damage were not scanned."},
		{ContentScan, Cause{Reason: ReasonUnpackLimit, Limit: 2 << 30}, "Content scan incomplete: unpacked data larger than maxUnpackedSize (2 GiB); the remaining members were not scanned."},
		{ContentScan, Cause{Reason: ReasonMemberCount, Limit: 1000}, "Content scan skipped: more members than maxArchiveMemberCount (1000)."},
		{ContentScan, Cause{Reason: ReasonMemberCountStop, Limit: 1000}, "Content scan incomplete: more members than maxArchiveMemberCount (1000); the remaining members were not scanned."},
		{NameChecks, Cause{Reason: ReasonMemberCountStop, Limit: 1000}, "Member-name checks incomplete: more members than maxArchiveMemberCount (1000); later names were not checked."},
		{ContentScan, Cause{Reason: ReasonPDFTime, Limit: 120}, "Content scan incomplete: the PDF members took longer than 2 min in total (fixed); the remaining PDF members were not scanned."},
		{ContentScan, Cause{Reason: ReasonPDFEngine}, "Content scan skipped: the PDF reader is not available (retry later)."},
		{ContentScan, Cause{Reason: ReasonPDFEngineMembers}, "Content scan incomplete: the PDF reader is not available (retry later); the PDF members were not scanned."},
		{ContentScan, Cause{Reason: ReasonSize, Limit: 20 * mib}, "Content scan skipped: larger than maxFileSize (20 MiB)."},
		{ContentScan, Cause{Reason: ReasonSize, Limit: mib - 1}, "Content scan skipped: larger than maxFileSize (1 MiB)."},
		{ContentScan, Cause{Reason: ReasonSize, Limit: 10*1024 - 1}, "Content scan skipped: larger than maxFileSize (10 KiB)."},
		{ContentScan, Cause{Reason: ReasonOverrun, Size: 1536}, "Content scan skipped: the member holds more data than the archive says (1.5 KiB)."},
		{ContentScan, Cause{Reason: ReasonNameless}, "Content scan skipped: the member has no name."},
		{ContentScan, Cause{Reason: ReasonOOXMLDeclared, Limit: (1 << 30) / 12}, "Content scan skipped: the document needs more memory than maxMemory allows (85 MiB, a twelfth of maxMemory)."},
		{ContentScan, Cause{Reason: ReasonOOXMLUnparsable}, "Content scan skipped: the document could not be read as docx/xlsx."},
		{ContentScan, Cause{Reason: ReasonWorkbookIncomplete}, "Content scan incomplete: some parts of the workbook could not be read; the rest was scanned."},
		{SecretsScan, Cause{Reason: ReasonDocumentIncomplete}, "Secrets scan incomplete: some parts of the document could not be read; the rest was scanned."},
		{ContentScan, Cause{Reason: ReasonTextTruncated, Limit: 12 * mib}, "Content scan incomplete: the text is larger than the document's unpacked size (12 MiB); only the first 12 MiB were scanned."},
		{ContentScan, Cause{Reason: ReasonPDFTooLarge, Limit: mib}, "Content scan skipped: PDF larger than maxPDFFileSize (1 MiB)."},
		{ContentScan, Cause{Reason: ReasonPDFInputMax, Limit: 512 * mib}, "Content scan skipped: PDF larger than the PDF reader accepts (512 MiB, fixed)."},
		{ContentScan, Cause{Reason: ReasonPDFPages, Limit: 10}, "Content scan skipped: PDF has more pages than maxPDFPages (10)."},
		{ContentScan, Cause{Reason: ReasonPDFTimeout, Limit: 30}, "Content scan skipped: reading the PDF text took longer than 30 s."},
		{ContentScan, Cause{Reason: ReasonPDFCrashed}, "Content scan skipped: the PDF reader failed on this file."},
		{ContentScan, Cause{Reason: ReasonPDFUnparsable}, "Content scan skipped: the PDF could not be read."},
		{ContentScan, Cause{Reason: ReasonPDFNoText}, "Content scan skipped: the PDF has no text (scanned images?)."},
		{ContentScan, Cause{Reason: ReasonPDFTruncated, Limit: 128 << 10, Page: 4}, "Content scan incomplete: page 4 has more than 128 KiB of text; the rest of that page was not scanned."},
		{ContentScan, Cause{Reason: ReasonPDFPagesTruncated, Limit: 128 << 10, Page: 2, More: 1}, "Content scan incomplete: page 2 and 1 more page have more than 128 KiB of text each; the rest of those pages was not scanned."},
		{ContentScan, Cause{Reason: ReasonPDFPagesTruncated, Limit: 128 << 10, Page: 4, More: 2}, "Content scan incomplete: page 4 and 2 more pages have more than 128 KiB of text each; the rest of those pages was not scanned."},
		{ContentScan, Cause{Reason: ReasonBinary}, "Content scan skipped: binary file."},
		{NameChecks, Cause{Reason: ReasonZipDirectory, Limit: 64 * mib}, "Member-name checks skipped: the zip's file list is larger than 64 MiB (fixed)."},
		{ContentScan, Cause{Reason: ReasonPool, Limit: 768 * mib}, "Content scan skipped: needs more memory than maxMemory allows (768 MiB)."},
		{NameChecks, Cause{Reason: ReasonListStopped}, "Member-name checks incomplete: unpacking stopped before the end of the archive; later names were not checked."},
		{ContentScan, Cause{Reason: ReasonArchiveTotal, Name: "zip", Limit: 5 << 30}, "Content scan skipped: the zip archives of this package are larger than maxSizeZip (5 GiB) in total."},
		{ContentScan, Cause{Reason: ReasonArchiveTotal, Name: "7z", Limit: 1 << 30}, "Content scan skipped: the 7z archives of this package are larger than maxSize7z (1 GiB) in total."},
		{ContentAndNameChecks, Cause{Reason: ReasonArchiveTotal, Name: "tar.gz", Limit: 500 * mib}, "Content scan and member-name checks skipped: the tar.gz archives of this package are larger than maxSizeTarGz (500 MiB) in total."},
		{AllChecks, Cause{Reason: ReasonNoFiles}, "All checks skipped: no files found in the package."},
		{SecretsScan, Cause{Reason: ReasonScanTimeout, Limit: 90}, "Secrets scan skipped: the scanner took longer than timeoutSeconds (90 s)."},
		{SecretsScan, Cause{Reason: ReasonScanTimeout, Limit: 600, Count: 2}, "Secrets scan skipped for 2 files: the scanner took longer than timeoutSeconds (10 min)."},
		{SecretsScan, Cause{Reason: ReasonScannerFailed}, "Secrets scan skipped: the scanner failed."},
		{SecretsScan, Cause{Reason: ReasonSize, Limit: 20 * mib, Count: 3}, "Secrets scan skipped for 3 files: larger than maxFileSize (20 MiB)."},
		{SecretsScan, Cause{Reason: ReasonRuleSize, Limit: 500, Count: 1}, "Secrets scan skipped for 1 file: larger than the rule's maxFileSize (500 bytes)."},
		{SecretsScan, Cause{Reason: ReasonTempDir, Count: 1}, "Secrets scan skipped for 1 file: no temporary directory could be created (retry later)."},
		{SecretsScan, Cause{Reason: ReasonTempCopy, Count: 2}, "Secrets scan skipped for 2 files: a temporary copy could not be written (retry later)."},
		{SecretsScan, Cause{Reason: ReasonTempLink, Count: 2}, "Secrets scan skipped for 2 files: a temporary link could not be made (retry later)."},
		{TOCCheck, Cause{Reason: ReasonReadmeSize, Limit: 20 * mib}, "Table-of-contents check skipped: the ReadMe is larger than maxFileSize (20 MiB)."},
		{TOCCheck, Cause{Reason: ReasonReadmeUnreadable}, "Table-of-contents check skipped: the ReadMe could not be read."},
		{CheckRun, Cause{Reason: ReasonInternal, Name: "HasReadme"}, "HasReadme skipped: internal error in the check."},
		{CheckRun, Cause{Reason: ReasonInternal, Name: "IsFreeOfKeywords", Level: CauseMember}, "IsFreeOfKeywords skipped for the archive members: internal error in the check."},
		{SomeChecks, Cause{Reason: ReasonNotFullyChecked}, "Some checks skipped: the file could not be fully checked (details in the server log)."},
	}
	worded := map[Reason]bool{}
	for _, tt := range tests {
		worded[tt.c.Reason] = true
		got := CauseNotes(tt.what, File{Name: "a"}, []Cause{tt.c})[0]
		kind := Skip
		if strings.Contains(tt.want, " incomplete") {
			kind = Warning
		}
		if got.Content != tt.want || got.Kind != kind || got.Subtype != tt.what {
			t.Errorf("%v: got %d %q, want %d %q", tt.c, got.Kind, got.Content, kind, tt.want)
		}
	}
	for r := Reason(1); r < reasonEnd; r++ {
		if !worded[r] {
			t.Errorf("reason %d has no row", r)
		}
	}
}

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
}

// TestCauseNotesSubject: a member cause is about the member, named as a
// finding names it; a nameless member stays on the archive.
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
