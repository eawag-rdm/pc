package model

import (
	"errors"
	"strings"
	"testing"
)

func TestNoteTexts(t *testing.T) {
	const mib = 1 << 20
	tests := []struct {
		what Subtype
		kind Kind
		c    Cause
		want string
	}{
		{ContentScan, Error, Cause{Reason: ReasonUnreadable}, "Content scan failed: the file could not be read."},
		{ContentScan, Error, Cause{Reason: ReasonUnreadable, Level: CauseArchive}, "Content scan failed: the archive could not be read."},
		{SecretsScan, Error, Cause{Reason: ReasonUnreadable, Level: CauseMember}, "Secrets scan failed: the member could not be read."},
		{ContentScan, Error, Cause{Reason: ReasonCorrupt}, "Content scan failed: the archive is corrupt or not a valid archive."},
		{ContentScan, Error, Cause{Reason: ReasonDamaged}, "Content scan incomplete: the archive is damaged; members after the damage were not scanned."},
		{ContentScan, Warning, Cause{Reason: ReasonUnpackLimit, Limit: 2 << 30}, "Content scan incomplete: unpacked data larger than maxUnpackedSize (2 GiB); the remaining members were not scanned."},
		{ContentScan, Warning, Cause{Reason: ReasonUnpackLimit, Limit: 2 << 30, Unscanned: true}, "Content scan skipped: unpacked data larger than maxUnpackedSize (2 GiB)."},
		{NameChecks, Warning, Cause{Reason: ReasonMemberCount, Limit: 1000}, "Member-name checks skipped: more members than maxArchiveMemberCount (1000)."},
		{ContentScan, Warning, Cause{Reason: ReasonMemberCountStop, Limit: 1000}, "Content scan incomplete: more members than maxArchiveMemberCount (1000); the remaining members were not scanned."},
		{NameChecks, Warning, Cause{Reason: ReasonMemberCountStop, Limit: 1000}, "Member-name checks incomplete: more members than maxArchiveMemberCount (1000); later names were not checked."},
		{ContentScan, Warning, Cause{Reason: ReasonPDFTime, Limit: 120}, "Content scan incomplete: the PDF members took longer than 2 min in total (fixed); the remaining PDF members were not scanned."},
		{ContentScan, Error, Cause{Reason: ReasonPDFEngine}, "Content scan failed: the PDF reader is not available (retry later)."},
		{ContentScan, Error, Cause{Reason: ReasonPDFEngineMembers}, "Content scan incomplete: the PDF reader is not available (retry later); the PDF members were not scanned."},
		{ContentScan, Warning, Cause{Reason: ReasonSize, Limit: 20 * mib}, "Content scan skipped: larger than maxFileSize (20 MiB)."},
		{ContentScan, Warning, Cause{Reason: ReasonSize, Limit: mib - 1}, "Content scan skipped: larger than maxFileSize (1 MiB)."},
		{ContentScan, Warning, Cause{Reason: ReasonSize, Limit: 10*1024 - 1}, "Content scan skipped: larger than maxFileSize (10 KiB)."},
		{ContentScan, Error, Cause{Reason: ReasonOverrun, Size: 1536}, "Content scan failed: the member holds more data than the archive says (1.5 KiB)."},
		{ContentScan, Error, Cause{Reason: ReasonNameless}, "Content scan failed: the member has no name."},
		{ContentScan, Error, Cause{Reason: ReasonOOXMLUnparsable}, "Content scan failed: the document could not be read as docx/xlsx."},
		{ContentScan, Error, Cause{Reason: ReasonWorkbookIncomplete}, "Content scan incomplete: some parts of the workbook could not be read; the rest was scanned."},
		{SecretsScan, Error, Cause{Reason: ReasonDocumentIncomplete}, "Secrets scan incomplete: some parts of the document could not be read; the rest was scanned."},
		{ContentScan, Warning, Cause{Reason: ReasonTextTruncated, Limit: 12 * mib}, "Content scan incomplete: the text is larger than the document's unpacked size (12 MiB); only the first 12 MiB were scanned."},
		{ContentScan, Warning, Cause{Reason: ReasonPDFTooLarge, Limit: mib}, "Content scan skipped: PDF larger than maxPDFFileSize (1 MiB)."},
		{ContentScan, Warning, Cause{Reason: ReasonPDFInputMax, Limit: 512 * mib}, "Content scan skipped: PDF larger than the PDF reader accepts (512 MiB, fixed)."},
		{ContentScan, Warning, Cause{Reason: ReasonPDFPages, Limit: 10}, "Content scan skipped: PDF has more pages than maxPDFPages (10)."},
		{ContentScan, Warning, Cause{Reason: ReasonPDFTimeout, Limit: 30}, "Content scan skipped: reading the PDF text took longer than 30 s."},
		{ContentScan, Error, Cause{Reason: ReasonPDFCrashed}, "Content scan failed: the PDF reader failed on this file."},
		{ContentScan, Error, Cause{Reason: ReasonPDFUnparsable}, "Content scan failed: the PDF could not be read."},
		{ContentScan, Warning, Cause{Reason: ReasonPDFNoText}, "Content scan skipped: the PDF has no text (scanned images?)."},
		{ContentScan, Warning, Cause{Reason: ReasonPDFTruncated, Limit: 128 << 10, Page: 4}, "Content scan incomplete: page 4 has more than 128 KiB of text; the rest of that page was not scanned."},
		{ContentScan, Warning, Cause{Reason: ReasonPDFPagesTruncated, Limit: 128 << 10, Page: 2, More: 1}, "Content scan incomplete: page 2 and 1 more page have more than 128 KiB of text each; the rest of those pages was not scanned."},
		{ContentScan, Warning, Cause{Reason: ReasonPDFPagesTruncated, Limit: 128 << 10, Page: 4, More: 2}, "Content scan incomplete: page 4 and 2 more pages have more than 128 KiB of text each; the rest of those pages was not scanned."},
		{ContentScan, Warning, Cause{Reason: ReasonBinary}, "Content scan skipped: binary file."},
		{NameChecks, Warning, Cause{Reason: ReasonZipDirectory, Limit: 64 * mib}, "Member-name checks skipped: the zip's file list is larger than 64 MiB (fixed)."},
		{ContentScan, Warning, Cause{Reason: ReasonPool, Limit: 768 * mib}, "Content scan skipped: needs more memory than maxMemory allows (768 MiB)."},
		{NameChecks, Warning, Cause{Reason: ReasonListStopped}, "Member-name checks incomplete: unpacking stopped before the end of the archive; later names were not checked."},
		{NameChecks, Error, Cause{Reason: ReasonListFailed}, "Member-name checks incomplete: unpacking stopped before the end of the archive; later names were not checked."},
		{ContentScan, Warning, Cause{Reason: ReasonArchiveTotal, Name: "zip", Limit: 5 << 30}, "Content scan skipped: the zip archives of this package are larger than maxSizeZip (5 GiB) in total."},
		{ContentScan, Warning, Cause{Reason: ReasonArchiveTotal, Name: "7z", Limit: 1 << 30}, "Content scan skipped: the 7z archives of this package are larger than maxSize7z (1 GiB) in total."},
		{ContentAndNameChecks, Warning, Cause{Reason: ReasonArchiveTotal, Name: "tar.gz", Limit: 500 * mib}, "Content scan and member-name checks skipped: the tar.gz archives of this package are larger than maxSizeTarGz (500 MiB) in total."},
		{AllChecks, Warning, Cause{Reason: ReasonNoFiles}, "All checks skipped: no files found in the package."},
		{SecretsScan, Warning, Cause{Reason: ReasonScanTimeout, Limit: 90}, "Secrets scan skipped: the scanner took longer than timeoutSeconds (90 s)."},
		{SecretsScan, Warning, Cause{Reason: ReasonScanTimeout, Limit: 600, Count: 2}, "Secrets scan skipped for 2 files: the scanner took longer than timeoutSeconds (10 min)."},
		{SecretsScan, Error, Cause{Reason: ReasonScannerFailed}, "Secrets scan failed: the scanner stopped with an error."},
		{SecretsScan, Warning, Cause{Reason: ReasonRuleSize, Limit: 500}, "Secrets scan skipped: larger than the rule's maxFileSize (500 bytes)."},
		{SecretsScan, Error, Cause{Reason: ReasonTempDir, Count: 1}, "Secrets scan failed for 1 file: no temporary directory could be created (retry later)."},
		{SecretsScan, Error, Cause{Reason: ReasonTempCopy, Count: 2}, "Secrets scan failed for 2 files: a temporary copy could not be written (retry later)."},
		{SecretsScan, Error, Cause{Reason: ReasonTempLink, Count: 2}, "Secrets scan failed for 2 files: a temporary link could not be made (retry later)."},
		{TOCCheck, Warning, Cause{Reason: ReasonReadmeSize, Limit: 20 * mib}, "Table-of-contents check skipped: the ReadMe is larger than maxFileSize (20 MiB)."},
		{TOCCheck, Error, Cause{Reason: ReasonReadmeUnreadable}, "Table-of-contents check failed: the ReadMe could not be read."},
		{CheckRun, Error, Cause{Reason: ReasonInternal, Name: "HasReadme"}, "HasReadme failed: internal error in the check."},
		{CheckRun, Error, Cause{Reason: ReasonInternal, Name: "IsFreeOfKeywords", Level: CauseMember}, "IsFreeOfKeywords failed for the archive members: internal error in the check."},
		{FolderContents, Warning, Cause{Reason: ReasonFolderDepth, Limit: 2}, "Folder contents skipped: deeper than maxFolderDepth (2)."},
		{Resource, Warning, Cause{Reason: ReasonLinkResource, Name: "DOI"}, "Resource skipped: 'DOI' is not an uploaded file (a link, for example)."},
		{PublisherCheck, Error, Cause{Reason: ReasonContentUnreadable}, "Publisher check incomplete: the file could not be read; only its name was checked."},
		{FolderContents, Error, Cause{Reason: ReasonFolderUnreadable, Err: errors.New("open d: permission denied")}, "Folder contents failed: the folder could not be read."},
		{AllChecks, Warning, Cause{Reason: ReasonFileCount, Limit: 2}, "All checks incomplete: more files than maxFileCount (2); the remaining files were not checked."},
	}
	worded := map[Reason]bool{}
	for _, tt := range tests {
		worded[tt.c.Reason] = true
		got := CauseNotes(tt.what, File{Name: "a"}, []Cause{tt.c})[0]
		partial := strings.Contains(tt.want, " incomplete")
		if got.Content != tt.want || got.Kind != tt.kind || got.Partial != partial || got.Subtype != tt.what {
			t.Errorf("%v: got kind %d partial %v %q, want kind %d partial %v %q", tt.c, got.Kind, got.Partial, got.Content, tt.kind, partial, tt.want)
		}
		if tt.c.Err != nil && got.Detail != tt.c.Err.Error() {
			t.Errorf("%v: detail %q, want the error's text", tt.c, got.Detail)
		}
	}
	for r := Reason(1); r < reasonEnd; r++ {
		if !worded[r] {
			t.Errorf("reason %d has no row", r)
		}
	}
}
