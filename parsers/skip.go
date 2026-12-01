package parsers

import "strconv"

// SkipLevel is what a Skip is about.
type SkipLevel uint8

const (
	SkipFile    SkipLevel = iota // the top-level file itself (the zero Level)
	SkipArchive                  // the archive as a whole
	SkipMember                   // one archive member, named by Skip.Member
)

func (l SkipLevel) String() string {
	if names := [...]string{SkipFile: "file", SkipArchive: "archive", SkipMember: "member"}; int(l) < len(names) {
		return names[l]
	}
	return "SkipLevel(" + strconv.Itoa(int(l)) + ")"
}

// SkipKind is one reason a reader could not read something in full. The
// parsers record kinds; the checks word them. Beside each kind: the levels it
// occurs at and the Skip fields it uses (none named: none). The zero SkipKind
// is no skip: ReadArchiveFileList returns it for a complete member list.
type SkipKind uint8

const (
	SkipUnreadable         SkipKind = iota + 1 // file, archive, member: could not be opened or read
	SkipCorrupt                                // archive: not a valid archive, or its first header is bad
	SkipDamaged                                // archive: a tar stream failed after a header was read
	SkipDeclaredSize                           // archive: Limit, the decompression budget
	SkipWalkCap                                // archive: Limit, the decompression budget
	SkipOOXMLBudget                            // archive: Limit, the decompression budget
	SkipMemberCount                            // archive: Limit, the member count limit
	SkipPDFTime                                // archive: MaxArchivePDFTime was spent
	SkipPDFEngine                              // file, archive: the PDF engine is unavailable
	SkipSize                                   // member: Size; Limit, the member size limit
	SkipMemory                                 // member: Limit, total archive memory
	SkipOverrun                                // member: Size, which the stream outgrew
	SkipNameless                               // member: Size; no Member, the name is empty
	SkipOOXMLDeclared                          // file, member: Limit, member limit; Limit2, total limit
	SkipOOXMLUnparsable                        // file, member: the container could not be parsed
	SkipWorkbookIncomplete                     // file, member: parts of an xlsx could not be read
	SkipDocumentIncomplete                     // file, member: parts of a docx could not be read
	SkipTextTruncated                          // file, member: Limit, the extracted-text cap
	SkipPDFTooLarge                            // file, member: Limit, the PDF size limit
	SkipPDFPages                               // file, member: Limit, the page limit
	SkipPDFTimeout                             // file, member
	SkipPDFCrashed                             // file, member
	SkipPDFUnparsable                          // file, member
	SkipPDFNoText                              // file, member
	SkipPDFTruncated                           // file, member: Limit, the page limit; Limit2, the text cap
	SkipBinary                                 // file, member: binary content, not scanned as text
	skipKindEnd
)

var skipKindNames = [skipKindEnd]string{
	SkipUnreadable:         "SkipUnreadable",
	SkipCorrupt:            "SkipCorrupt",
	SkipDamaged:            "SkipDamaged",
	SkipDeclaredSize:       "SkipDeclaredSize",
	SkipWalkCap:            "SkipWalkCap",
	SkipOOXMLBudget:        "SkipOOXMLBudget",
	SkipMemberCount:        "SkipMemberCount",
	SkipPDFTime:            "SkipPDFTime",
	SkipPDFEngine:          "SkipPDFEngine",
	SkipSize:               "SkipSize",
	SkipMemory:             "SkipMemory",
	SkipOverrun:            "SkipOverrun",
	SkipNameless:           "SkipNameless",
	SkipOOXMLDeclared:      "SkipOOXMLDeclared",
	SkipOOXMLUnparsable:    "SkipOOXMLUnparsable",
	SkipWorkbookIncomplete: "SkipWorkbookIncomplete",
	SkipDocumentIncomplete: "SkipDocumentIncomplete",
	SkipTextTruncated:      "SkipTextTruncated",
	SkipPDFTooLarge:        "SkipPDFTooLarge",
	SkipPDFPages:           "SkipPDFPages",
	SkipPDFTimeout:         "SkipPDFTimeout",
	SkipPDFCrashed:         "SkipPDFCrashed",
	SkipPDFUnparsable:      "SkipPDFUnparsable",
	SkipPDFNoText:          "SkipPDFNoText",
	SkipPDFTruncated:       "SkipPDFTruncated",
	SkipBinary:             "SkipBinary",
}

// String names the kind in the typed-skip golden the parsers and checks tests
// share (testdata/acks_skips.golden); production never formats a kind.
func (k SkipKind) String() string {
	if k < skipKindEnd && skipKindNames[k] != "" {
		return skipKindNames[k]
	}
	return "SkipKind(" + strconv.Itoa(int(k)) + ")"
}

// Skip records that something was not read in full, and why. A field the
// kind does not use stays zero. Transient marks a read a retry may clear, so
// the result must not be cached.
type Skip struct {
	Kind   SkipKind
	Level  SkipLevel
	Member string // the member path, at SkipMember (empty for SkipNameless)
	Size   int64  // the member's declared size, at SkipMember
	Limit  int64  // the limit the kind names
	// Limit2 is a second number the skip itself carries: the total limit of
	// SkipOOXMLDeclared, the text cap of SkipPDFTruncated.
	Limit2    int64
	Transient bool
}
