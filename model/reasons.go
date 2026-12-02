package model

import "strconv"

// CauseLevel is what a Cause is about.
type CauseLevel uint8

const (
	CauseFile    CauseLevel = iota // the top-level file itself (the zero Level)
	CauseArchive                   // the archive as a whole
	CauseMember                    // one archive member, named by Cause.Member
)

func (l CauseLevel) String() string {
	if names := [...]string{CauseFile: "file", CauseArchive: "archive", CauseMember: "member"}; int(l) < len(names) {
		return names[l]
	}
	return "CauseLevel(" + strconv.Itoa(int(l)) + ")"
}

// Reason is one reason a reader could not read something in full. The parsers
// record kinds; the checks word them.
type Reason uint8

const (
	ReasonUnreadable         Reason = iota + 1 // file, archive, member: could not be opened or read
	ReasonCorrupt                              // archive: not a valid archive, or its first header is bad
	ReasonDamaged                              // archive: a tar stream failed after a header was read
	ReasonUnpackLimit                          // archive: Limit, MaxUnpackedSize
	ReasonMemberCount                          // archive: Limit, the member count limit
	ReasonPDFTime                              // archive: MaxArchivePDFTime was spent
	ReasonPDFEngine                            // file, archive: the PDF engine is unavailable
	ReasonSize                                 // member: Size; Limit, the member size limit
	ReasonOverrun                              // member: Size, which the stream outgrew
	ReasonNameless                             // member: Size; no Member, the name is empty
	ReasonOOXMLDeclared                        // file, member: Limit, the declared-size limit
	ReasonOOXMLUnparsable                      // file, member: the container could not be parsed
	ReasonWorkbookIncomplete                   // file, member: parts of an xlsx could not be read
	ReasonDocumentIncomplete                   // file, member: parts of a docx could not be read
	ReasonTextTruncated                        // file, member: Limit, the extracted-text cap
	ReasonPDFTooLarge                          // file, member: Limit, the PDF size limit
	ReasonPDFPages                             // file, member: Limit, the page limit
	ReasonPDFTimeout                           // file, member
	ReasonPDFCrashed                           // file, member
	ReasonPDFUnparsable                        // file, member
	ReasonPDFNoText                            // file, member
	ReasonPDFTruncated                         // file, member: Limit, the page limit; Limit2, the text cap
	ReasonBinary                               // file, member: binary content, not scanned as text
	ReasonZipDirectory                         // archive: Limit, MaxZipDirectory (name listing only)
	ReasonPool                                 // file, member: Limit, the memory pool's capacity
	reasonEnd
)

var reasonNames = [reasonEnd]string{
	ReasonUnreadable:         "SkipUnreadable",
	ReasonCorrupt:            "SkipCorrupt",
	ReasonDamaged:            "SkipDamaged",
	ReasonUnpackLimit:        "SkipUnpackLimit",
	ReasonMemberCount:        "SkipMemberCount",
	ReasonPDFTime:            "SkipPDFTime",
	ReasonPDFEngine:          "SkipPDFEngine",
	ReasonSize:               "SkipSize",
	ReasonOverrun:            "SkipOverrun",
	ReasonNameless:           "SkipNameless",
	ReasonOOXMLDeclared:      "SkipOOXMLDeclared",
	ReasonOOXMLUnparsable:    "SkipOOXMLUnparsable",
	ReasonWorkbookIncomplete: "SkipWorkbookIncomplete",
	ReasonDocumentIncomplete: "SkipDocumentIncomplete",
	ReasonTextTruncated:      "SkipTextTruncated",
	ReasonPDFTooLarge:        "SkipPDFTooLarge",
	ReasonPDFPages:           "SkipPDFPages",
	ReasonPDFTimeout:         "SkipPDFTimeout",
	ReasonPDFCrashed:         "SkipPDFCrashed",
	ReasonPDFUnparsable:      "SkipPDFUnparsable",
	ReasonPDFNoText:          "SkipPDFNoText",
	ReasonPDFTruncated:       "SkipPDFTruncated",
	ReasonBinary:             "SkipBinary",
	ReasonZipDirectory:       "SkipZipDirectory",
	ReasonPool:               "SkipPool",
}

// String names the kind in the typed-skip golden the parsers and checks tests
// share (testdata/acks_skips.golden); production never formats a kind.
func (k Reason) String() string {
	if k < reasonEnd && reasonNames[k] != "" {
		return reasonNames[k]
	}
	return "SkipKind(" + strconv.Itoa(int(k)) + ")"
}

// Cause records that something was not read in full, and why. A field the
// kind does not use stays zero. Transient marks a read a retry may clear, so
// the result must not be cached.
type Cause struct {
	Reason    Reason
	Level     CauseLevel
	Member    string // the member path, at CauseMember (empty for ReasonNameless)
	Size      int64  // the member's declared size, at CauseMember
	Limit     int64  // the limit the kind names
	Limit2    int64  // the text cap of ReasonPDFTruncated
	Transient bool
}
