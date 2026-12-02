package model

import (
	"math"
	"strconv"
	"strings"
)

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

// Reason is why something was not checked, or not in full. Each has one text
// in the table below.
type Reason uint8

const (
	ReasonUnreadable Reason = iota + 1
	ReasonCorrupt
	ReasonDamaged     // a tar stream failed after a header was read
	ReasonUnpackLimit // Limit: maxUnpackedSize
	ReasonMemberCount // Limit: maxArchiveMemberCount; the name list, not checked
	ReasonMemberCountStop
	ReasonPDFTime // Limit: the per-archive PDF time, in seconds
	ReasonPDFEngine
	ReasonPDFEngineMembers
	ReasonSize    // Limit: maxFileSize
	ReasonOverrun // Size: what the archive declared
	ReasonNameless
	ReasonOOXMLUnparsable
	ReasonWorkbookIncomplete
	ReasonDocumentIncomplete
	ReasonTextTruncated // Limit: the document's unpacked size
	ReasonPDFTooLarge   // Limit: maxPDFFileSize
	ReasonPDFInputMax   // Limit: the PDF reader's fixed input limit
	ReasonPDFPages      // Limit: maxPDFPages
	ReasonPDFTimeout    // Limit: the per-PDF time applied, in seconds
	ReasonPDFCrashed
	ReasonPDFUnparsable
	ReasonPDFNoText
	ReasonPDFTruncated      // Limit: the per-page text cap; Page: the page
	ReasonPDFPagesTruncated // as ReasonPDFTruncated; More: the further pages
	ReasonBinary
	ReasonZipDirectory // Limit: the zip directory cap
	ReasonPool         // Limit: the memory pool's capacity
	ReasonListStopped
	ReasonArchiveTotal // Name: the archive type; Limit: its package total
	ReasonNoFiles
	ReasonScanTimeout // Limit: timeoutSeconds
	ReasonScannerFailed
	ReasonRuleSize // Limit: the secrets rule's maxFileSize
	ReasonTempDir
	ReasonTempCopy
	ReasonTempLink
	ReasonReadmeSize
	ReasonReadmeUnreadable
	ReasonInternal // Name: the check
	ReasonNotFullyChecked
	ReasonFolderDepth  // Limit: maxFolderDepth
	ReasonLinkResource // Name: the resource
	reasonEnd
)

// Cause records that something was not checked in full, and why. A field the
// reason does not use stays zero. Transient marks a read a retry may clear;
// Unscanned, that nothing of the subject was scanned: the note is a skip.
type Cause struct {
	Reason    Reason
	Level     CauseLevel
	Member    string // the member path, at CauseMember (empty for ReasonNameless)
	Size      int64  // the declared size of the member or file
	Limit     int64  // the one number the text shows
	Count     int    // the files a package-wide note covers
	Page      int    // the first PDF page a note is about, 1-based
	More      int    // the further PDF pages it is about
	Name      string // the archive type, the check or the resource, where the reason says so
	Transient bool
	Unscanned bool
}

// texts words every reason. A notDone part makes CauseNotes a warning (unless Unscanned). In both parts
// {bytes}, {count}, {time} show Limit, {size} Size, {level} Level, {page} Page, {more}
// More, {type} and {key} the archive type and its setting, {name} Name, {rest} what the What lost.
var texts = [reasonEnd]struct{ reason, notDone string }{
	ReasonUnreadable:         {"the {level} could not be read", ""},
	ReasonCorrupt:            {"the archive is corrupt or not a valid archive", ""},
	ReasonDamaged:            {"the archive is damaged", "members after the damage were not scanned"},
	ReasonUnpackLimit:        {"unpacked data larger than maxUnpackedSize ({bytes})", "{rest}"},
	ReasonMemberCount:        {"more members than maxArchiveMemberCount ({count})", ""},
	ReasonMemberCountStop:    {"more members than maxArchiveMemberCount ({count})", "{rest}"},
	ReasonPDFTime:            {"the PDF members took longer than {time} in total (fixed)", "the remaining PDF members were not scanned"},
	ReasonPDFEngine:          {"the PDF reader is not available (retry later)", ""},
	ReasonPDFEngineMembers:   {"the PDF reader is not available (retry later)", "the PDF members were not scanned"},
	ReasonSize:               {"larger than maxFileSize ({bytes})", ""},
	ReasonOverrun:            {"the member holds more data than the archive says ({size})", ""},
	ReasonNameless:           {"the member has no name", ""},
	ReasonOOXMLUnparsable:    {"the document could not be read as docx/xlsx", ""},
	ReasonWorkbookIncomplete: {"some parts of the workbook could not be read", "the rest was scanned"},
	ReasonDocumentIncomplete: {"some parts of the document could not be read", "the rest was scanned"},
	ReasonTextTruncated:      {"the text is larger than the document's unpacked size ({bytes})", "only the first {bytes} were scanned"},
	ReasonPDFTooLarge:        {"PDF larger than maxPDFFileSize ({bytes})", ""},
	ReasonPDFInputMax:        {"PDF larger than the PDF reader accepts ({bytes}, fixed)", ""},
	ReasonPDFPages:           {"PDF has more pages than maxPDFPages ({count})", ""},
	ReasonPDFTimeout:         {"reading the PDF text took longer than {time}", ""},
	ReasonPDFCrashed:         {"the PDF reader failed on this file", ""},
	ReasonPDFUnparsable:      {"the PDF could not be read", ""},
	ReasonPDFNoText:          {"the PDF has no text (scanned images?)", ""},
	ReasonPDFTruncated:       {"page {page} has more than {bytes} of text", "the rest of that page was not scanned"},
	ReasonPDFPagesTruncated:  {"page {page} and {more} have more than {bytes} of text each", "the rest of those pages was not scanned"},
	ReasonBinary:             {"binary file", ""},
	ReasonZipDirectory:       {"the zip's file list is larger than {bytes} (fixed)", ""},
	ReasonPool:               {"needs more memory than maxMemory allows ({bytes})", ""},
	ReasonListStopped:        {"unpacking stopped before the end of the archive", "{rest}"},
	ReasonArchiveTotal:       {"the {type} archives of this package are larger than {key} ({bytes}) in total", ""},
	ReasonNoFiles:            {"no files found in the package", ""},
	ReasonScanTimeout:        {"the scanner took longer than timeoutSeconds ({time})", ""},
	ReasonScannerFailed:      {"the scanner failed", ""},
	ReasonRuleSize:           {"larger than the rule's maxFileSize ({bytes})", ""},
	ReasonTempDir:            {"no temporary directory could be created (retry later)", ""},
	ReasonTempCopy:           {"a temporary copy could not be written (retry later)", ""},
	ReasonTempLink:           {"a temporary link could not be made (retry later)", ""},
	ReasonReadmeSize:         {"the ReadMe is larger than maxFileSize ({bytes})", ""},
	ReasonReadmeUnreadable:   {"the ReadMe could not be read", ""},
	ReasonInternal:           {"internal error in the check", ""},
	ReasonNotFullyChecked:    {"the file could not be fully checked (details in the server log)", ""},
	ReasonFolderDepth:        {"deeper than maxFolderDepth ({count})", ""},
	ReasonLinkResource:       {"'{name}' is not an uploaded file (a link, for example)", ""},
}

var whats = [...]string{
	ContentScan:          "Content scan",
	SecretsScan:          "Secrets scan",
	NameChecks:           "Member-name checks",
	ContentAndNameChecks: "Content scan and member-name checks",
	TOCCheck:             "Table-of-contents check",
	AllChecks:            "All checks",
	SomeChecks:           "Some checks",
	FolderContents:       "Folder contents",
	Resource:             "Resource",
}

// note builds the one sentence of a skip or warning:
// "<What> skipped: <reason>." or "<What> incomplete: <reason>; <not done>."
func note(kind Kind, src Source, what Subtype, c Cause) Message {
	t := &texts[c.Reason]
	head, verb, scope := c.Name, " skipped", ""
	switch {
	case what != CheckRun:
		head = whats[what]
	case c.Level == CauseMember:
		scope = " for the archive members"
	}
	if c.Count > 0 {
		scope = " for " + strconv.Itoa(c.Count) + " file"
		if c.Count > 1 {
			scope += "s"
		}
	}
	if kind == Warning {
		verb = " incomplete"
	}
	s := head + verb + scope + ": " + fill(t.reason, what, c)
	if kind == Warning {
		s += "; " + fill(t.notDone, what, c)
	}
	return Message{Kind: kind, Subtype: what, Content: s + ".", Source: src, Transient: c.Transient}
}

// fill formats only the {token}s s holds.
func fill(s string, what Subtype, c Cause) string {
	i := strings.IndexByte(s, '{')
	if i < 0 {
		return s
	}
	var b strings.Builder
	for i >= 0 {
		j := strings.IndexByte(s[i:], '}') + i
		b.WriteString(s[:i])
		b.WriteString(token(s[i+1:j], what, c))
		s = s[j+1:]
		i = strings.IndexByte(s, '{')
	}
	b.WriteString(s)
	return b.String()
}

func token(t string, what Subtype, c Cause) string {
	switch t {
	case "bytes":
		return byteSize(c.Limit)
	case "count":
		return strconv.FormatInt(c.Limit, 10)
	case "time":
		return seconds(c.Limit)
	case "size":
		return byteSize(c.Size)
	case "level":
		return c.Level.String()
	case "page":
		return strconv.Itoa(c.Page)
	case "more":
		if c.More == 1 {
			return "1 more page"
		}
		return strconv.Itoa(c.More) + " more pages"
	case "type", "name":
		return c.Name
	case "key": // the setting is named after the type: "tar.gz" -> "maxSizeTarGz"
		key := "maxSize"
		for p := range strings.SplitSeq(c.Name, ".") {
			key += strings.ToUpper(p[:1]) + p[1:]
		}
		return key
	case "rest":
		if what == NameChecks {
			return "later names were not checked"
		}
		return "the remaining members were not scanned"
	}
	return "{" + t + "}"
}

// byteSize is n in the largest binary unit it reaches: "500 bytes", "1.5 KiB",
// "20 MiB"; ten units or more are rounded to whole ones.
func byteSize(n int64) string {
	if n == 1 {
		return "1 byte"
	}
	if n < 1024 {
		return strconv.FormatInt(n, 10) + " bytes"
	}
	units := [...]string{"KiB", "MiB", "GiB", "TiB"}
	v, u := float64(n)/1024, 0
	for math.Round(v) >= 1024 && u < len(units)-1 {
		v, u = v/1024, u+1
	}
	prec := 1
	if v >= 10 {
		prec = 0
	}
	return strings.TrimSuffix(strconv.FormatFloat(v, 'f', prec, 64), ".0") + " " + units[u]
}

func seconds(n int64) string {
	if n >= 60 && n%60 == 0 {
		return strconv.FormatInt(n/60, 10) + " min"
	}
	return strconv.FormatInt(n, 10) + " s"
}
