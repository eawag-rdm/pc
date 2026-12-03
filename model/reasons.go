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
	ReasonListStopped  // the walk stopped at pc's own limit
	ReasonListFailed   // the walk stopped on a read failure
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
	ReasonInternal     // Name: the check
	ReasonFolderDepth  // Limit: maxFolderDepth
	ReasonLinkResource // Name: the resource
	ReasonContentUnreadable
	ReasonFolderUnreadable
	ReasonFileCount // Limit: maxFileCount
	reasonEnd
)

// Cause records that something was not checked in full, and why; unused fields stay zero.
// Transient marks a read a retry may clear; Unscanned, that nothing of the subject was
// scanned (the note is not partial); Err, the system's error, never enters the sentence.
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
	Err       error
}

// texts gives every reason its kind (Warning: pc's own limit or rule; Error: a failure) and its words. A notDone
// part makes a note partial (unless Unscanned). In both parts {bytes}, {count}, {time} show Limit, {size} Size,
// {level} Level, {page} Page, {more} More, {type} and {key} the archive type and its setting, {name} Name, {rest} what the What lost.
var texts = [reasonEnd]struct {
	kind            Kind
	reason, notDone string
}{
	ReasonUnreadable:         {Error, "the {level} could not be read", ""},
	ReasonCorrupt:            {Error, "the archive is corrupt or not a valid archive", ""},
	ReasonDamaged:            {Error, "the archive is damaged", "members after the damage were not scanned"},
	ReasonUnpackLimit:        {Warning, "unpacked data larger than maxUnpackedSize ({bytes})", "{rest}"},
	ReasonMemberCount:        {Warning, "more members than maxArchiveMemberCount ({count})", ""},
	ReasonMemberCountStop:    {Warning, "more members than maxArchiveMemberCount ({count})", "{rest}"},
	ReasonPDFTime:            {Warning, "the PDF members took longer than {time} in total (fixed)", "the remaining PDF members were not scanned"},
	ReasonPDFEngine:          {Error, "the PDF reader is not available (retry later)", ""},
	ReasonPDFEngineMembers:   {Error, "the PDF reader is not available (retry later)", "the PDF members were not scanned"},
	ReasonSize:               {Warning, "larger than maxFileSize ({bytes})", ""},
	ReasonOverrun:            {Error, "the member holds more data than the archive says ({size})", ""},
	ReasonNameless:           {Error, "the member has no name", ""},
	ReasonOOXMLUnparsable:    {Error, "the document could not be read as docx/xlsx", ""},
	ReasonWorkbookIncomplete: {Error, "some parts of the workbook could not be read", "the rest was scanned"},
	ReasonDocumentIncomplete: {Error, "some parts of the document could not be read", "the rest was scanned"},
	ReasonTextTruncated:      {Warning, "the text is larger than the document's unpacked size ({bytes})", "only the first {bytes} were scanned"},
	ReasonPDFTooLarge:        {Warning, "PDF larger than maxPDFFileSize ({bytes})", ""},
	ReasonPDFInputMax:        {Warning, "PDF larger than the PDF reader accepts ({bytes}, fixed)", ""},
	ReasonPDFPages:           {Warning, "PDF has more pages than maxPDFPages ({count})", ""},
	ReasonPDFTimeout:         {Warning, "reading the PDF text took longer than {time}", ""},
	ReasonPDFCrashed:         {Error, "the PDF reader failed on this file", ""},
	ReasonPDFUnparsable:      {Error, "the PDF could not be read", ""},
	ReasonPDFNoText:          {Warning, "the PDF has no text (scanned images?)", ""},
	ReasonPDFTruncated:       {Warning, "page {page} has more than {bytes} of text", "the rest of that page was not scanned"},
	ReasonPDFPagesTruncated:  {Warning, "page {page} and {more} have more than {bytes} of text each", "the rest of those pages was not scanned"},
	ReasonBinary:             {Warning, "binary file", ""},
	ReasonZipDirectory:       {Warning, "the zip's file list is larger than {bytes} (fixed)", ""},
	ReasonPool:               {Warning, "needs more memory than maxMemory allows ({bytes})", ""},
	ReasonListStopped:        {Warning, "unpacking stopped before the end of the archive", "{rest}"},
	ReasonListFailed:         {Error, "unpacking stopped before the end of the archive", "{rest}"},
	ReasonArchiveTotal:       {Warning, "the {type} archives of this package are larger than {key} ({bytes}) in total", ""},
	ReasonNoFiles:            {Warning, "no files found in the package", ""},
	ReasonScanTimeout:        {Warning, "the scanner took longer than timeoutSeconds ({time})", ""},
	ReasonScannerFailed:      {Error, "the scanner stopped with an error", ""},
	ReasonRuleSize:           {Warning, "larger than the rule's maxFileSize ({bytes})", ""},
	ReasonTempDir:            {Error, "no temporary directory could be created (retry later)", ""},
	ReasonTempCopy:           {Error, "a temporary copy could not be written (retry later)", ""},
	ReasonTempLink:           {Error, "a temporary link could not be made (retry later)", ""},
	ReasonReadmeSize:         {Warning, "the ReadMe is larger than maxFileSize ({bytes})", ""},
	ReasonReadmeUnreadable:   {Error, "the ReadMe could not be read", ""},
	ReasonInternal:           {Error, "internal error in the check", ""},
	ReasonFolderDepth:        {Warning, "deeper than maxFolderDepth ({count})", ""},
	ReasonLinkResource:       {Warning, "'{name}' is not an uploaded file (a link, for example)", ""},
	ReasonContentUnreadable:  {Error, "the file could not be read", "only its name was checked"},
	ReasonFolderUnreadable:   {Error, "the folder could not be read", ""},
	ReasonFileCount:          {Warning, "more files than maxFileCount ({count})", "the remaining files were not checked"},
}

var whats = [...]string{
	ContentScan:          "Content scan",
	SecretsScan:          "Secrets scan",
	NameChecks:           "Member-name checks",
	ContentAndNameChecks: "Content scan and member-name checks",
	TOCCheck:             "Table-of-contents check",
	AllChecks:            "All checks",
	FolderContents:       "Folder contents",
	Resource:             "Resource",
	PublisherCheck:       "Publisher check",
}

// note builds the one sentence of a note: "<What> skipped: <reason>.", for
// an Error "<What> failed: <reason>.", partial "<What> incomplete: <reason>; <not done>."
func note(what Subtype, c Cause, partial bool) string {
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
	switch {
	case partial:
		verb = " incomplete"
	case t.kind == Error:
		verb = " failed"
	}
	s := head + verb + scope + ": " + fill(t.reason, what, c)
	if partial {
		s += "; " + fill(t.notDone, what, c)
	}
	return s + "."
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
