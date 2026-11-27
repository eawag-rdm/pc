package readers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/bodgit/sevenzip"
	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/selector"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// ArchiveLimits carries the effective per-archive unpacking limits (derive via
// config.GeneralConfig.ArchiveLimits). The iterator applies them verbatim and
// fails closed: a non-positive limit means nothing qualifies, never "unlimited".
type ArchiveLimits struct {
	MaxMemberSize  int64 // per-member size ceiling (bytes)
	MaxTotalMemory int64 // per-archive decompressed-content budget (bytes)
	MaxMemberCount int   // unpack-candidate ceiling (stored here; enforced from C4)
	MaxPDFPages    int   // page ceiling per PDF member; over it the member is skipped whole (0 = PDF members skipped)
	MaxPDFFileSize int64 // PDF member admission gate (bytes); over it the member is not read
}

type UnpackedFileIterator struct {
	ArchivePath   string
	ArchiveName   string
	MaxMemberSize int64

	// MemberNames is the collector the caller copies over from the archive
	// File's hand-off field, so the member names this walk already sees do not
	// have to be decompressed a second time for the name checks. Only the
	// tar.gz walk fills it; nil - the hot path - collects nothing.
	//
	// Assign it before the first HasFilesToUnpack/HasNext or nothing is
	// collected.
	MemberNames *structs.ArchiveNameCollector

	// Archive is the archive as collected, which the walk's diagnostics name
	// (FileWarningOf); ArchivePath and ArchiveName are its Path and Name.
	Archive structs.File

	// ctx bounds a member's PDF extraction and is checked before each PDF or
	// OOXML member is extracted. Stored rather than threaded because one
	// iterator serves one request, so it outlives nothing.
	ctx context.Context

	// memberFilter decides which members are content-scanned; nil filters
	// nothing. It is compiled once by the caller and shared read-only across
	// archives and goroutines. memberScratch carries one member name through it
	// and is NOT shareable: one iterator runs on one goroutine (like sniffBuf
	// below), so the scratch lives here. memberBaseName selects the base-name
	// subject, read once at construction instead of per member - forward
	// support for rule-derived selectors, which no production caller builds
	// yet: every filter reaching this iterator today declares subject "path".
	memberFilter   *selector.Selector
	memberScratch  selector.Scratch
	memberBaseName bool

	CurrentFilename    string
	CurrentFileContent []byte
	CurrentFileSize    int
	currentExtracted   bool // see Extracted

	// bufferedFilename is empty when nothing is buffered: no walk buffers a
	// member with an empty name (skipNameless).
	bufferedFilename    string
	bufferedFileContent []byte
	bufferedFileSize    int
	bufferedExtracted   bool
	iterationEnded      bool
	hasCheckedFirstFile bool
	fileIndex           int

	// Memory tracking
	totalMemoryUsed    int64
	maxTotalMemory     int64
	maxMemberCount     int
	processedFileCount int

	// PDF member extraction: page limit (0 = fail closed, skip PDF members)
	// and the per-archive wall-clock budget that bounds crafted many-PDF
	// archives (the per-member timeout alone would amplify to hours).
	maxPDFPages      int
	maxPDFFileSize   int64
	pdfWallTime      time.Duration
	pdfBudgetAckSent bool

	// ooxmlDeclared sums the charges (inner declared sizes plus the per-entry
	// floor) of OOXML members parsed so far, bounded by walkByteBudget;
	// ooxmlBudgetAckSent: its one ack is out and later OOXML members are dropped.
	ooxmlDeclared      int64
	ooxmlBudgetAckSent bool

	// candidateCount tracks unpack candidates (regular, size > 0, name-filter
	// pass) for the tar family, where counting is only possible inline during
	// the single pass. zip/7z pre-count over their indexes instead.
	candidateCount int
	// tarHeaderSeen: the tar walk read at least one header, so a later
	// failure is mid-walk damage rather than an unreadable archive.
	tarHeaderSeen bool

	// skips accumulates what was not content-scanned in full (members skipped
	// or read in part, the archive stopped). Callers drain them via Skips().
	skips []Skip

	// sniffBuf is per-member scratch for content-type detection (iterator is
	// single-goroutine); avoids one allocation per member. sniffLen is how
	// much of it the last sniff filled, so callers can reuse those bytes
	// instead of re-reading them.
	sniffBuf [512]byte
	sniffLen int

	// walkCounter bounds decompressed bytes for tar.gz walks (nil otherwise).
	walkCounter *countingReader

	// fillMemberNames is true between a claimed MemberNames fill and the Finish
	// that closes it. The member loop tests this one bool, so a walk with no
	// collector - and a walk whose fill was refused - costs what it costs today.
	fillMemberNames bool

	tarFile        *os.File
	tarReader      *tar.Reader
	gzipReader     *gzip.Reader
	zipReader      *zip.ReadCloser
	sevenZipReader *sevenzip.ReadCloser
}

// DeclaredSizeBudgetMultiple bounds per-archive decompression work relative to
// maxTotalMemory: the 7z declared-size gate, the tar.gz walk cap and the OOXML
// member budget.
const DeclaredSizeBudgetMultiple = 4

// ooxmlEntryCharge is the floor charged per inner OOXML entry: an entry costs
// work even when it declares almost nothing.
const ooxmlEntryCharge = 4 << 10

var errWalkCapExceeded = errors.New("archive walk cap exceeded")

// countingReader counts decompressed bytes flowing out of the gzip layer and
// fails hard once count exceeds limit, so member drains and reads alike stop
// within one chunk.
type countingReader struct {
	r     io.Reader
	count int64
	limit int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.count > c.limit {
		return 0, errWalkCapExceeded
	}
	n, err := c.r.Read(p)
	c.count += int64(n)
	return n, err
}

// InitArchiveIterator prepares an iterator over the scannable members of one
// archive. memberFilter decides which members are admitted for content
// scanning; nil is the single form of "unfiltered", and a selector holding no
// pattern is normalized to it here, so the member loop never asks a filter that
// cannot reject anything. Compile the filter once and share it - it is
// stateless, and the per-member scratch lives on the iterator.
//
// ctx must be non-nil: it bounds PDF member extraction and, once cancelled,
// ends the iteration before the next PDF or OOXML member is extracted, while
// the member walk at large is the caller's to stop.
func InitArchiveIterator(ctx context.Context, archive structs.File, limits ArchiveLimits, memberFilter *selector.Selector) *UnpackedFileIterator {
	if memberFilter != nil && memberFilter.Unfiltered() {
		memberFilter = nil
	}
	baseName := memberFilter != nil && memberFilter.Subject() == selector.SubjectName
	return &UnpackedFileIterator{
		ArchivePath:        archive.Path,
		ArchiveName:        archive.Name,
		Archive:            archive,
		MaxMemberSize:      limits.MaxMemberSize,
		ctx:                ctx,
		memberFilter:       memberFilter,
		memberBaseName:     baseName,
		CurrentFilename:    "",
		CurrentFileContent: []byte{},
		CurrentFileSize:    0,

		bufferedFilename:    "",
		bufferedFileContent: []byte{},
		bufferedFileSize:    0,

		iterationEnded:      false,
		hasCheckedFirstFile: false,
		fileIndex:           -1,

		totalMemoryUsed:    0,
		maxTotalMemory:     limits.MaxTotalMemory,
		maxMemberCount:     limits.MaxMemberCount,
		maxPDFPages:        limits.MaxPDFPages,
		maxPDFFileSize:     limits.MaxPDFFileSize,
		processedFileCount: 0,

		tarFile:        nil,
		tarReader:      nil,
		gzipReader:     nil,
		zipReader:      nil,
		sevenZipReader: nil,
	}
}

func (u *UnpackedFileIterator) UnpackedFile() (string, []byte, int) {
	return u.CurrentFilename, u.CurrentFileContent, u.CurrentFileSize
}

// Extracted reports whether the current member's content is text pc
// extracted from an OOXML or PDF member - a PDF found by its content
// included - rather than the member's own bytes.
func (u *UnpackedFileIterator) Extracted() bool {
	return u.currentExtracted
}

// checkMemoryLimit verifies if processing another file would exceed memory limits
func (u *UnpackedFileIterator) checkMemoryLimit(additionalBytes int64) bool {
	return u.totalMemoryUsed+additionalBytes <= u.maxTotalMemory
}

// updateMemoryUsage charges a scanned member against the archive memory
// budget and counts it. Enforcement is checkMemoryLimit's job, not this
// one's; processedFileCount has no production reader and exists for the
// "each member is processed exactly once" assertions in the tests.
func (u *UnpackedFileIterator) updateMemoryUsage(fileSize int) {
	u.totalMemoryUsed += int64(fileSize)
	u.processedFileCount++
}

// warn reports a diagnostic about the archive.
func (u *UnpackedFileIterator) warn(format string, args ...interface{}) {
	output.GlobalLogger.FileWarningOf(u.Archive, format, args...)
}

// container is the archive as the member Files built here point back to it:
// its path and its Name (not a display name), so a member's ArchiveName is the
// iterator's ArchiveName.
func (u *UnpackedFileIterator) container() structs.File {
	return structs.File{Path: u.ArchivePath, Name: u.ArchiveName}
}

// skipArchive records that the archive as a whole was not content-scanned in
// full; the caller sets any further field on the Skip it returns.
func (u *UnpackedFileIterator) skipArchive(kind SkipKind, limit int64) *Skip {
	u.skips = append(u.skips, Skip{Kind: kind, Level: SkipArchive, Limit: limit})
	return &u.skips[len(u.skips)-1]
}

// skipMember records that one member was not content-scanned in full; the
// caller sets any further field on the Skip it returns.
func (u *UnpackedFileIterator) skipMember(kind SkipKind, name string, size, limit int64) *Skip {
	u.skips = append(u.skips, Skip{Kind: kind, Level: SkipMember, Member: name, Size: size, Limit: limit})
	return &u.skips[len(u.skips)-1]
}

// recordUnreadableArchive records an archive that could not be opened, a tar
// whose first header could not be read, or a tar read failure a retry may
// clear. A read error a retry may clear is marked Transient so the result is
// not cached; a refused 7z dictionary, an encrypted 7z header and a 7z header
// over its limits get their own kinds; any other error is a corrupt archive.
func (u *UnpackedFileIterator) recordUnreadableArchive(err error) {
	if kind, ok := SevenZipSkipKind(err); ok {
		u.skipArchive(kind, u.maxTotalMemory)
		return
	}
	if IsTransientReadError(err) {
		u.skipArchive(SkipUnreadable, 0).Transient = true
		return
	}
	u.skipArchive(SkipCorrupt, 0)
}

// Skips returns what this walk could not content-scan in full: members it
// skipped or read only in part, and why the archive as a whole stopped.
func (u *UnpackedFileIterator) Skips() []Skip {
	return u.skips
}

// recordReadSkip records a member dropped because reading it failed; a read
// error a retry may clear is marked Transient so the result is not cached.
func (u *UnpackedFileIterator) recordReadSkip(name string, declared int64, err error) {
	u.skipMember(SkipUnreadable, name, declared, 0).Transient = IsTransientReadError(err)
}

// skipNameless records a member with an empty name as not scanned: a finding
// in it could not say where it is.
func (u *UnpackedFileIterator) skipNameless(size int64) {
	u.skipMember(SkipNameless, "", size, 0)
}

// admitMember reports whether a member survives the name filter, the first and
// cheapest of the three admission gates (name -> size -> memory).
//
// The subject is the member path VERBATIM - no normalization, so a directory
// member keeps the trailing slash its archive gave it - or the member's base
// name when the filter declares subject "name", which for a directory member is
// the last path element (path.Base("sub/dir/") == "dir"). The scratch folds the
// subject at most once however many patterns read it. The admitted set is
// pinned by the frozen table in TestFiltersDuringArchiveIteration
// (archive_iterator_test.go).
//
// Hot path: one call per member per walk, no allocation and no lock.
func (u *UnpackedFileIterator) admitMember(memberPath string) bool {
	if u.memberFilter == nil {
		return true
	}
	subject := memberPath
	if u.memberBaseName {
		subject = path.Base(memberPath)
	}
	u.memberScratch.Set(subject)
	return u.memberFilter.MatchScratch(&u.memberScratch)
}

func (u *UnpackedFileIterator) findFirstTar() bool {
	if u.tarReader == nil {
		file, err := os.Open(u.ArchivePath)
		if err != nil {
			u.warn("Error (archive content checks) opening tar file '%s' -> %v", u.ArchiveName, err)
			u.recordUnreadableArchive(err)
			u.iterationEnded = true
			return false
		}
		u.tarFile = file
		u.tarReader = tar.NewReader(file)
	}
	return u.bufferNextTar()
}

func (u *UnpackedFileIterator) findFirstTarGz() bool {
	if u.tarReader == nil {
		file, err := os.Open(u.ArchivePath)
		if err != nil {
			u.warn("Error (archive content checks) opening tar.gz file '%s' -> %v", u.ArchiveName, err)
			u.recordUnreadableArchive(err)
			u.iterationEnded = true
			return false
		}
		u.tarFile = file

		gzipReader, err := gzip.NewReader(file)
		if err != nil {
			u.warn("Error (archive content checks) creating gzip reader for '%s' -> %v", u.ArchiveName, err)
			u.recordUnreadableArchive(err)
			u.iterationEnded = true
			return false
		}
		u.gzipReader = gzipReader
		tarGzStreamOpens.Add(1)
		u.walkCounter = &countingReader{r: gzipReader, limit: walkByteBudget(u.maxTotalMemory)}
		u.tarReader = tar.NewReader(u.walkCounter)
		if u.MemberNames != nil {
			u.fillMemberNames = u.MemberNames.BeginFill()
		}
	}
	return u.bufferNextTar()
}

// noteMemberName hands one tar header to the claimed MemberNames fill. The File
// is built by structs.NewMember as ReadTarGzFileListWithDisplayName builds it,
// so the fused walk and the standalone file list hand the name checks identical
// input - except for ArchiveName, which is the archive's Name here and its
// DISPLAY name there, and which dispatch rewrites on the collected members
// before running any check over them.
func (u *UnpackedFileIterator) noteMemberName(header *tar.Header) {
	u.MemberNames.Note(structs.NewMember(u.container(), header.Name, header.Size))
}

// endMemberNames finishes a claimed MemberNames fill, exactly once per walk. It
// is reached from the end of the archive alone; every other exit leaves a
// partial list, which stays unusable precisely because it is never finished.
func (u *UnpackedFileIterator) endMemberNames() {
	if !u.fillMemberNames {
		return
	}
	u.fillMemberNames = false
	u.MemberNames.Finish()
}

// bufferNextTar advances the tar stream until the next scannable text member
// is buffered, exactly once per member. Skipped members are discarded by the
// next tar.Next call (a Seek on plain tar files, bounded by the walk cap for
// tar.gz). Returns false when iteration ended (EOF, error, or walk cap).
func (u *UnpackedFileIterator) bufferNextTar() bool {
	for {
		header, err := u.tarReader.Next()
		if err != nil {
			switch {
			case errors.Is(err, errWalkCapExceeded):
				u.skipArchive(SkipWalkCap, u.maxTotalMemory)
			case errors.Is(err, io.EOF):
				u.endMemberNames()
			case !u.tarHeaderSeen || IsTransientReadError(err):
				u.recordUnreadableArchive(err)
			default:
				u.skipArchive(SkipDamaged, 0)
			}
			u.iterationEnded = true
			return false
		}
		u.tarHeaderSeen = true

		// Stop before decompressing a member that would bust the walk cap anyway.
		// This stays FIRST: cap enforcement must not slide into the drains.
		// Subtraction, not addition: a PAX header size of MaxInt64 wraps the sum
		// negative and would slip past the stop.
		if u.walkCounter != nil && header.Size > u.walkCounter.limit-u.walkCounter.count {
			u.skipArchive(SkipWalkCap, u.maxTotalMemory)
			u.iterationEnded = true
			return false
		}

		// Every header, before any admission gate: the name checks see the
		// directories and the zero-size members too.
		if u.fillMemberNames {
			u.noteMemberName(header)
		}

		// Ack precedence: name filter (silent) -> size -> memory. Members the
		// check excludes by name get no acknowledgements at all.
		isFile := !(header.Typeflag == tar.TypeDir)
		if !(isFile && header.Size > 0) || !u.admitMember(header.Name) {
			continue
		}
		// Candidates count toward the member limit whether or not they end up
		// size- or memory-skipped; members already yielded stay scanned.
		u.candidateCount++
		if u.candidateCount > u.maxMemberCount {
			u.skipArchive(SkipMemberCount, int64(u.maxMemberCount))
			u.iterationEnded = true
			return false
		}
		if header.Name == "" {
			u.skipNameless(header.Size)
			continue
		}
		if header.Size > u.MaxMemberSize {
			u.skipMember(SkipSize, header.Name, header.Size, u.MaxMemberSize)
			continue
		}
		if !u.checkMemoryLimit(header.Size) {
			u.skipMember(SkipMemory, header.Name, header.Size, u.maxTotalMemory)
			continue
		}

		// Truncated members yield their truncated content (tar errors are
		// sticky, so iteration ends on the next Next call either way).
		if u.tryBufferMember(header.Name, header.Size, u.tarReader) {
			return true
		}
		// The member handler ends the iteration when the caller gave up; walking
		// on would decompress and buffer the next qualifying member for nobody.
		if u.iterationEnded {
			return false
		}
	}
}

// tryBufferMember runs one candidate member through the shared classify ->
// read -> ack-or-buffer -> charge tail. It fills the look-ahead buffer and
// returns true when the member qualified. Non-text members are skipped
// silently (the caller's loop continues); read errors and overruns get an ack.
// OOXML and PDF members route by extension BEFORE the sniff (they classify
// as binary).
func (u *UnpackedFileIterator) tryBufferMember(name string, declared int64, r io.Reader) bool {
	if kind := OOXMLKind(name); kind != "" {
		return u.tryBufferOOXMLMember(name, declared, r, kind)
	}
	if strings.EqualFold(filepath.Ext(name), ".pdf") {
		return u.tryBufferPDFMember(name, declared, r, nil, true)
	}
	isText, content, overrun, err := u.sniffThenRead(r, declared)
	if err != nil {
		u.recordReadSkip(name, declared, err)
		return false
	}
	if !isText {
		// Content-routed PDF: a genuine PDF whose name lacks the .pdf
		// extension (stripped, or "report.pdf " with a trailing space that
		// extractors normalize away) classifies as binary and would be
		// dropped silently - the extension is the attacker's to choose.
		// The sniff bytes are reused, so this costs nothing extra; members
		// that then fail to parse stay silent exactly like binaries today.
		if prefix := u.sniffBuf[:u.sniffLen]; bytes.Contains(prefix, PDFMagic) {
			return u.tryBufferPDFMember(name, declared, r, prefix, false)
		}
		return false
	}
	if overrun {
		u.skipMember(SkipOverrun, name, declared, 0)
		return false
	}
	u.bufferedFilename = name
	u.bufferedFileContent = content
	u.bufferedFileSize = len(content)
	u.bufferedExtracted = false
	u.updateMemoryUsage(len(content))
	return true
}

// readDeclaredMember reads up to declared bytes, optionally after a prefix
// already consumed from r, and returns what actually arrived. A member that
// delivers LESS than its header declares is common in 7z and is also a
// scan-evasion vector in zip (a one-byte over-declaration would otherwise
// make the member vanish silently while extractors still hand the recipient
// the complete file), so short delivery yields the partial content instead
// of discarding it - the same stance sniffThenRead takes for text members.
// err is non-nil only for a hard read error.
func readDeclaredMember(r io.Reader, declared int64, prefix []byte) ([]byte, error) {
	data := make([]byte, declared)
	copy(data, prefix)
	if int64(len(prefix)) >= declared {
		return data, nil
	}
	n, err := io.ReadFull(r, data[len(prefix):])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	return data[:len(prefix)+n], nil
}

// tryBufferOOXMLMember extracts the text of an xlsx/docx archive member and
// buffers it as ONE concatenated block (per-sheet indexing is lost for
// members - documented trade-off). Extracted text is what gets charged to the
// archive memory budget; the extraction cap is the remaining budget, so
// shared-string amplification cannot blow past it. The container's declared
// inner size (for a docx, of the parts it reads) plus a floor per inner entry
// is charged to a separate per-archive OOXML budget, text or not.
func (u *UnpackedFileIterator) tryBufferOOXMLMember(name string, declared int64, r io.Reader, kind string) bool {
	// Text-less members never return to the caller, so a cancelled caller is
	// only seen here: end the walk silently, as the PDF path does.
	if u.ctx.Err() != nil {
		u.iterationEnded = true
		return false
	}
	data, err := readDeclaredMember(r, declared, nil)
	if err != nil {
		u.recordReadSkip(name, declared, err)
		return false
	}
	declared = int64(len(data)) // header may have over-declared; use what arrived

	limits := ArchiveLimits{
		MaxMemberSize:  min(u.MaxMemberSize, u.maxTotalMemory-u.totalMemoryUsed),
		MaxTotalMemory: u.maxTotalMemory,
	}
	var content [][]byte
	var truncated, incomplete bool
	br := bytes.NewReader(data)
	zr, err := ooxmlZipReader(br, declared, limits)
	if err == nil {
		declaredPart := declaredTotal(zr)
		if kind != "xlsx" {
			declaredPart = docxDeclaredTotal(zr) // the parts the docx reader decompresses
		}
		charge := declaredPart + int64(len(zr.File))*ooxmlEntryCharge
		// Sticky: once acknowledged, no later OOXML member is parsed. The
		// charged total never exceeds the budget, so the subtraction cannot wrap.
		if u.ooxmlBudgetAckSent || charge > walkByteBudget(u.maxTotalMemory)-u.ooxmlDeclared {
			if !u.ooxmlBudgetAckSent {
				u.ooxmlBudgetAckSent = true
				u.skipArchive(SkipOOXMLBudget, u.maxTotalMemory)
			}
			return false
		}
		u.ooxmlDeclared += charge
		if kind == "xlsx" {
			content, truncated, incomplete, err = readXLSXZip(zr, limits)
		} else {
			content, truncated, incomplete, err = readDOCXZip(zr, limits)
		}
	}
	if errors.Is(err, ErrOOXMLNotZip) {
		// Misnamed member: classify the raw bytes like the sniff path would.
		n := min(len(data), len(u.sniffBuf))
		if n == 0 || !strings.HasPrefix(http.DetectContentType(data[:n]), "text/") {
			return false
		}
		u.bufferedFilename = name
		u.bufferedFileContent = data
		u.bufferedFileSize = len(data)
		u.bufferedExtracted = false
		u.updateMemoryUsage(len(data))
		return true
	}
	if errors.Is(err, ErrOOXMLDeclaredSize) {
		u.skipMember(SkipOOXMLDeclared, name, declared, limits.MaxMemberSize).Limit2 = limits.MaxTotalMemory
		return false
	}
	if err != nil {
		u.warn("Cannot parse %s member '%s' -> %v", kind, name, err)
		u.skipMember(SkipOOXMLUnparsable, name, declared, 0)
		return false
	}

	if incomplete {
		incomplete := SkipWorkbookIncomplete
		if kind != "xlsx" {
			incomplete = SkipDocumentIncomplete
		}
		u.skipMember(incomplete, name, declared, 0)
	}
	text := bytes.Join(content, []byte("\n"))
	if len(text) == 0 {
		return false
	}
	if truncated {
		u.skipMember(SkipTextTruncated, name, declared, limits.MaxMemberSize)
	}
	u.bufferedFilename = name
	u.bufferedFileContent = text
	u.bufferedFileSize = len(text)
	u.bufferedExtracted = true
	u.updateMemoryUsage(len(text))
	return true
}

// tryBufferPDFMember extracts the text of a PDF archive member and buffers it
// as ONE concatenated block (page attribution is lost for members - same
// documented trade-off as OOXML sheet indexing). The magic is sniffed from a
// small prefix BEFORE committing to the full member read, so a binary member
// merely named .pdf costs at most PDFMagicWindow decompressed bytes, like the
// generic sniff path. Extracted text is charged to the archive budget and the
// extraction cap is the remaining budget; a per-archive wall-clock budget
// (MaxArchivePDFTime) bounds crafted many-PDF archives.
//
// consumed carries bytes already read from r (the caller's sniff). byName is
// true when the .pdf extension routed the member here: content-routed members
// that turn out not to parse stay silent, exactly like the binary members
// they would otherwise have been.
func (u *UnpackedFileIterator) tryBufferPDFMember(name string, declared int64, r io.Reader, consumed []byte, byName bool) bool {
	if u.maxPDFPages <= 0 || u.maxPDFFileSize <= 0 {
		return false // fail closed, silently: iterator built without PDF limits
	}
	// Declared size is known from the header, so an over-limit PDF member is
	// turned away before any of it is decompressed.
	if declared > u.maxPDFFileSize {
		if byName {
			u.skipMember(SkipPDFTooLarge, name, declared, u.maxPDFFileSize)
		}
		return false
	}

	prefix := make([]byte, min(declared, PDFMagicWindow))
	copy(prefix, consumed)
	if int64(len(consumed)) < int64(len(prefix)) {
		pn, err := io.ReadFull(r, prefix[len(consumed):])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			u.recordReadSkip(name, declared, err)
			return false
		}
		// Short delivery still gets scanned (see readDeclaredMember).
		prefix = prefix[:len(consumed)+pn]
	}
	// nil means the read failed; the skip is already recorded.
	readRest := func() []byte {
		data, err := readDeclaredMember(r, declared, prefix)
		if err != nil {
			u.recordReadSkip(name, declared, err)
			return nil
		}
		return data
	}

	if !bytes.Contains(prefix, PDFMagic) {
		// Misnamed member: classify the prefix like the sniff path would.
		n := min(len(prefix), len(u.sniffBuf))
		if n == 0 || !strings.HasPrefix(http.DetectContentType(prefix[:n]), "text/") {
			return false // binary: bail without decompressing the rest
		}
		data := readRest()
		if data == nil {
			return false
		}
		u.bufferedFilename = name
		u.bufferedFileContent = data
		u.bufferedFileSize = len(data)
		u.bufferedExtracted = false
		u.updateMemoryUsage(len(data))
		return true
	}

	// Genuine PDF: the wall-clock budget only gates extraction, never the
	// misnamed-text fallback above. One archive-level ack, then silence.
	remainingBudget := MaxArchivePDFTime - u.pdfWallTime
	if remainingBudget <= 0 {
		if !u.pdfBudgetAckSent {
			u.pdfBudgetAckSent = true
			u.skipArchive(SkipPDFTime, 0)
		}
		return false
	}

	// A caller that has given up must not pay for the rest of this member, nor
	// for the PDF members behind it: the walk ends here, silently - an ack
	// would blame a readable document for the cancellation.
	if u.ctx.Err() != nil {
		u.iterationEnded = true
		return false
	}

	data := readRest()
	if data == nil {
		return false
	}
	limits := PDFLimits{
		MaxFileBytes: u.maxPDFFileSize,
		MaxPages:     u.maxPDFPages,
		MaxTextBytes: min(u.MaxMemberSize, u.maxTotalMemory-u.totalMemoryUsed),
		// Clamped to what is left, so MaxArchivePDFTime is a real ceiling
		// rather than a floor the last member can overshoot by a full
		// DefaultPDFTimeout.
		Timeout: min(DefaultPDFTimeout, remainingBudget),
	}
	// Charge extraction only: pool queue time belongs to whoever held the
	// worker, and charging it here would let a busy pool silently consume
	// this archive's scan budget. A crash retry's worker wait is the one
	// exception, bounded like a timed-out document: its timeout plus the grace.
	pageBlocks, truncated, extractTime, err := readPDF(u.ctx, data, limits)
	u.pdfWallTime += extractTime

	switch {
	case errors.Is(err, ErrPDFPassword):
		u.skipMember(SkipPDFPassword, name, declared, 0)
		return false
	case errors.Is(err, ErrPDFTimeout):
		u.skipMember(SkipPDFTimeout, name, declared, 0)
		return false
	case errors.Is(err, ErrPDFWorkerCrashed):
		u.skipMember(SkipPDFCrashed, name, declared, 0)
		return false
	case errors.Is(err, ErrPDFTooLarge):
		u.skipMember(SkipPDFTooLarge, name, declared, u.maxPDFFileSize)
		return false
	case errors.Is(err, ErrPDFTooManyPages):
		u.skipMember(SkipPDFPages, name, declared, int64(u.maxPDFPages))
		return false
	case errors.Is(err, ErrPDFRuntime):
		// One honest archive-level cause beats one bogus per-member parse
		// failure for every PDF in the archive.
		if !u.pdfBudgetAckSent {
			u.pdfBudgetAckSent = true
			u.skipArchive(SkipPDFEngine, 0).Transient = true
		}
		return false
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		// The scan was abandoned, not the member: silent, because an ack
		// would blame a readable document for the caller giving up.
		return false
	case err != nil:
		if !byName {
			return false // content-routed non-PDF: silent, like any binary member
		}
		u.warn("Cannot parse PDF member '%s' -> %v", name, err)
		u.skipMember(SkipPDFUnparsable, name, declared, 0)
		return false
	}

	// Drop empty placeholder pages before joining: an n-page image-only PDF
	// would otherwise yield n-1 newline bytes and dodge the empty check.
	nonEmpty := pageBlocks[:0]
	for _, p := range pageBlocks {
		if len(p) > 0 {
			nonEmpty = append(nonEmpty, p)
		}
	}
	text := bytes.Join(nonEmpty, []byte("\n"))
	if int64(len(text)) > limits.MaxTextBytes {
		// The join separators are not part of the extracted text ReadPDF
		// capped, so without this the charge could exceed the remaining
		// budget by one byte per page.
		text = text[:limits.MaxTextBytes]
		truncated = true
	}
	if len(text) == 0 {
		// Scanned/image-only PDF: the highest-risk shape (secrets live in the
		// image), so it must not read as "scanned and clean".
		u.skipMember(SkipPDFNoText, name, declared, 0)
		return false
	}
	if truncated {
		u.skipMember(SkipPDFTruncated, name, declared, int64(limits.MaxPages)).Limit2 = limits.MaxTextBytes
	}
	u.bufferedFilename = name
	u.bufferedFileContent = text
	u.bufferedFileSize = len(text)
	u.bufferedExtracted = true
	u.updateMemoryUsage(len(text))
	return true
}

// unpackTar promotes the buffered member to current and buffers the next one.
func unpackTar(u *UnpackedFileIterator) bool {
	if u.bufferedFilename == "" {
		u.iterationEnded = true
		return false
	}

	u.CurrentFilename = u.bufferedFilename
	u.CurrentFileContent = u.bufferedFileContent
	u.CurrentFileSize = u.bufferedFileSize
	u.currentExtracted = u.bufferedExtracted
	u.bufferedFilename = ""
	u.bufferedFileContent = nil
	u.bufferedFileSize = 0

	u.bufferNextTar()
	return true
}

// sniffThenRead classifies rc from its first 512 bytes and reads the rest only
// for text members, so non-text members cost at most 512 decompressed bytes.
// declared is the header-declared size, already validated against MaxSize and
// the memory budget; both archive libraries cap reads at it, so the content is
// preallocated exactly. overrun means the stream outgrew declared (defense in
// depth against library bugs).
func (u *UnpackedFileIterator) sniffThenRead(rc io.Reader, declared int64) (isText bool, content []byte, overrun bool, err error) {
	n, err := io.ReadFull(rc, u.sniffBuf[:])
	u.sniffLen = n
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return false, nil, false, err
	}
	if n == 0 || !strings.HasPrefix(http.DetectContentType(u.sniffBuf[:n]), "text/") {
		return false, nil, false, nil
	}
	if int64(n) > declared {
		return true, nil, true, nil
	}

	content = make([]byte, declared)
	copy(content, u.sniffBuf[:n])
	if int64(n) < declared {
		m, err := io.ReadFull(rc, content[n:])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			// Stream ended early (7z members may be shorter than declared).
			// A much-shorter member would pin the declared-size backing array
			// for its whole buffer lifetime: copy the small actual content out
			// and release the big allocation (also makes len == cap, so the
			// memory charge is honest).
			read := n + m
			if int64(cap(content))-int64(read) >= 64*1024 {
				trimmed := make([]byte, read)
				copy(trimmed, content[:read])
				return true, trimmed, false, nil
			}
			return true, content[:read], false, nil
		}
		if err != nil {
			return true, nil, false, err
		}
	}

	// Probe one byte past declared: detects lying streams and, for zip, drives
	// the reader to EOF so its CRC check still runs.
	var probe [1]byte
	m, err := rc.Read(probe[:])
	if m > 0 {
		return true, nil, true, nil
	}
	if err != nil && err != io.EOF {
		return true, nil, false, err
	}
	return true, content, false, nil
}

// bufferNextZip scans forward from fileIndex+1, decompresses the next scannable
// text member exactly once into the look-ahead buffer. Ends iteration when no
// further member qualifies.
func (u *UnpackedFileIterator) bufferNextZip() bool {
	files := u.zipReader.File
	// Fail closed on non-positive limits (a negative int64 would wrap huge as uint64).
	sizeOK := u.MaxMemberSize > 0
	maxSize := uint64(max(u.MaxMemberSize, 0))

	for i := u.fileIndex + 1; i < len(files); i++ {
		f := files[i]

		// Ack precedence: name filter (silent) -> size -> memory. Members the
		// check excludes by name get no acknowledgements at all.
		if f.FileInfo().IsDir() || f.UncompressedSize64 == 0 || !u.admitMember(f.Name) {
			continue
		}
		if f.Name == "" {
			u.skipNameless(int64(f.UncompressedSize64))
			continue
		}
		if !(sizeOK && f.UncompressedSize64 <= maxSize) {
			u.skipMember(SkipSize, f.Name, int64(f.UncompressedSize64), u.MaxMemberSize)
			continue
		}
		if !u.checkMemoryLimit(int64(f.UncompressedSize64)) {
			u.skipMember(SkipMemory, f.Name, int64(f.UncompressedSize64), u.maxTotalMemory)
			continue
		}

		rc, err := f.Open()
		if err != nil {
			u.warn("Cannot open archive member '%s' -> %v", f.Name, err)
			u.skipMember(SkipUnreadable, f.Name, int64(f.UncompressedSize64), 0)
			continue
		}
		ok := u.tryBufferMember(f.Name, int64(f.UncompressedSize64), rc)
		rc.Close()
		if ok {
			u.fileIndex = i
			return true
		}
		// The member handler ends the iteration when the caller gave up; walking
		// on would decompress and buffer the next qualifying member for nobody.
		if u.iterationEnded {
			return false
		}
	}

	u.iterationEnded = true
	return false
}

// unpackZip promotes the buffered member to current and buffers the next one,
// so each member is decompressed and charged to the memory budget exactly once.
func unpackZip(u *UnpackedFileIterator) bool {
	if u.bufferedFilename == "" {
		u.iterationEnded = true
		return false
	}

	u.CurrentFilename = u.bufferedFilename
	u.CurrentFileContent = u.bufferedFileContent
	u.CurrentFileSize = u.bufferedFileSize
	u.currentExtracted = u.bufferedExtracted
	u.bufferedFilename = ""
	u.bufferedFileContent = nil
	u.bufferedFileSize = 0

	u.bufferNextZip()
	return true
}

// bufferNext7z scans forward from fileIndex+1, decompresses the next scannable
// text member exactly once into the look-ahead buffer. Ends iteration when no
// further member qualifies.
func (u *UnpackedFileIterator) bufferNext7z() bool {
	files := u.sevenZipReader.File
	// Fail closed on non-positive limits (a negative int64 would wrap huge as uint64).
	sizeOK := u.MaxMemberSize > 0
	maxSize := uint64(max(u.MaxMemberSize, 0))

	for i := u.fileIndex + 1; i < len(files); i++ {
		f := files[i]

		// Ack precedence: name filter (silent) -> size -> memory. Members the
		// check excludes by name get no acknowledgements at all.
		if f.FileInfo().IsDir() || f.UncompressedSize == 0 || !u.admitMember(f.Name) {
			continue
		}
		if f.Name == "" {
			u.skipNameless(int64(f.UncompressedSize))
			continue
		}
		if !(sizeOK && f.UncompressedSize <= maxSize) {
			u.skipMember(SkipSize, f.Name, int64(f.UncompressedSize), u.MaxMemberSize)
			continue
		}
		if !u.checkMemoryLimit(int64(f.UncompressedSize)) {
			u.skipMember(SkipMemory, f.Name, int64(f.UncompressedSize), u.maxTotalMemory)
			continue
		}

		rc, err := f.Open()
		if err != nil {
			u.warn("Cannot open archive member '%s' -> %v", f.Name, err)
			kind, limit := SkipUnreadable, int64(0)
			if k, ok := SevenZipSkipKind(err); ok {
				kind, limit = k, u.maxTotalMemory
			}
			u.skipMember(kind, f.Name, int64(f.UncompressedSize), limit)
			continue
		}
		ok := u.tryBufferMember(f.Name, int64(f.UncompressedSize), rc)
		rc.Close()
		if ok {
			u.fileIndex = i
			return true
		}
		// The member handler ends the iteration when the caller gave up; walking
		// on would decompress and buffer the next qualifying member for nobody.
		if u.iterationEnded {
			return false
		}
	}

	u.iterationEnded = true
	return false
}

func (u *UnpackedFileIterator) findFirst7z() bool {
	if u.sevenZipReader == nil {
		reader, err := sevenzip.OpenReader(u.ArchivePath)
		if err != nil {
			u.warn("Error (archive content checks) opening 7z file '%s' -> %v", u.ArchiveName, err)
			u.recordUnreadableArchive(err)
			u.iterationEnded = true
			return false
		}
		u.sevenZipReader = reader
	}
	if !u.passes7zDeclaredSizeGate() {
		u.skipArchive(SkipDeclaredSize, u.maxTotalMemory)
		u.iterationEnded = true
		return false
	}
	if u.sevenZipCandidateCountExceeded() {
		u.skipArchive(SkipMemberCount, int64(u.maxMemberCount))
		u.iterationEnded = true
		return false
	}
	return u.bufferNext7z()
}

// sevenZipCandidateCountExceeded mirrors zipCandidateCountExceeded over the
// 7z file list, trailing-slash exclusion included.
func (u *UnpackedFileIterator) sevenZipCandidateCountExceeded() bool {
	count := 0
	for i := range u.sevenZipReader.File {
		f := u.sevenZipReader.File[i]
		if f.UncompressedSize == 0 || strings.HasSuffix(f.Name, "/") || !u.admitMember(f.Name) {
			continue
		}
		count++
		if count > u.maxMemberCount {
			return true
		}
	}
	return false
}

// passes7zDeclaredSizeGate bounds solid-folder transit decompression: in 7z,
// skipped members still cost transit CPU for later members in the same folder,
// so the summed declared sizes are the honest bound on decompression work.
// O(entries) field reads, zero decompression; the running sum rejects early
// and saturates so crafted huge headers cannot wrap it.
func (u *UnpackedFileIterator) passes7zDeclaredSizeGate() bool {
	limit := uint64(DeclaredSizeBudgetMultiple) * uint64(u.maxTotalMemory)
	var sum uint64
	for i := range u.sevenZipReader.File {
		s := u.sevenZipReader.File[i].UncompressedSize
		if s == 0 {
			continue
		}
		sum += s
		if sum < s || sum > limit {
			return false
		}
	}
	return true
}

// unpack7z promotes the buffered member to current and buffers the next one,
// so each member is decompressed and charged to the memory budget exactly once.
func unpack7z(u *UnpackedFileIterator) bool {
	if u.bufferedFilename == "" {
		u.iterationEnded = true
		return false
	}

	u.CurrentFilename = u.bufferedFilename
	u.CurrentFileContent = u.bufferedFileContent
	u.CurrentFileSize = u.bufferedFileSize
	u.currentExtracted = u.bufferedExtracted
	u.bufferedFilename = ""
	u.bufferedFileContent = nil
	u.bufferedFileSize = 0

	u.bufferNext7z()
	return true
}

func (u *UnpackedFileIterator) findFirstZip() bool {
	if u.zipReader == nil {
		reader, err := zip.OpenReader(u.ArchivePath)
		if err != nil {
			u.warn("Error (archive content checks) opening zip file '%s' -> %v", u.ArchiveName, err)
			u.recordUnreadableArchive(err)
			u.iterationEnded = true
			return false
		}
		u.zipReader = reader
	}
	if u.zipCandidateCountExceeded() {
		u.skipArchive(SkipMemberCount, int64(u.maxMemberCount))
		u.iterationEnded = true
		return false
	}
	return u.bufferNextZip()
}

// zipCandidateCountExceeded counts unpack candidates over the central
// directory: field reads plus the name filter, zero decompression, early exit
// past the limit. Directory entries carry size 0 and are excluded by the size
// term (no FileInfo call - it allocates); a crafted entry that claims a size
// AND a trailing slash is excluded by the slash, so this preview admits exactly
// what bufferNextZip's IsDir test admits.
func (u *UnpackedFileIterator) zipCandidateCountExceeded() bool {
	count := 0
	for i := range u.zipReader.File {
		f := u.zipReader.File[i]
		if f.UncompressedSize64 == 0 || strings.HasSuffix(f.Name, "/") || !u.admitMember(f.Name) {
			continue
		}
		count++
		if count > u.maxMemberCount {
			return true
		}
	}
	return false
}

// Close releases the underlying archive handles and ends iteration.
// Idempotent. Called automatically when iteration runs to its end; exported so
// consumers that exit early (error paths, future context cancellation) can
// release file descriptors deterministically instead of waiting for GC.
func (u *UnpackedFileIterator) Close() {
	u.iterationEnded = true
	if u.tarFile != nil {
		u.tarFile.Close()
		u.tarFile = nil
	}
	if u.gzipReader != nil {
		u.gzipReader.Close()
		u.gzipReader = nil
	}
	if u.zipReader != nil {
		u.zipReader.Close()
		u.zipReader = nil
	}
	if u.sevenZipReader != nil {
		u.sevenZipReader.Close()
		u.sevenZipReader = nil
	}
	u.tarReader = nil
}

func (u *UnpackedFileIterator) HasNext() bool {
	if u.iterationEnded {
		u.Close()
	}
	return !u.iterationEnded
}

func (u *UnpackedFileIterator) HasFilesToUnpack() bool {

	if u.hasCheckedFirstFile {
		return !u.iterationEnded
	}
	u.hasCheckedFirstFile = true

	var found bool
	switch archiveKindOf(u.ArchiveName) {
	case archiveTarGz:
		found = u.findFirstTarGz()
	case archiveZip:
		found = u.findFirstZip()
	case archiveTar:
		found = u.findFirstTar()
	case archive7z:
		found = u.findFirst7z()
	default:
		u.warn("Unsupported archive type '%s'", u.ArchiveName)
		u.iterationEnded = true
	}
	// Consumers never call HasNext after a false here, so release fds now.
	if !found {
		u.Close()
	}
	return found
}

func (u *UnpackedFileIterator) Next() bool {
	if u.iterationEnded {
		return false
	}

	switch archiveKindOf(u.ArchiveName) {
	case archiveTarGz:
		return unpackTar(u) // Reuse TAR unpacking logic for TAR.GZ
	case archiveZip:
		return unpackZip(u)
	case archiveTar:
		return unpackTar(u)
	case archive7z:
		return unpack7z(u)
	default:
		u.iterationEnded = true
		return false
	}
}
