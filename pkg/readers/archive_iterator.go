package readers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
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
// config.GeneralConfig.ArchiveLimits). The walk applies them verbatim and
// fails closed: a non-positive limit means nothing qualifies, never "unlimited".
type ArchiveLimits struct {
	MaxMemberSize  int64 // per-member size ceiling (bytes)
	MaxTotalMemory int64 // per-archive decompressed-content budget (bytes)
	MaxMemberCount int   // unpack-candidate ceiling (stored here; enforced from C4)
	MaxPDFPages    int   // page ceiling per PDF member; over it the member is skipped whole (0 = PDF members skipped)
	MaxPDFFileSize int64 // PDF member admission gate (bytes); over it the member is not read
}

// Member is one scannable archive member as WalkArchive hands it over.
type Member struct {
	Name    string
	Content []byte // the member's own bytes, or the text pc extracted from it
	// Extracted reports whether Content is text pc extracted from an OOXML or
	// PDF member - a PDF found by its content included - rather than the
	// member's own bytes.
	Extracted bool
	// Skips is how many skips the walk had recorded when it handed this member
	// over, the member's own included.
	Skips int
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

// WalkArchive hands the scannable members of one archive to yield, once each
// and in archive order, and returns what it could not content-scan in full:
// members it skipped or read only in part, and why the archive as a whole
// stopped. yield returning false ends the walk.
//
// admit decides which members are admitted for content scanning; nil is the
// single form of "unfiltered", and a selector holding no pattern is normalized
// to it, so the member loop never asks a filter that cannot reject anything.
// Compile it once and share it - it is stateless, and the per-member scratch
// lives on the walk.
//
// names is the collector dispatch hands over, so the member names this walk
// already sees do not have to be decompressed a second time for the name
// checks. Only the tar.gz walk fills it; nil - the hot path - collects nothing.
//
// ctx must be non-nil: it bounds PDF member extraction and, once cancelled,
// ends the walk before the next PDF or OOXML member is extracted, while the
// member walk at large is the caller's to stop. The walk's diagnostics go to
// logger.
func WalkArchive(ctx context.Context, logger *output.Logger, archive structs.File, lim ArchiveLimits, admit *selector.Selector, names *structs.ArchiveNameCollector, yield func(Member) bool) []Skip {
	w := newWalker(ctx, logger, archive, lim, admit)
	w.walk(names, yield)
	return w.skips
}

// walker is one walk over one archive, on one goroutine.
type walker struct {
	ctx     context.Context
	logger  *output.Logger // the run's diagnostics
	archive structs.File   // as collected; the walk's diagnostics name it
	lim     ArchiveLimits
	yield   func(Member) bool
	stop    bool // yield returned false, or a cancelled ctx was seen

	// admit is the member filter, nil for none. scratch carries one member
	// name through it and is NOT shareable, so it lives here. baseName selects
	// the base-name subject, read once instead of per member - forward support
	// for rule-derived selectors, which no production caller builds yet:
	// every filter reaching this walk today declares subject "path".
	admit    *selector.Selector
	scratch  selector.Scratch
	baseName bool

	used       int64 // content charged against lim.MaxTotalMemory
	candidates int   // tar family: unpack candidates (regular, size > 0, admitted) so far

	// PDF members: the per-archive wall-clock budget spent so far, which
	// bounds crafted many-PDF archives (the per-member timeout alone would
	// amplify to hours), and whether its one archive-level ack is out.
	pdfTime time.Duration
	pdfAck  bool

	// ooxmlCharged sums the charges (inner declared sizes plus the per-entry
	// floor) of OOXML members parsed so far, bounded by walkByteBudget;
	// ooxmlAck: its one ack is out and later OOXML members are dropped.
	ooxmlCharged int64
	ooxmlAck     bool

	counter *countingReader               // tar.gz: bounds decompressed bytes; nil otherwise
	names   *structs.ArchiveNameCollector // a claimed fill, open until the end of the archive; nil otherwise
	skips   []Skip

	// sniff is per-member scratch for content-type detection; sniffLen is how
	// much of it the last sniff filled, so those bytes are reused instead of
	// re-read.
	sniff    [512]byte
	sniffLen int
}

func newWalker(ctx context.Context, logger *output.Logger, archive structs.File, lim ArchiveLimits, admit *selector.Selector) *walker {
	if admit != nil && admit.Unfiltered() {
		admit = nil
	}
	return &walker{ctx: ctx, logger: logger, archive: archive, lim: lim, admit: admit,
		baseName: admit != nil && admit.Subject() == selector.SubjectName}
}

func (w *walker) walk(names *structs.ArchiveNameCollector, yield func(Member) bool) {
	w.yield = yield
	switch kind := archiveKindOf(w.archive.Name); kind {
	case archiveZip:
		r, err := zip.OpenReader(w.archive.Path)
		if err != nil {
			w.openFailed("opening zip file", err)
			return
		}
		defer r.Close()
		walkIndexed(w, r.File, zipMeta)
	case archive7z:
		r, err := open7z(w.archive.Path, w.lim.MaxTotalMemory)
		if err != nil {
			w.openFailed("opening 7z file", err)
			return
		}
		defer r.Close()
		if !passes7zDeclaredSizeGate(r.File, w.lim.MaxTotalMemory) {
			w.skipArchive(SkipDeclaredSize, w.lim.MaxTotalMemory)
			return
		}
		walkIndexed(w, r.File, sevenZipMeta)
	case archiveTar, archiveTarGz:
		w.tar(kind == archiveTarGz, names)
	default:
		w.warn("Unsupported archive type '%s'", w.archive.Name)
	}
}

// warn reports a diagnostic about the archive.
func (w *walker) warn(format string, args ...interface{}) {
	w.logger.FileWarningOf(w.archive, format, args...)
}

// openFailed reports and records an archive that could not be opened.
func (w *walker) openFailed(what string, err error) {
	w.warn("Error (archive content checks) %s '%s' -> %v", what, w.archive.Name, err)
	w.recordUnreadableArchive(err)
}

// skipArchive records that the archive as a whole was not content-scanned in
// full; the caller sets any further field on the Skip it returns.
func (w *walker) skipArchive(kind SkipKind, limit int64) *Skip {
	w.skips = append(w.skips, Skip{Kind: kind, Level: SkipArchive, Limit: limit})
	return &w.skips[len(w.skips)-1]
}

// skipMember records that one member was not content-scanned in full; the
// caller sets any further field on the Skip it returns.
func (w *walker) skipMember(kind SkipKind, name string, size, limit int64) *Skip {
	w.skips = append(w.skips, Skip{Kind: kind, Level: SkipMember, Member: name, Size: size, Limit: limit})
	return &w.skips[len(w.skips)-1]
}

// recordUnreadableArchive records an archive that could not be opened, a tar
// whose first header could not be read, or a tar read failure a retry may
// clear. A read error a retry may clear is marked Transient so the result is
// not cached; a refused 7z dictionary, an encrypted 7z header and a 7z header
// over its limits get their own kinds; any other error is a corrupt archive.
func (w *walker) recordUnreadableArchive(err error) {
	if kind, ok := SevenZipSkipKind(err); ok {
		w.skipArchive(kind, w.lim.MaxTotalMemory)
		return
	}
	if IsTransientReadError(err) {
		w.skipArchive(SkipUnreadable, 0).Transient = true
		return
	}
	w.skipArchive(SkipCorrupt, 0)
}

// recordReadSkip records a member dropped because reading it failed; a read
// error a retry may clear is marked Transient so the result is not cached.
func (w *walker) recordReadSkip(name string, declared int64, err error) {
	w.skipMember(SkipUnreadable, name, declared, 0).Transient = IsTransientReadError(err)
}

// admitMember reports whether a member survives the name filter, the first and
// cheapest of the admission gates (name -> nameless -> size -> memory).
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
func (w *walker) admitMember(memberPath string) bool {
	if w.admit == nil {
		return true
	}
	subject := memberPath
	if w.baseName {
		subject = path.Base(memberPath)
	}
	w.scratch.Set(subject)
	return w.admit.MatchScratch(&w.scratch)
}

// gate runs an admitted candidate through the nameless, size and memory gates,
// in that order, and records the skip of a member it turns away. A member with
// an empty name is not scanned: a finding in it could not say where it is.
// size is the header-declared size; non-positive limits fail closed (a
// negative int64 would wrap huge as uint64).
func (w *walker) gate(name string, size uint64) bool {
	declared := int64(size)
	switch {
	case name == "":
		w.skipMember(SkipNameless, "", declared, 0)
	case w.lim.MaxMemberSize <= 0 || size > uint64(w.lim.MaxMemberSize):
		w.skipMember(SkipSize, name, declared, w.lim.MaxMemberSize)
	case w.used+declared > w.lim.MaxTotalMemory:
		w.skipMember(SkipMemory, name, declared, w.lim.MaxTotalMemory)
	default:
		return true
	}
	return false
}

// emit charges a member's content to the archive memory budget and hands it to
// yield.
func (w *walker) emit(name string, content []byte, extracted bool) {
	w.used += int64(len(content))
	if !w.yield(Member{Name: name, Content: content, Extracted: extracted, Skips: len(w.skips)}) {
		w.stop = true
	}
}

// tar opens a tar or tar.gz archive and walks its stream.
func (w *walker) tar(gz bool, names *structs.ArchiveNameCollector) {
	file, err := os.Open(w.archive.Path)
	if err != nil {
		what := "opening tar file"
		if gz {
			what = "opening tar.gz file"
		}
		w.openFailed(what, err)
		return
	}
	defer file.Close()
	var stream io.Reader = file
	if gz {
		gzipReader, err := gzip.NewReader(file)
		if err != nil {
			w.openFailed("creating gzip reader for", err)
			return
		}
		defer gzipReader.Close()
		tarGzStreamOpens.Add(1)
		w.counter = &countingReader{r: gzipReader, limit: walkByteBudget(w.lim.MaxTotalMemory)}
		stream = w.counter
		if names != nil && names.BeginFill() {
			w.names = names
		}
	}
	w.walkTar(tar.NewReader(stream))
}

// walkTar walks a tar stream, exactly once. Skipped members are discarded by
// the next tar.Next call (a Seek on plain tar files, bounded by the walk cap
// for tar.gz).
func (w *walker) walkTar(tarReader *tar.Reader) {
	// headerSeen: a later failure is mid-walk damage rather than an
	// unreadable archive.
	headerSeen := false
	for !w.stop {
		header, err := tarReader.Next()
		if err != nil {
			switch {
			case errors.Is(err, errWalkCapExceeded):
				w.skipArchive(SkipWalkCap, w.lim.MaxTotalMemory)
			case errors.Is(err, io.EOF):
				// The end of the archive alone finishes a claimed fill; every
				// other exit leaves a partial list, which stays unusable
				// precisely because it is never finished.
				if w.names != nil {
					w.names.Finish()
				}
			case !headerSeen || IsTransientReadError(err):
				w.recordUnreadableArchive(err)
			default:
				w.skipArchive(SkipDamaged, 0)
			}
			return
		}
		headerSeen = true

		// Stop before decompressing a member that would bust the walk cap anyway.
		// This stays FIRST: cap enforcement must not slide into the drains.
		// Subtraction, not addition: a PAX header size of MaxInt64 wraps the sum
		// negative and would slip past the stop.
		if w.counter != nil && header.Size > w.counter.limit-w.counter.count {
			w.skipArchive(SkipWalkCap, w.lim.MaxTotalMemory)
			return
		}

		// Every header, before any admission gate: the name checks see the
		// directories and the zero-size members too. The File is built as
		// ReadTarGzFileListWithDisplayName builds it, so the fused walk and the
		// standalone file list hand the name checks identical input - except for
		// ArchiveName, which is the archive's Name here and its DISPLAY name
		// there, and which dispatch rewrites on the collected members before
		// running any check over them.
		if w.names != nil {
			w.names.Note(structs.NewMember(structs.File{Path: w.archive.Path, Name: w.archive.Name}, header.Name, header.Size))
		}

		// Ack precedence: name filter (silent) -> nameless -> size -> memory.
		// Members the check excludes by name get no acknowledgements at all.
		if header.Typeflag == tar.TypeDir || header.Size <= 0 || !w.admitMember(header.Name) {
			continue
		}
		// Candidates count toward the member limit whether or not they end up
		// size- or memory-skipped; members already yielded stay scanned.
		w.candidates++
		if w.candidates > w.lim.MaxMemberCount {
			w.skipArchive(SkipMemberCount, int64(w.lim.MaxMemberCount))
			return
		}
		// Truncated members yield their truncated content (tar errors are
		// sticky, so the walk ends on the next Next call either way).
		if w.gate(header.Name, uint64(header.Size)) {
			w.read(header.Name, header.Size, tarReader)
		}
	}
}

// indexedFile is a member of a format with an index (zip, 7z).
type indexedFile interface {
	*zip.File | *sevenzip.File
	Open() (io.ReadCloser, error)
	FileInfo() fs.FileInfo
}

func zipMeta(f *zip.File) (string, uint64)           { return f.Name, f.UncompressedSize64 }
func sevenZipMeta(f *sevenzip.File) (string, uint64) { return f.Name, f.UncompressedSize }

// walkIndexed walks a zip or 7z index. It first counts unpack candidates over
// the index: field reads plus the name filter, zero decompression, early exit
// past the limit. Directory entries carry size 0 and are excluded by the size
// term (no FileInfo call - it allocates); a crafted entry that claims a size
// AND a trailing slash is excluded by the slash, so the count admits exactly
// what the walk's IsDir test admits.
func walkIndexed[F indexedFile](w *walker, files []F, meta func(F) (string, uint64)) {
	count := 0
	for _, f := range files {
		name, size := meta(f)
		if size == 0 || strings.HasSuffix(name, "/") || !w.admitMember(name) {
			continue
		}
		if count++; count > w.lim.MaxMemberCount {
			w.skipArchive(SkipMemberCount, int64(w.lim.MaxMemberCount))
			return
		}
	}
	for _, f := range files {
		if w.stop {
			return
		}
		// Ack precedence: name filter (silent) -> nameless -> size -> memory.
		// Members the check excludes by name get no acknowledgements at all.
		name, size := meta(f)
		if size == 0 || f.FileInfo().IsDir() || !w.admitMember(name) || !w.gate(name, size) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			w.warn("Cannot open archive member '%s' -> %v", name, err)
			if k, ok := SevenZipSkipKind(err); ok {
				w.skipMember(k, name, int64(size), w.lim.MaxTotalMemory)
			} else {
				w.recordReadSkip(name, int64(size), err)
			}
			continue
		}
		w.read(name, int64(size), rc)
		rc.Close()
	}
}

// passes7zDeclaredSizeGate bounds solid-folder transit decompression: in 7z,
// skipped members still cost transit CPU for later members in the same folder,
// so the summed declared sizes are the honest bound on decompression work.
// O(entries) field reads, zero decompression; the running sum rejects early
// and saturates so crafted huge headers cannot wrap it.
func passes7zDeclaredSizeGate(files []*sevenzip.File, maxTotalMemory int64) bool {
	limit := uint64(DeclaredSizeBudgetMultiple) * uint64(maxTotalMemory)
	var sum uint64
	for _, f := range files {
		s := f.UncompressedSize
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

// read runs one gated member through the shared classify -> read ->
// ack-or-yield tail. Non-text members are skipped silently; read errors and
// overruns get an ack. OOXML and PDF members route by extension BEFORE the
// sniff (they classify as binary).
func (w *walker) read(name string, declared int64, r io.Reader) {
	if kind := OOXMLKind(name); kind != "" {
		w.readOOXML(name, declared, r, kind)
		return
	}
	if strings.EqualFold(filepath.Ext(name), ".pdf") {
		w.readPDF(name, declared, r, nil, true)
		return
	}
	isText, content, overrun, err := w.sniffThenRead(r, declared)
	if err != nil {
		w.recordReadSkip(name, declared, err)
		return
	}
	if !isText {
		// Content-routed PDF: a genuine PDF whose name lacks the .pdf
		// extension (stripped, or "report.pdf " with a trailing space that
		// extractors normalize away) classifies as binary and would be
		// dropped silently - the extension is the attacker's to choose.
		// The sniff bytes are reused, so this costs nothing extra; members
		// that then fail to parse stay silent exactly like binaries today.
		if prefix := w.sniff[:w.sniffLen]; bytes.Contains(prefix, PDFMagic) {
			w.readPDF(name, declared, r, prefix, false)
		}
		return
	}
	if overrun {
		w.skipMember(SkipOverrun, name, declared, 0)
		return
	}
	w.emit(name, content, false)
}

// readDeclaredMember reads up to declared bytes, optionally after a prefix
// already consumed from r, and returns what actually arrived. A member that
// delivers LESS than its header declares is common in 7z and is also a
// scan-evasion vector in zip (a one-byte over-declaration would otherwise
// make the member vanish silently while extractors still hand the recipient
// the complete file), so short delivery yields the partial content instead
// of discarding it - the same stance sniffThenRead takes for text members.
// err is non-nil only for a hard read error. A member read in full is probed
// one byte past declared, as sniffThenRead does: for zip, only a read that
// reaches EOF runs the CRC check, so a corrupt member fails here like a text one.
func readDeclaredMember(r io.Reader, declared int64, prefix []byte) ([]byte, error) {
	data := make([]byte, declared)
	copy(data, prefix)
	if int64(len(prefix)) < declared {
		n, err := io.ReadFull(r, data[len(prefix):])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return data[:len(prefix)+n], nil
		}
		if err != nil {
			return nil, err
		}
	}
	var probe [1]byte
	if _, err := r.Read(probe[:]); err != nil && err != io.EOF {
		return nil, err
	}
	return data, nil
}

// readOOXML extracts the text of an xlsx/docx archive member and yields it as
// ONE concatenated block (per-sheet indexing is lost for members - documented
// trade-off). Extracted text is what gets charged to the archive memory
// budget; the extraction cap is the remaining budget, so shared-string
// amplification cannot blow past it. The container's declared inner size (for
// a docx, of the parts it reads) plus a floor per inner entry is charged to a
// separate per-archive OOXML budget, text or not.
func (w *walker) readOOXML(name string, declared int64, r io.Reader, kind string) {
	// Text-less members never reach yield, so a cancelled caller is only seen
	// here: end the walk silently, as the PDF path does.
	if w.ctx.Err() != nil {
		w.stop = true
		return
	}
	data, err := readDeclaredMember(r, declared, nil)
	if err != nil {
		w.recordReadSkip(name, declared, err)
		return
	}
	declared = int64(len(data)) // header may have over-declared; use what arrived

	limits := ArchiveLimits{
		MaxMemberSize:  min(w.lim.MaxMemberSize, w.lim.MaxTotalMemory-w.used),
		MaxTotalMemory: w.lim.MaxTotalMemory,
	}
	var content [][]byte
	var truncated, incomplete bool
	zr, err := ooxmlZipReader(bytes.NewReader(data), declared, limits)
	if err == nil {
		declaredPart := declaredTotal(zr)
		if kind != "xlsx" {
			declaredPart = docxDeclaredTotal(zr) // the parts the docx reader decompresses
		}
		charge := declaredPart + int64(len(zr.File))*ooxmlEntryCharge
		// Sticky: once acknowledged, no later OOXML member is parsed. The
		// charged total never exceeds the budget, so the subtraction cannot wrap.
		if w.ooxmlAck || charge > walkByteBudget(w.lim.MaxTotalMemory)-w.ooxmlCharged {
			if !w.ooxmlAck {
				w.ooxmlAck = true
				w.skipArchive(SkipOOXMLBudget, w.lim.MaxTotalMemory)
			}
			return
		}
		w.ooxmlCharged += charge
		if kind == "xlsx" {
			content, truncated, incomplete, err = readXLSXZip(zr, limits)
		} else {
			content, truncated, incomplete, err = readDOCXZip(zr, limits)
		}
	}
	if errors.Is(err, ErrOOXMLNotZip) {
		// Misnamed member: classify the raw bytes like the sniff path would.
		n := min(len(data), len(w.sniff))
		if n == 0 || !strings.HasPrefix(http.DetectContentType(data[:n]), "text/") {
			return
		}
		w.emit(name, data, false)
		return
	}
	if errors.Is(err, ErrOOXMLDeclaredSize) {
		w.skipMember(SkipOOXMLDeclared, name, declared, limits.MaxMemberSize).Limit2 = limits.MaxTotalMemory
		return
	}
	if err != nil {
		w.warn("Cannot parse %s member '%s' -> %v", kind, name, err)
		w.skipMember(SkipOOXMLUnparsable, name, declared, 0)
		return
	}

	if incomplete {
		incomplete := SkipWorkbookIncomplete
		if kind != "xlsx" {
			incomplete = SkipDocumentIncomplete
		}
		w.skipMember(incomplete, name, declared, 0)
	}
	text := bytes.Join(content, []byte("\n"))
	if len(text) == 0 {
		return
	}
	if truncated {
		w.skipMember(SkipTextTruncated, name, declared, limits.MaxMemberSize)
	}
	w.emit(name, text, true)
}

// readPDF extracts the text of a PDF archive member and yields it as ONE
// concatenated block (page attribution is lost for members - same documented
// trade-off as OOXML sheet indexing). The magic is sniffed from a small prefix
// BEFORE committing to the full member read, so a binary member merely named
// .pdf costs at most PDFMagicWindow decompressed bytes, like the generic sniff
// path. Extracted text is charged to the archive budget and the extraction cap
// is the remaining budget; a per-archive wall-clock budget (MaxArchivePDFTime)
// bounds crafted many-PDF archives.
//
// consumed carries bytes already read from r (the caller's sniff). byName is
// true when the .pdf extension routed the member here: content-routed members
// that turn out not to parse stay silent, exactly like the binary members
// they would otherwise have been.
func (w *walker) readPDF(name string, declared int64, r io.Reader, consumed []byte, byName bool) {
	if w.lim.MaxPDFPages <= 0 || w.lim.MaxPDFFileSize <= 0 {
		return // fail closed, silently: a walk without PDF limits
	}
	// Declared size is known from the header, so an over-limit PDF member is
	// turned away before any of it is decompressed.
	if declared > w.lim.MaxPDFFileSize {
		if byName {
			w.skipMember(SkipPDFTooLarge, name, declared, w.lim.MaxPDFFileSize)
		}
		return
	}

	prefix := make([]byte, min(declared, PDFMagicWindow))
	copy(prefix, consumed)
	if int64(len(consumed)) < int64(len(prefix)) {
		pn, err := io.ReadFull(r, prefix[len(consumed):])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			w.recordReadSkip(name, declared, err)
			return
		}
		// Short delivery still gets scanned (see readDeclaredMember).
		prefix = prefix[:len(consumed)+pn]
	}
	// nil means the read failed; the skip is already recorded.
	readRest := func() []byte {
		data, err := readDeclaredMember(r, declared, prefix)
		if err != nil {
			w.recordReadSkip(name, declared, err)
			return nil
		}
		return data
	}

	if !bytes.Contains(prefix, PDFMagic) {
		// Misnamed member: classify the prefix like the sniff path would.
		n := min(len(prefix), len(w.sniff))
		if n == 0 || !strings.HasPrefix(http.DetectContentType(prefix[:n]), "text/") {
			return // binary: bail without decompressing the rest
		}
		if data := readRest(); data != nil {
			w.emit(name, data, false)
		}
		return
	}

	// Genuine PDF: the wall-clock budget only gates extraction, never the
	// misnamed-text fallback above. One archive-level ack, then silence.
	remainingBudget := MaxArchivePDFTime - w.pdfTime
	if remainingBudget <= 0 {
		if !w.pdfAck {
			w.pdfAck = true
			w.skipArchive(SkipPDFTime, 0)
		}
		return
	}

	// A caller that has given up must not pay for the rest of this member, nor
	// for the PDF members behind it: the walk ends here, silently - an ack
	// would blame a readable document for the cancellation.
	if w.ctx.Err() != nil {
		w.stop = true
		return
	}

	data := readRest()
	if data == nil {
		return
	}
	limits := PDFLimits{
		MaxFileBytes: w.lim.MaxPDFFileSize,
		MaxPages:     w.lim.MaxPDFPages,
		MaxTextBytes: min(w.lim.MaxMemberSize, w.lim.MaxTotalMemory-w.used),
		// Clamped to what is left, so MaxArchivePDFTime is a real ceiling
		// rather than a floor the last member can overshoot by a full
		// DefaultPDFTimeout.
		Timeout: min(DefaultPDFTimeout, remainingBudget),
	}
	// Charge extraction only: pool queue time belongs to whoever held the
	// worker, and charging it here would let a busy pool silently consume
	// this archive's scan budget. A crash retry's worker wait is the one
	// exception, bounded like a timed-out document: its timeout plus the grace.
	pageBlocks, truncated, extractTime, err := readPDF(w.ctx, w.logger, data, limits)
	w.pdfTime += extractTime

	switch {
	case errors.Is(err, ErrPDFPassword):
		w.skipMember(SkipPDFPassword, name, declared, 0)
		return
	case errors.Is(err, ErrPDFTimeout):
		w.skipMember(SkipPDFTimeout, name, declared, 0)
		return
	case errors.Is(err, ErrPDFWorkerCrashed):
		w.skipMember(SkipPDFCrashed, name, declared, 0)
		return
	case errors.Is(err, ErrPDFTooLarge):
		w.skipMember(SkipPDFTooLarge, name, declared, w.lim.MaxPDFFileSize)
		return
	case errors.Is(err, ErrPDFTooManyPages):
		w.skipMember(SkipPDFPages, name, declared, int64(w.lim.MaxPDFPages))
		return
	case errors.Is(err, ErrPDFRuntime):
		// One honest archive-level cause beats one bogus per-member parse
		// failure for every PDF in the archive.
		if !w.pdfAck {
			w.pdfAck = true
			w.skipArchive(SkipPDFEngine, 0).Transient = true
		}
		return
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		// The scan was abandoned, not the member: silent, because an ack
		// would blame a readable document for the caller giving up.
		return
	case err != nil:
		if !byName {
			return // content-routed non-PDF: silent, like any binary member
		}
		w.warn("Cannot parse PDF member '%s' -> %v", name, err)
		w.skipMember(SkipPDFUnparsable, name, declared, 0)
		return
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
		w.skipMember(SkipPDFNoText, name, declared, 0)
		return
	}
	if truncated {
		w.skipMember(SkipPDFTruncated, name, declared, int64(limits.MaxPages)).Limit2 = limits.MaxTextBytes
	}
	w.emit(name, text, true)
}

// sniffThenRead classifies rc from its first 512 bytes and reads the rest only
// for text members, so non-text members cost at most 512 decompressed bytes.
// declared is the header-declared size, already validated against MaxSize and
// the memory budget; both archive libraries cap reads at it, so the content is
// preallocated exactly. overrun means the stream outgrew declared (defense in
// depth against library bugs).
func (w *walker) sniffThenRead(rc io.Reader, declared int64) (isText bool, content []byte, overrun bool, err error) {
	n, err := io.ReadFull(rc, w.sniff[:])
	w.sniffLen = n
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return false, nil, false, err
	}
	if n == 0 || !strings.HasPrefix(http.DetectContentType(w.sniff[:n]), "text/") {
		return false, nil, false, nil
	}
	if int64(n) > declared {
		return true, nil, true, nil
	}

	content = make([]byte, declared)
	copy(content, w.sniff[:n])
	if int64(n) < declared {
		m, err := io.ReadFull(rc, content[n:])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			// Stream ended early (7z members may be shorter than declared).
			// A much-shorter member would pin the declared-size backing array
			// for as long as the caller keeps it: copy the small actual
			// content out and release the big allocation (also makes
			// len == cap, so the memory charge is honest).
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
