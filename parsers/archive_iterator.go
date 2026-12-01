package parsers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/bodgit/sevenzip"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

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

var errUnpackLimit = errors.New("archive unpack limit exceeded")

// unpackCount is the data unpacked from one archive, counted against
// config.Limits.MaxUnpackedSize: the bomb protection of one archive. A
// non-positive limit admits nothing.
type unpackCount struct {
	used, limit int64
}

// fits reports whether n more bytes stay within the limit. Subtraction, not
// addition: a crafted size near the top of the range would wrap the sum.
func (c *unpackCount) fits(n uint64) bool {
	return c.used <= c.limit && n <= uint64(c.limit-c.used)
}

// headerSlack is how far the count may pass the limit inside one tar.Next
// before the gzip stream fails: Next reads every PAX and GNU long-name header
// before the member it belongs to without returning (Go caps each at 1 MiB),
// so the walk's own check comes after them. Honest headers stay far below it;
// a run of them is stopped within it.
const headerSlack = 4 << 20

// countingReader counts the bytes it hands on toward an unpackCount, less what
// a countingReader beneath it counted during the same read, so a byte counts
// once: a tar.gz member read counts only what the tar layer adds to the gzip
// stream, the zeros of a sparse member's holes. It fails before a read once
// the count has passed the limit by more than slack; got is what it handed on.
type countingReader struct {
	r     io.Reader
	count *unpackCount
	slack int64
	got   int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.count.used-c.count.limit > c.slack {
		return 0, errUnpackLimit
	}
	before := c.count.used
	n, err := c.r.Read(p)
	c.got += int64(n)
	if extra := int64(n) - (c.count.used - before); extra > 0 {
		c.count.used += extra
	}
	return n, err
}

// addSat is a + b, saturating at the top of the range instead of wrapping.
func addSat(a, b uint64) uint64 {
	if sum := a + b; sum >= a {
		return sum
	}
	return math.MaxUint64
}

// WalkRequest says what one archive walk delivers, and to whom: the bounds it
// reads under, the members it hands over, and the name list it fills.
type WalkRequest struct {
	Limits config.Limits

	// Admit decides which members are admitted for content scanning; nil is
	// the single form of "unfiltered", and a selector holding no pattern is
	// normalized to it, so the member loop never asks a filter that cannot
	// reject anything. Compile it once and share it - it is stateless, and the
	// per-member scratch lives on the walk.
	Admit *config.Selector

	// Names is the collector dispatch hands over, so the member names this
	// walk already sees do not have to be decompressed a second time for the
	// name checks. Only the tar.gz walk fills it; nil - the hot path -
	// collects nothing.
	Names *model.ArchiveNameCollector

	// Junk reports whether a folder, named by its member path up to and
	// including its separator ("proj/venv/"), is junk: the members below it
	// are not read and do not count for the member limit (junkFolders). A
	// tar.gz still decompresses them on the way, and a 7z decodes them on the
	// way to a later member of their folder: that counts toward
	// MaxUnpackedSize. The name collector notes the folder once instead, as
	// ReadArchiveFileList lists it; once the collector has dropped names,
	// nothing more is left out, since a folder it did not keep is not
	// reported. nil leaves every member in. It must be safe for concurrent
	// use.
	Junk func(folder string) bool

	// Pool is the run's RAM pool: a member's worst-case memory is reserved
	// before it is read and released once yield returns. nil grants everything.
	Pool *MemoryPool
}

// WalkArchive hands the scannable members of one archive to yield, once each
// and in archive order, as req asks, and returns what it could not
// content-scan in full: members it skipped or read only in part, and why the
// archive as a whole stopped. yield returning false ends the walk.
//
// ctx must be non-nil: it bounds PDF member extraction and, once cancelled,
// ends the walk before the next PDF or OOXML member is extracted, while the
// member walk at large is the caller's to stop. The walk's diagnostics go to
// logger.
func WalkArchive(ctx context.Context, logger *model.Logger, archive model.File, req WalkRequest, yield func(Member) bool) []Skip {
	w := newWalker(ctx, logger, archive, req)
	w.walk(req.Names, yield)
	return w.skips
}

// walker is one walk over one archive, on one goroutine.
type walker struct {
	ctx     context.Context
	logger  *model.Logger // the run's diagnostics
	archive model.File    // as collected; the walk's diagnostics name it
	lim     config.Limits
	yield   func(Member) bool
	stop    bool // yield returned false, a cancelled ctx was seen, or unpacked is spent

	// admit is the member filter, nil for none. scratch carries one member
	// name through it and is NOT shareable, so it lives here. baseName selects
	// the base-name subject, read once instead of per member - forward support
	// for rule-derived selectors, which no production caller builds yet:
	// every filter reaching this walk today declares subject "path".
	admit    *config.Selector
	scratch  config.Scratch
	baseName bool

	junk *junkFolders // nil for no junk test

	pool *MemoryPool // the run's RAM pool; nil grants everything
	held Reservation // the member being read; released at the end of read

	candidates int // tar family: unpack candidates (regular, size > 0, admitted) so far

	// unpacked counts what the walk unpacks: the bytes each opened member
	// hands on (a sparse member's holes included); for a tar.gz also every
	// byte out of the gzip stream, skipped bodies included; for a 7z also
	// what opening a member decodes before it in its folder; the inner parts
	// of each xlsx/docx member parsed; and the text extracted from xlsx,
	// docx and PDF members.
	unpacked unpackCount

	// PDF members: the per-archive wall-clock budget spent so far, which
	// bounds crafted many-PDF archives (the per-member timeout alone would
	// amplify to hours), and whether its one archive-level ack is out.
	pdfTime time.Duration
	pdfAck  bool

	counter *countingReader             // tar.gz: counts the gzip stream into unpacked; nil otherwise
	member  countingReader              // the member being read, reused: one per walk, not per member
	names   *model.ArchiveNameCollector // a claimed fill, open until the end of the archive; nil otherwise
	skips   []Skip

	// sniff is per-member scratch for content-type detection; sniffLen is how
	// much of it the last sniff filled, so those bytes are reused instead of
	// re-read.
	sniff    [512]byte
	sniffLen int
}

func newWalker(ctx context.Context, logger *model.Logger, archive model.File, req WalkRequest) *walker {
	admit := req.Admit
	if admit != nil && admit.Unfiltered() {
		admit = nil
	}
	return &walker{ctx: ctx, logger: logger, archive: archive, lim: req.Limits, admit: admit,
		baseName: admit != nil && admit.Subject() == config.SubjectName,
		unpacked: unpackCount{limit: req.Limits.MaxUnpackedSize}, junk: newJunkFolders(req.Junk), pool: req.Pool}
}

func (w *walker) walk(names *model.ArchiveNameCollector, yield func(Member) bool) {
	w.yield = yield
	switch kind := archiveKindOf(w.archive.Name); kind {
	case archiveZip:
		r, err := zip.OpenReader(w.archive.Path)
		if err != nil {
			w.openFailed("opening zip file", err)
			return
		}
		defer r.Close()
		walkIndexed(w, r.File, zipMeta, nil)
	case archive7z:
		r, err := open7z(w.archive.Path)
		if err != nil {
			w.openFailed("opening 7z file", err)
			return
		}
		defer r.Close()
		walkIndexed(w, r.File, sevenZipMeta, func(f *sevenzip.File) int { return f.Stream })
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

// unpack counts n bytes of unpacked data. When they would pass
// lim.MaxUnpackedSize it records the archive's one note instead and ends the
// walk; what was scanned before stays.
func (w *walker) unpack(n uint64) bool {
	if !w.unpacked.fits(n) {
		w.stopUnpacking()
		return false
	}
	w.unpacked.used += int64(n)
	return true
}

// room is errUnpackLimit when n more bytes of a member would pass
// lim.MaxUnpackedSize: a member read whole is turned away before it is read.
func (w *walker) room(n int64) error {
	if !w.unpacked.fits(uint64(max(n, 0))) {
		return errUnpackLimit
	}
	return nil
}

// stopUnpacking records that the archive passed lim.MaxUnpackedSize and ends
// the walk.
func (w *walker) stopUnpacking() {
	w.skipArchive(SkipUnpackLimit, w.unpacked.limit)
	w.stop = true
}

// skipMember records that one member was not content-scanned in full; the
// caller sets any further field on the Skip it returns.
func (w *walker) skipMember(kind SkipKind, name string, size, limit int64) *Skip {
	w.skips = append(w.skips, Skip{Kind: kind, Level: SkipMember, Member: name, Size: size, Limit: limit})
	return &w.skips[len(w.skips)-1]
}

// errNotHeld: the member got no reservation; hold has recorded why (or the
// walk was cancelled), so the caller records nothing.
var errNotHeld = errors.New("archive member not held in the memory pool")

// hold reserves n bytes of the pool for member name before it is read. A
// member that could never fit is skipped (SkipPool); a cancelled walk stops.
func (w *walker) hold(name string, declared, n int64) bool {
	r, skips, ok := ReserveFile(w.ctx, w.pool, n)
	switch {
	case ok:
		w.held = r
	case len(skips) > 0:
		w.addMemberSkip(skips[0], name, declared)
	default:
		w.stop = true
	}
	return ok
}

// release gives back the reservation of the member just read.
func (w *walker) release() {
	w.held.Release()
	w.held = Reservation{}
}

// addMemberSkip records s, as the extraction shared with top-level files
// returned it, for one member.
func (w *walker) addMemberSkip(s Skip, name string, size int64) {
	s.Level, s.Member, s.Size = SkipMember, name, size
	w.skips = append(w.skips, s)
}

// recordUnreadableArchive records an archive that could not be opened, a tar
// whose first header could not be read, or a tar read failure a retry may
// clear. A read error a retry may clear is marked Transient so the result is
// not cached; any other error is a corrupt archive.
func (w *walker) recordUnreadableArchive(err error) {
	if IsTransientReadError(err) {
		w.skipArchive(SkipUnreadable, 0).Transient = true
		return
	}
	w.skipArchive(SkipCorrupt, 0)
}

// recordReadSkip records a member dropped because reading it failed; a read
// error a retry may clear is marked Transient so the result is not cached.
// A member that would pass the unpack limit stops the archive instead.
func (w *walker) recordReadSkip(name string, declared int64, err error) {
	if errors.Is(err, errUnpackLimit) {
		w.stopUnpacking()
		return
	}
	w.skipMember(SkipUnreadable, name, declared, 0).Transient = IsTransientReadError(err)
}

// admitMember reports whether a member survives the name filter, the first and
// cheapest of the admission gates (name -> nameless -> size).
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

// gate runs an admitted candidate through the nameless and size gates, in
// that order, and records the skip of a member it turns away. A member with
// an empty name is not scanned: a finding in it could not say where it is.
// size is the header-declared size; non-positive limits fail closed (a
// negative int64 would wrap huge as uint64).
func (w *walker) gate(name string, size uint64) bool {
	declared := int64(size)
	switch {
	case name == "":
		w.skipMember(SkipNameless, "", declared, 0)
	case w.lim.MaxArchiveFileSize <= 0 || size > uint64(w.lim.MaxArchiveFileSize):
		w.skipMember(SkipSize, name, declared, w.lim.MaxArchiveFileSize)
	default:
		return true
	}
	return false
}

// memberReader is r counted into unpacked, without slack: the reader one
// member is read through.
func (w *walker) memberReader(r io.Reader) *countingReader {
	w.member = countingReader{r: r, count: &w.unpacked}
	return &w.member
}

// emit hands a member's content to yield. Extracted text counts toward
// lim.MaxUnpackedSize: a small container can expand to much more text.
func (w *walker) emit(name string, content []byte, extracted bool) {
	if extracted && !w.unpack(uint64(len(content))) {
		return
	}
	if !w.yield(Member{Name: name, Content: content, Extracted: extracted, Skips: len(w.skips)}) {
		w.stop = true
	}
}

// tar opens a tar or tar.gz archive and walks its stream.
func (w *walker) tar(gz bool, names *model.ArchiveNameCollector) {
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
		w.counter = &countingReader{r: gzipReader, count: &w.unpacked, slack: headerSlack}
		stream = w.counter
		if names != nil && names.BeginFill() {
			w.names = names
		}
	}
	w.walkTar(tar.NewReader(stream))
}

// walkTar walks a tar stream, exactly once. Skipped members are discarded by
// the next tar.Next call (a Seek on plain tar files, counted against
// MaxUnpackedSize for tar.gz).
func (w *walker) walkTar(tarReader *tar.Reader) {
	// headerSeen: a later failure is mid-walk damage rather than an
	// unreadable archive.
	headerSeen := false
	for !w.stop {
		header, err := tarReader.Next()
		if err != nil {
			switch {
			case errors.Is(err, errUnpackLimit):
				w.stopUnpacking()
			case errors.Is(err, io.EOF):
				// The end of the archive alone finishes a claimed fill; every
				// other exit leaves a partial list, never finished, which
				// dispatch checks with a note that the rest were not.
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

		// Every header but the junk, before any admission gate: the name
		// checks see the directories and the zero-size members too. The names
		// are noted as listMember lists them, so the fused walk and the
		// standalone file list hand the name checks identical input - except for
		// ArchiveName, which is the archive's Name here and its DISPLAY name
		// there, and which dispatch rewrites on the collected members before
		// running any check over them.
		name := folderEntry(header.Name, header.Typeflag == tar.TypeDir)
		junk, folder := w.junk.visit(name)
		if w.names != nil {
			container := model.File{Path: w.archive.Path, Name: w.archive.Name}
			if folder != "" {
				w.names.Note(model.NewMember(container, folder, 0))
			}
			if !junk {
				w.names.Note(model.NewMember(container, name, header.Size))
			}
			if w.names.Truncated() {
				w.junk, junk = nil, false // see WalkRequest.Junk
			}
		}

		// tar.gz: stop before decompressing a member that would pass
		// MaxUnpackedSize anyway - its name, read with its header, is noted
		// above. This stays ahead of every gate: the count covers the drains
		// too. Headers and padding count but stop a walk only past
		// headerSlack, so the end of an archive that fits never does. A
		// header-only entry may carry a negative size: it unpacks nothing.
		if w.counter != nil && w.room(header.Size) != nil {
			w.stopUnpacking()
			return
		}

		// Ack precedence: junk, name filter (both silent) -> nameless -> size
		// -> unpack limit. Members the check excludes by name get no
		// acknowledgements at all.
		if junk || header.Typeflag == tar.TypeDir || header.Size <= 0 || !w.admitMember(header.Name) {
			continue
		}
		// Candidates count toward the member limit whether or not they end up
		// size-skipped; members already yielded stay scanned.
		w.candidates++
		if w.candidates > w.lim.MaxArchiveMemberCount {
			w.skipArchive(SkipMemberCount, int64(w.lim.MaxArchiveMemberCount))
			return
		}
		// Truncated members yield their truncated content (tar errors are
		// sticky, so the walk ends on the next Next call either way). Plain
		// tar seeks over the members it does not read, so only what is read
		// counts.
		if w.gate(header.Name, uint64(header.Size)) {
			w.read(header.Name, header.Size, w.memberReader(tarReader))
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
//
// An opened member counts the bytes it hands on. folderOf (7z) names the
// folder a member is decoded in: opening a member first decodes what lies
// before it in its folder - the members passed over and the unread rest of
// the last one opened there - and that counts too, when it is opened.
func walkIndexed[F indexedFile](w *walker, files []F, meta func(F) (string, uint64), folderOf func(F) int) {
	count := 0
	for _, f := range files {
		name, size := meta(f)
		if junk, _ := w.junk.visit(name); junk || size == 0 || strings.HasSuffix(name, "/") || !w.admitMember(name) {
			continue
		}
		if count++; count > w.lim.MaxArchiveMemberCount {
			w.skipArchive(SkipMemberCount, int64(w.lim.MaxArchiveMemberCount))
			return
		}
	}
	var passed map[int]uint64 // 7z: per folder, declared bytes not yet counted
	if folderOf != nil {
		passed = map[int]uint64{}
	}
	for _, f := range files {
		if w.stop {
			return
		}
		// Ack precedence: junk, name filter (both silent) -> nameless -> size
		// -> unpack limit. Members the check excludes by name get no
		// acknowledgements at all. A 7z still decodes a junk member on the
		// way to the next one opened in its folder: it counts as passed.
		name, size := meta(f)
		if size == 0 {
			continue
		}
		folder := 0
		if folderOf != nil {
			folder = folderOf(f)
			passed[folder] = addSat(passed[folder], size)
		}
		if junk, _ := w.junk.visit(name); junk || f.FileInfo().IsDir() || !w.admitMember(name) || !w.gate(name, size) {
			continue
		}
		if folderOf != nil {
			n := passed[folder] - size // the member itself counts as it is read
			passed[folder] = 0
			if !w.unpack(n) {
				return
			}
		}
		rc, err := f.Open()
		if err != nil {
			w.warn("Cannot open archive member '%s' -> %v", name, err)
			w.recordReadSkip(name, int64(size), err)
			continue
		}
		w.read(name, int64(size), w.memberReader(rc))
		rc.Close()
		if folderOf != nil {
			passed[folder] = size - min(size, uint64(w.member.got)) // decoded when the next member of the folder opens
		}
	}
}

// read runs one gated member through the shared classify -> read ->
// ack-or-yield tail. Non-text members are skipped silently; read errors and
// overruns get an ack. OOXML and PDF members route by extension BEFORE the
// sniff (they classify as binary).
func (w *walker) read(name string, declared int64, r io.Reader) {
	defer w.release()
	if kind := ooxmlKind(name); kind != "" {
		w.readOOXML(name, declared, r, kind)
		return
	}
	if strings.EqualFold(filepath.Ext(name), ".pdf") {
		w.readPDF(name, declared, r, nil, true)
		return
	}
	isText, content, overrun, err := w.sniffThenRead(r, name, declared)
	if err != nil {
		if err != errNotHeld {
			w.recordReadSkip(name, declared, err)
		}
		return
	}
	if !isText {
		// Content-routed PDF: a genuine PDF whose name lacks the .pdf
		// extension (stripped, or "report.pdf " with a trailing space that
		// extractors normalize away) classifies as binary and would be
		// skipped as binary - the extension is the attacker's to choose.
		// The sniff bytes are reused, so this costs nothing extra; members
		// that then fail to parse are skipped as binary like any other.
		if prefix := w.sniff[:w.sniffLen]; bytes.Contains(prefix, pdfMagic) {
			w.readPDF(name, declared, r, prefix, false)
			return
		}
		w.skipMember(SkipBinary, name, declared, 0)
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
// trade-off). The extracted text is capped at MaxArchiveFileSize, so
// shared-string amplification cannot blow past it. The container's declared
// inner size (for a docx, of the parts it reads) counts toward
// MaxUnpackedSize, text or not.
func (w *walker) readOOXML(name string, declared int64, r io.Reader, kind string) {
	// Text-less members never reach yield, so a cancelled caller is only seen
	// here: end the walk silently, as the PDF path does.
	if w.ctx.Err() != nil {
		w.stop = true
		return
	}
	if err := w.room(declared); err != nil {
		w.recordReadSkip(name, declared, err)
		return
	}
	// Its inner size is unknown until it is read: the container budget covers
	// the extraction, 4x a misnamed text member held whole.
	if !w.hold(name, declared, max(declared+w.lim.ContainerBudget(), 4*declared)) {
		return
	}
	data, err := readDeclaredMember(r, declared, nil)
	if err != nil {
		w.recordReadSkip(name, declared, err)
		return
	}
	declared = int64(len(data)) // header may have over-declared; use what arrived

	limits := ooxmlLimits{
		MaxPartBytes:  w.lim.MaxArchiveFileSize,
		MaxTotalBytes: ooxmlMaxDeclared,
	}
	var content [][]byte
	var truncated, incomplete bool
	zr, err := ooxmlZipReader(bytes.NewReader(data), declared, limits)
	if err == nil {
		declaredPart := declaredTotal(zr)
		if kind != "xlsx" {
			declaredPart = docxDeclaredTotal(zr) // the parts the docx reader decompresses
		}
		if !w.unpack(uint64(declaredPart)) {
			return
		}
		content, truncated, incomplete, err = readOOXMLZip(zr, limits, kind)
	}
	if errors.Is(err, errOOXMLNotZip) {
		// Misnamed member: its first bytes decide by the text rule, as for any
		// member whose name is no text one. A PDF named as OOXML is no text
		// either, however printable its start: it is skipped as binary.
		if sample := data[:min(len(data), len(w.sniff))]; isPDFSample(sample) || !isTextSample(sample) {
			w.skipMember(SkipBinary, name, declared, 0)
			return
		}
		w.emit(name, data, false)
		return
	}
	if err != nil {
		s := ooxmlSkip(err, limits)
		if s.Kind != SkipOOXMLDeclared {
			w.warn("Cannot parse %s member '%s' -> %v", kind, name, err)
		}
		w.addMemberSkip(s, name, declared)
		return
	}

	if incomplete {
		w.skipMember(incompleteSkip(kind), name, declared, 0)
	}
	text := bytes.Join(content, []byte("\n"))
	if len(text) == 0 {
		return
	}
	if truncated {
		w.skipMember(SkipTextTruncated, name, declared, limits.MaxPartBytes)
	}
	w.emit(name, text, true)
}

// readPDF extracts the text of a PDF archive member and yields it as ONE
// concatenated block, as a top-level PDF is scanned: no page is cited. The
// magic is sniffed from a small prefix BEFORE committing to the full member
// read, so a binary member merely named .pdf costs at most pdfMagicWindow
// decompressed bytes, like the generic sniff path. Extracted text is capped
// at MaxArchiveFileSize; a per-archive wall-clock budget (MaxArchivePDFTime)
// bounds crafted many-PDF archives.
//
// consumed carries bytes already read from r (the caller's sniff). byName is
// true when the .pdf extension routed the member here: content-routed members
// that turn out too large or not to parse are skipped as binary, exactly like
// the binary members they would otherwise have been.
func (w *walker) readPDF(name string, declared int64, r io.Reader, consumed []byte, byName bool) {
	if w.lim.MaxPDFPages <= 0 || w.lim.MaxPDFFileSize <= 0 {
		return // fail closed, silently: a walk without PDF limits
	}
	// Declared size is known from the header, so an over-limit PDF member is
	// turned away before any of it is decompressed.
	if declared > w.lim.MaxPDFFileSize {
		if byName {
			w.skipMember(SkipPDFTooLarge, name, declared, w.lim.MaxPDFFileSize)
		} else {
			w.skipMember(SkipBinary, name, declared, 0)
		}
		return
	}

	prefix := make([]byte, min(declared, pdfMagicWindow))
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
		if err := w.room(declared - int64(len(prefix))); err != nil {
			w.recordReadSkip(name, declared, err)
			return nil
		}
		data, err := readDeclaredMember(r, declared, prefix)
		if err != nil {
			w.recordReadSkip(name, declared, err)
			return nil
		}
		return data
	}

	if !bytes.Contains(prefix, pdfMagic) {
		// Misnamed member without the PDF magic: its first bytes decide by the
		// text rule, as for any member whose name is no text one.
		if !isTextSample(prefix[:min(len(prefix), len(w.sniff))]) {
			w.skipMember(SkipBinary, name, declared, 0) // without decompressing the rest
			return
		}
		if !w.hold(name, declared, 4*declared) {
			return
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

	if !w.hold(name, declared, w.lim.PDFNeed(declared)) {
		return
	}
	data := readRest()
	if data == nil {
		return
	}
	limits := pdfLimits{
		MaxFileBytes: w.lim.MaxPDFFileSize,
		MaxPages:     w.lim.MaxPDFPages,
		MaxTextBytes: w.lim.MaxArchiveFileSize,
		// Clamped to what is left, so MaxArchivePDFTime is a real ceiling
		// rather than a floor the last member can overshoot by a full
		// defaultPDFTimeout.
		Timeout: min(defaultPDFTimeout, remainingBudget),
	}
	// Charge extraction only: pool queue time belongs to whoever held the
	// worker, and charging it here would let a busy pool silently consume
	// this archive's scan budget. A crash retry's worker wait is the one
	// exception, bounded like a timed-out document: its timeout plus the grace.
	pageBlocks, truncated, extractTime, err := readPDFTimed(w.ctx, w.logger, data, limits)
	w.pdfTime += extractTime

	if err != nil {
		s, ok := pdfSkip(err, limits)
		switch {
		case !ok:
			// The scan was abandoned, not the member: silent, because an ack
			// would blame a readable document for the caller giving up.
			return
		case s.Kind == SkipPDFEngine:
			// One honest archive-level cause beats one bogus per-member parse
			// failure for every PDF in the archive.
			if !w.pdfAck {
				w.pdfAck = true
				w.skipArchive(SkipPDFEngine, 0).Transient = true
			}
			return
		case s.Kind == SkipPDFUnparsable:
			if !byName {
				w.skipMember(SkipBinary, name, declared, 0) // content-routed non-PDF
				return
			}
			w.warn("Cannot parse PDF member '%s' -> %v", name, err)
		}
		w.addMemberSkip(s, name, declared)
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
		// The join separators are not part of the extracted text readPDF
		// capped, so without this the text could exceed the cap by one byte
		// per page.
		text = text[:limits.MaxTextBytes]
		truncated = true
	}
	if s, ok := pdfTextSkip(len(text), truncated, limits); ok {
		w.addMemberSkip(s, name, declared)
		if len(text) == 0 {
			return
		}
	}
	w.emit(name, text, true)
}

// sniffThenRead classifies member name by the rule top-level files follow
// (IsText), on its name and its first 512 bytes - except that a sample holding
// the PDF magic outside text is a PDF, not text - and reads the rest only for
// text members, so non-text members cost at most 512 decompressed bytes.
// declared is the header-declared size, already validated against
// MaxArchiveFileSize; both archive libraries cap reads at it, so the content is
// preallocated exactly. overrun means the stream outgrew declared (defense in
// depth against library bugs).
func (w *walker) sniffThenRead(rc io.Reader, name string, declared int64) (isText bool, content []byte, overrun bool, err error) {
	n, err := io.ReadFull(rc, w.sniff[:])
	w.sniffLen = n
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return false, nil, false, err
	}
	// A PDF found by its content is no text, whatever its printable share:
	// the caller extracts it.
	if sample := w.sniff[:n]; !hasTextExtension(name) && (isPDFSample(sample) || !isTextSample(sample)) {
		return false, nil, false, nil
	}
	if int64(n) > declared {
		return true, nil, true, nil
	}
	if err := w.room(declared - int64(n)); err != nil {
		return true, nil, false, err
	}
	// Held whole: the bytes plus the consumer's lowercase copy, up to 3x (design-limits 3.2).
	if !w.hold(name, declared, 4*declared) {
		return true, nil, false, errNotHeld
	}

	content = make([]byte, declared)
	copy(content, w.sniff[:n])
	if int64(n) < declared {
		m, err := io.ReadFull(rc, content[n:])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			// Stream ended early (7z members may be shorter than declared).
			// A much-shorter member would pin the declared-size backing array
			// for as long as the caller keeps it: copy the small actual
			// content out and release the big allocation.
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
