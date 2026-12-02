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
	"github.com/eawag-rdm/pc/parsers/office"
	"github.com/eawag-rdm/pc/parsers/pdf"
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

// countingReader counts the bytes it hands on toward an unpackCount, less what
// a countingReader beneath it counted during the same read, so a byte counts
// once.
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

	// Admit decides which members are admitted for content scanning.
	Admit *config.Selector

	// Names is the collector dispatch hands over, so the member names this walk
	// already sees do not have to be decompressed a second time for the name
	// checks.
	Names *model.MemberList

	// Junk reports whether a folder, named by its member path with the trailing
	// separator, is junk: the members below it are not read and do not count
	// for the member limit.
	Junk func(folder string) bool

	// Pool is the run's RAM pool: a member's worst-case memory is reserved
	// before it is read and released once yield returns. nil grants everything.
	Pool *MemoryPool
}

// WalkArchive hands the scannable members of one archive to yield, once each
// and in archive order, as req asks, and returns what it could not content-scan
// in full.
func WalkArchive(ctx context.Context, logger *model.Logger, archive model.File, req WalkRequest, yield func(Member) bool) []model.Cause {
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

	// admit is the member filter, nil for none; scratch carries one member name
	// through it; baseName selects the base-name subject.
	admit    *config.Selector
	scratch  config.Scratch
	baseName bool

	junk *junkFolders // nil for no junk test

	pool *MemoryPool // the run's RAM pool; nil grants everything
	held Reservation // the member being read; released at the end of read
	// index is the memory of a zip/7z's parsed file list, part of every member's reservation.
	// Between members it is not reserved: holding it while the walk waits could deadlock.
	index int64

	candidates int // unpack candidates (not junk, no folder, size > 0, admitted) so far

	// unpacked counts what the walk unpacks; for a tar.gz also every byte out
	// of the gzip stream.
	unpacked unpackCount

	// PDF members: the per-archive wall-clock budget spent so far, which
	// bounds crafted many-PDF archives (the per-member timeout alone would
	// amplify to hours), and whether its one archive-level ack is out.
	pdfTime time.Duration
	pdfAck  bool

	counter *countingReader   // tar.gz: counts the gzip stream into unpacked; nil otherwise
	member  countingReader    // the member being read, reused: one per walk, not per member
	names   *model.MemberList // a claimed fill, open until the end of the archive; nil otherwise
	skips   []model.Cause

	// sniff is per-member scratch for content-type detection; sniffLen is how
	// much of it the last sniff filled, so those bytes are reused instead of
	// re-read.
	sniff    [config.TextSniff]byte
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

func (w *walker) walk(names *model.MemberList, yield func(Member) bool) {
	w.yield = yield
	switch kind := model.ArchiveKindOf(w.archive.Name); kind {
	case model.ArchiveZip:
		r, err := zip.OpenReader(w.archive.Path)
		if err != nil {
			w.openFailed("opening zip file", err)
			return
		}
		defer r.Close()
		walkIndexed(w, r.File, config.ZipIndexEntry, zipMeta, nil)
	case model.Archive7z:
		r, err := open7z(w.archive.Path)
		if err != nil {
			w.openFailed("opening 7z file", err)
			return
		}
		defer r.Close()
		walkIndexed(w, r.File, config.SevenZipIndexEntry, sevenZipMeta, func(f *sevenzip.File) int { return f.Stream })
	case model.ArchiveTar, model.ArchiveTarGz:
		w.tar(kind == model.ArchiveTarGz, names)
	default:
		w.warn("Unsupported archive type '%s'", w.archive.Name)
	}
}

// warn reports a diagnostic about the archive.
func (w *walker) warn(format string, args ...interface{}) {
	w.logger.WarnFile(w.archive, format, args...)
}

// warnMember reports a diagnostic about the archive's member name.
func (w *walker) warnMember(name string, size int64, format string, args ...interface{}) {
	w.logger.WarnFile(model.NewMember(w.archive, name, size), format, args...)
}

// openFailed reports and records an archive that could not be opened.
func (w *walker) openFailed(what string, err error) {
	w.warn("Error (archive content checks) %s '%s' -> %v", what, w.archive.Name, err)
	w.recordUnreadableArchive(err)
}

// skipArchive records that the archive as a whole was not content-scanned in
// full; the caller sets any further field on the Cause it returns.
func (w *walker) skipArchive(kind model.Reason, limit int64) *model.Cause {
	w.skips = append(w.skips, model.Cause{Reason: kind, Level: model.CauseArchive, Limit: limit})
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
	w.skipArchive(model.ReasonUnpackLimit, w.unpacked.limit)
	w.stop = true
}

// skipMember records that one member was not content-scanned in full; the
// caller sets any further field on the Cause it returns.
func (w *walker) skipMember(kind model.Reason, name string, size, limit int64) *model.Cause {
	w.skips = append(w.skips, model.Cause{Reason: kind, Level: model.CauseMember, Member: name, Size: size, Limit: limit})
	return &w.skips[len(w.skips)-1]
}

// errNotHeld: the member got no reservation; hold has recorded why (or the
// walk was cancelled), so the caller records nothing.
var errNotHeld = errors.New("archive member not held in the memory pool")

// hold reserves n bytes of the pool, plus the archive's index, for member name
// before it is read. A member that could never fit is skipped (ReasonPool); a
// cancelled walk stops.
func (w *walker) hold(name string, declared, n int64) bool {
	r, skips, ok := ReserveFile(w.ctx, w.pool, n+w.index)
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

// grow adds n bytes to the reservation of member name, as hold: past the
// pool it is skipped (ReasonPool), cancelled the walk stops.
func (w *walker) grow(name string, declared, n int64) bool {
	err := w.held.grow(w.ctx, n)
	switch {
	case errors.Is(err, errExceedsPool):
		w.addMemberSkip(model.Cause{Reason: model.ReasonPool, Limit: w.pool.Capacity()}, name, declared)
	case err != nil:
		w.stop = true
	}
	return err == nil
}

// release gives back the reservation of the member just read.
func (w *walker) release() {
	w.held.Release()
	w.held = Reservation{}
}

// addMemberSkip records s, as the extraction shared with top-level files
// returned it, for one member.
func (w *walker) addMemberSkip(s model.Cause, name string, size int64) {
	s.Level, s.Member, s.Size = model.CauseMember, name, size
	w.skips = append(w.skips, s)
}

// recordUnreadableArchive records an archive that could not be opened, a tar
// whose first header could not be read, or a tar read failure a retry may
// clear.
func (w *walker) recordUnreadableArchive(err error) {
	if model.IsTransientRead(err) {
		w.skipArchive(model.ReasonUnreadable, 0).Transient = true
		return
	}
	w.skipArchive(model.ReasonCorrupt, 0)
}

// recordReadSkip records a member dropped because reading it failed; a read
// error a retry may clear is marked Transient so the result is not cached.
func (w *walker) recordReadSkip(name string, declared int64, err error) {
	if errors.Is(err, errUnpackLimit) {
		w.stopUnpacking()
		return
	}
	w.skipMember(model.ReasonUnreadable, name, declared, 0).Transient = model.IsTransientRead(err)
}

// admitMember reports whether a member survives the name filter, the first and
// cheapest of the admission gates (name -> nameless -> size).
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

// gate runs an admitted candidate through the nameless and size gates, in that
// order, and records the skip of a member it turns away.
func (w *walker) gate(name string, size uint64) bool {
	declared := int64(size)
	switch {
	case name == "":
		w.skipMember(model.ReasonNameless, "", declared, 0)
	case w.lim.MaxFileSize <= 0 || size > uint64(w.lim.MaxFileSize):
		w.skipMember(model.ReasonSize, name, declared, w.lim.MaxFileSize)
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

// emit hands a member's content to yield. The caller has counted extracted text
// toward MaxUnpackedSize before its notes: a stop there leaves no note on unscanned text.
func (w *walker) emit(name string, content []byte, extracted bool) {
	if !w.yield(Member{Name: name, Content: content, Extracted: extracted, Skips: len(w.skips)}) {
		w.stop = true
	}
}

// tar opens a tar or tar.gz archive and walks its stream.
func (w *walker) tar(gz bool, names *model.MemberList) {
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
		w.counter = &countingReader{r: gzipReader, count: &w.unpacked, slack: config.HeaderSlack}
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
			case !headerSeen || model.IsTransientRead(err):
				w.recordUnreadableArchive(err)
			default:
				w.skipArchive(model.ReasonDamaged, 0)
			}
			return
		}
		headerSeen = true

		// Every header but the junk, before any admission gate: the name checks
		// see the directories and the zero-size members too.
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
		// above.
		if w.counter != nil && w.room(header.Size) != nil {
			w.stopUnpacking()
			return
		}

		// Ack precedence: junk, name filter (both silent) -> member count ->
		// nameless -> size -> unpack limit. Members the check excludes by name
		// get no acknowledgements at all.
		if junk || header.Typeflag == tar.TypeDir || header.Size <= 0 || !w.admitMember(header.Name) {
			continue
		}
		if !w.countCandidate() {
			return
		}
		// Truncated members yield their truncated content (tar errors are
		// sticky, so the walk ends on the next Next call either way).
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

// countCandidate counts one unpack candidate, size-skipped or not. Past
// MaxArchiveMemberCount it records the stop: members already yielded stay scanned.
func (w *walker) countCandidate() bool {
	if w.candidates++; w.candidates > w.lim.MaxArchiveMemberCount {
		w.skipArchive(model.ReasonMemberCountStop, int64(w.lim.MaxArchiveMemberCount))
		return false
	}
	return true
}

// walkIndexed walks a zip or 7z index; entry is the memory of one index entry.
func walkIndexed[F indexedFile](w *walker, files []F, entry int64, meta func(F) (string, uint64), folderOf func(F) int) {
	if w.index = int64(len(files)) * entry; w.index >= w.pool.Capacity() {
		w.skipArchive(model.ReasonPool, w.pool.Capacity())
		return
	}
	var passed map[int]uint64 // 7z: per folder, declared bytes not yet counted
	if folderOf != nil {
		passed = map[int]uint64{}
	}
	for _, f := range files {
		if w.stop {
			return
		}
		// Ack precedence: junk, name filter (both silent) -> member count ->
		// nameless -> size -> unpack limit.
		name, size := meta(f)
		if size == 0 {
			continue
		}
		folder := 0
		if folderOf != nil {
			folder = folderOf(f)
			passed[folder] = addSat(passed[folder], size)
		}
		if junk, _ := w.junk.visit(name); junk || f.FileInfo().IsDir() || !w.admitMember(name) {
			continue
		}
		if !w.countCandidate() {
			return
		}
		if !w.gate(name, size) {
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
			w.warnMember(name, int64(size), "Cannot open archive member '%s' -> %v", name, err)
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
// ack-or-yield tail.
func (w *walker) read(name string, declared int64, r io.Reader) {
	defer w.release()
	if kind := office.Kind(name); kind != "" {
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
		// A PDF without the .pdf extension would classify as binary: route it
		// by its magic bytes.
		if prefix := w.sniff[:w.sniffLen]; pdf.HasMagic(prefix) {
			w.readPDF(name, declared, r, prefix, false)
			return
		}
		w.skipMember(model.ReasonBinary, name, declared, 0)
		return
	}
	if overrun {
		w.skipMember(model.ReasonOverrun, name, declared, 0)
		return
	}
	w.emit(name, content, false)
}

// readDeclaredMember reads up to declared bytes, optionally after a prefix
// already consumed from r, and returns what actually arrived.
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

// readOOXML yields an xlsx/docx member's text as one block (no per-sheet index), capped at
// the declared size of its parts (xlsx: every entry, docx: the parts read), so shared strings
// cannot blow past it. That size, text or not, and the text count toward MaxUnpackedSize.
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
	// Its parts are known only once it is read: it holds its size, then grows
	// by three copies of its parts (a misnamed text member: to 4x its size).
	if err := w.pool.enterLane(w.ctx); err != nil {
		w.stop = true
		return
	}
	inLane := true
	leave := func() {
		if inLane {
			inLane = false
			w.pool.leaveLane()
		}
	}
	defer leave()
	if !w.hold(name, declared, declared) {
		return
	}
	data, err := readDeclaredMember(r, declared, nil)
	if err != nil {
		w.recordReadSkip(name, declared, err)
		return
	}
	declared = int64(len(data)) // header may have over-declared; use what arrived

	limits := ooxmlLimits(w.pool, w.held.n)
	var content [][]byte
	var truncated, incomplete bool
	zr, declaredPart, err := office.Open(bytes.NewReader(data), declared, kind, limits)
	if err == nil {
		if !w.unpack(uint64(declaredPart)) || !w.grow(name, declared, config.OOXMLCopies*declaredPart) {
			return
		}
		leave()
		limits.MaxText = declaredPart
		content, truncated, incomplete, err = office.Read(zr, limits, kind)
	}
	if errors.Is(err, office.ErrNotZip) {
		// Misnamed member: its first bytes decide by the text rule, as for any
		// member whose name is no text one. A PDF named as OOXML is no text
		// either, however printable its start: it is skipped as binary.
		if sample := data[:min(len(data), len(w.sniff))]; isPDFSample(sample) || !isTextSample(sample) {
			w.skipMember(model.ReasonBinary, name, declared, 0)
			return
		}
		if !w.grow(name, declared, (config.TextMemberFactor-1)*(w.held.n-w.index)) {
			return
		}
		leave()
		w.emit(name, data, false)
		return
	}
	if err != nil {
		s := ooxmlSkip(err, w.pool)
		if s.Reason != model.ReasonPool {
			w.warnMember(name, declared, "Cannot parse %s member '%s' -> %v", kind, name, err)
		}
		w.addMemberSkip(s, name, declared)
		return
	}

	text := bytes.Join(content, []byte("\n"))
	if len(text) > 0 && !w.unpack(uint64(len(text))) {
		return // a small container can expand to much more text
	}
	if incomplete {
		w.skipMember(incompleteSkip(kind), name, declared, 0)
	}
	if len(text) == 0 {
		return
	}
	if truncated {
		w.skipMember(model.ReasonTextTruncated, name, declared, limits.MaxText)
	}
	w.emit(name, text, true)
}

// readPDF extracts the text of a PDF archive member and yields it as one
// concatenated block, as a top-level PDF is scanned: no page is cited.
func (w *walker) readPDF(name string, declared int64, r io.Reader, consumed []byte, byName bool) {
	if w.lim.MaxPDFPages <= 0 || w.lim.MaxPDFFileSize <= 0 {
		return // fail closed, silently: a walk without PDF limits
	}
	// Declared size is known from the header, so an over-limit PDF member is
	// turned away before any of it is decompressed.
	if declared > min(w.lim.MaxPDFFileSize, config.PDFInputMax) {
		switch {
		case !byName:
			w.skipMember(model.ReasonBinary, name, declared, 0)
		case declared > w.lim.MaxPDFFileSize:
			w.skipMember(model.ReasonPDFTooLarge, name, declared, w.lim.MaxPDFFileSize)
		default:
			w.skipMember(model.ReasonPDFInputMax, name, declared, config.PDFInputMax)
		}
		return
	}

	prefix := make([]byte, min(declared, config.TextSniff)) // consumed is at most TextSniff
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

	if !pdf.HasMagic(prefix) {
		// Misnamed member without the PDF magic: its first bytes decide by the
		// text rule, as for any member whose name is no text one.
		if !isTextSample(prefix) {
			w.skipMember(model.ReasonBinary, name, declared, 0) // without decompressing the rest
			return
		}
		if !w.hold(name, declared, config.TextMemberFactor*declared) {
			return
		}
		if data := readRest(); data != nil {
			w.emit(name, data, false)
		}
		return
	}

	// Genuine PDF: the wall-clock budget only gates extraction, never the
	// misnamed-text fallback above. One archive-level ack, then silence.
	remainingBudget := config.ArchivePDFTime - w.pdfTime
	if remainingBudget <= 0 {
		w.pdfBudgetUsed()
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
	limits := pdf.Limits{
		MaxFileBytes: w.lim.MaxPDFFileSize,
		MaxPages:     w.lim.MaxPDFPages,
		MaxPageText:  config.PDFPageText,
		// Clamped to what is left, so config.ArchivePDFTime is a real ceiling
		// rather than a floor the last member can overshoot by a full
		// config.PDFTimeout.
		Timeout: min(config.PDFTimeout, remainingBudget),
	}
	// Charge extraction only: pool queue time belongs to whoever held the
	// worker, and charging it here would let a busy pool silently consume this
	// archive's scan budget.
	pageBlocks, cut, extractTime, err := pdf.ReadTimed(w.ctx, w.logger, data, limits)
	w.pdfTime += extractTime

	if err != nil {
		w.pdfFailed(err, limits, name, declared, byName)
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
	// The bytes and the helper are done with: the text's copies and the index stay.
	w.held.shrink(config.PDFTextCopies*int64(len(text)) + w.index)
	if len(text) > 0 && !w.unpack(uint64(len(text))) {
		return
	}
	if s, ok := pdfTextSkip(len(text), cut, limits); ok {
		w.addMemberSkip(s, name, declared)
		if len(text) == 0 {
			return
		}
	}
	w.emit(name, text, true)
}

// pdfFailed records why a PDF member gave no text; a cancelled scan records nothing.
func (w *walker) pdfFailed(err error, limits pdf.Limits, name string, declared int64, byName bool) {
	s, ok := pdfSkip(err, limits)
	switch {
	case !ok:
		// The scan was abandoned, not the member: silent, because an ack
		// would blame a readable document for the caller giving up.
		return
	case s.Reason == model.ReasonPDFEngine:
		// One honest archive-level cause beats one bogus per-member parse
		// failure for every PDF in the archive.
		if !w.pdfAck {
			w.pdfAck = true
			w.skipArchive(model.ReasonPDFEngineMembers, 0).Transient = true
		}
		return
	case s.Reason == model.ReasonPDFTimeout && limits.Timeout < config.PDFTimeout:
		// Cut short by the archive's PDF time: the archive's note covers it.
		w.pdfBudgetUsed()
		return
	case s.Reason == model.ReasonPDFUnparsable:
		if !byName {
			w.skipMember(model.ReasonBinary, name, declared, 0) // content-routed non-PDF
			return
		}
		w.warnMember(name, declared, "Cannot parse PDF member '%s' -> %v", name, err)
	}
	w.addMemberSkip(s, name, declared)
}

// pdfBudgetUsed records the archive's one note that its PDF time is used up.
func (w *walker) pdfBudgetUsed() {
	if !w.pdfAck {
		w.pdfAck = true
		w.skipArchive(model.ReasonPDFTime, int64(config.ArchivePDFTime/time.Second))
	}
}

// sniffThenRead classifies member name by the rule top-level files follow
// (IsText), on its name and first config.TextSniff bytes; a sample holding the PDF magic is
// a PDF.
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
	// Held whole: the bytes plus the consumer's lowercase copy, up to 3x.
	if !w.hold(name, declared, config.TextMemberFactor*declared) {
		return true, nil, false, errNotHeld
	}

	content = make([]byte, declared)
	copy(content, w.sniff[:n])
	if int64(n) < declared {
		m, err := io.ReadFull(rc, content[n:])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			// Stream ended early (7z members may be shorter than declared).
			read := n + m
			if int64(cap(content))-int64(read) >= config.ShortMemberTrim {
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
