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
	Content []byte // the member's own bytes (UTF-16 decoded to UTF-8), or the text pc extracted from it
	// Extracted reports whether Content is text pc extracted from an OOXML or
	// PDF member - a PDF found by its content included - rather than the
	// member's own bytes.
	Extracted bool
	// Causes is how many causes the walk had recorded when it handed this
	// member over, the member's own included.
	Causes int
}

var errUnpackLimit = errors.New("archive unpack limit exceeded")

// unpackCount is the data unpacked from one archive, counted against
// config.Limits.MaxUnpackedSize: the bomb protection of one archive.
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
	// for the member limit. Once Names is full, a junk folder not yet in it is read like any other.
	Junk func(folder string) bool

	// Pool is the run's RAM pool: a member's worst-case memory is reserved
	// before it is read and released once yield returns.
	Pool *MemoryPool
}

// WalkArchive hands the scannable members of one archive to yield, once each
// and in archive order, as req asks, and returns what it could not content-scan
// in full.
func WalkArchive(ctx context.Context, logger *model.Logger, archive model.File, req WalkRequest, yield func(Member) bool) []model.Cause {
	w := newWalker(ctx, logger, archive, req)
	w.walk(req.Names, yield)
	return w.causes
}

// walker is one walk over one archive, on one goroutine; only the text of PDF members is
// extracted beside it. Members and notes are handed over in member order.
type walker struct {
	ctx     context.Context
	logger  *model.Logger // the run's diagnostics
	archive model.File    // as collected
	lim     config.Limits
	yield   func(Member) bool
	stop    bool // yield returned false, a cancelled ctx was seen, or unpacked is spent

	// admit is the member filter, nil for none; scratch carries one member name
	// through it; baseName selects the base-name subject.
	admit    *config.Selector
	scratch  config.Scratch
	baseName bool

	junk *junkFolders // nil for no junk test

	pool *MemoryPool // the run's RAM pool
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
	// amplify to hours), and whether its one archive-level note is out.
	pdfTime  time.Duration
	pdfNoted bool

	queue    []*pending // what waits behind a PDF being extracted, in member order
	pdfs     int        // the PDFs in queue
	settling bool       // settle is handing the queue over: what it records goes in its turn

	counter *countingReader   // tar.gz: counts the gzip stream into unpacked; nil otherwise
	member  countingReader    // the member being read, reused: one per walk, not per member
	names   *model.MemberList // tar.gz: the collector, open until the end of the archive; nil otherwise
	causes  []model.Cause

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
	defer w.discard()
	switch kind := model.ArchiveKindOf(w.archive.Name); kind {
	case model.ArchiveZip:
		r, err := zip.OpenReader(w.archive.Path)
		if err != nil {
			w.recordUnreadableArchive(err)
			return
		}
		defer r.Close()
		walkIndexed(w, r.File, config.ZipIndexEntry, zipMeta, nil)
	case model.Archive7z:
		r, err := open7z(w.archive.Path)
		if err != nil {
			w.recordUnreadableArchive(err)
			return
		}
		defer r.Close()
		walkIndexed(w, r.File, config.SevenZipIndexEntry, sevenZipMeta, func(f *sevenzip.File) int { return f.Stream })
	case model.ArchiveTar, model.ArchiveTarGz:
		w.tar(kind == model.ArchiveTarGz, names)
	}
	w.settle(0)
}

// addArchiveCause records c, why the archive as a whole was not content-scanned
// in full; nothing once the walk has stopped.
func (w *walker) addArchiveCause(c model.Cause) {
	if !w.settle(0) {
		return
	}
	c.Level = model.CauseArchive
	w.causes = append(w.causes, c)
}

// unpack counts n bytes of unpacked data. When they would pass
// lim.MaxUnpackedSize it records the archive's one note instead and ends the
// walk; what was scanned before stays.
func (w *walker) unpack(n uint64) bool {
	w.makeRoom(n)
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
	w.makeRoom(uint64(max(n, 0)))
	if !w.unpacked.fits(uint64(max(n, 0))) {
		return errUnpackLimit
	}
	return nil
}

// stopUnpacking records that the archive passed lim.MaxUnpackedSize and ends
// the walk.
func (w *walker) stopUnpacking() {
	w.addArchiveCause(model.Cause{Reason: model.ReasonUnpackLimit, Limit: w.unpacked.limit})
	w.stop = true
}

// errNotHeld: the member got no reservation; hold has recorded why (or the
// walk was cancelled), so the caller records nothing.
var errNotHeld = errors.New("archive member not held in the memory pool")

// hold reserves n bytes of the pool, plus the archive's index, for member name before it is read;
// a member that could never fit is skipped (ReasonPool), a cancelled walk stops. While the queue
// holds memory, only free memory is taken: the queue is handed over before any wait.
func (w *walker) hold(name string, declared, n int64) bool {
	if len(w.queue) > 0 {
		if r, ok := w.pool.tryReserve(n + w.index); ok {
			w.held = r
			return true
		}
		if !w.settle(0) {
			return false
		}
	}
	r, causes, ok := ReserveFile(w.ctx, w.pool, n+w.index)
	switch {
	case ok:
		w.held = r
	case len(causes) > 0:
		w.addMemberCause(causes[0], name, declared)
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
		w.addMemberCause(model.Cause{Reason: model.ReasonPool, Limit: w.pool.Capacity()}, name, declared)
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

// addMemberCause records c, why one member was not content-scanned in full,
// for member name of the declared size; nothing once the walk has stopped.
func (w *walker) addMemberCause(c model.Cause, name string, size int64) {
	c.Level, c.Member, c.Size = model.CauseMember, name, size
	switch {
	case w.stop:
	case len(w.queue) > 0 && !w.settling:
		w.queue = append(w.queue, &pending{cause: c})
	default:
		w.causes = append(w.causes, c)
	}
}

// recordUnreadableArchive records an archive that could not be opened, a tar
// whose first header could not be read, or a tar read failure a retry may
// clear.
func (w *walker) recordUnreadableArchive(err error) {
	c := model.Cause{Reason: model.ReasonCorrupt, Err: err}
	if model.IsTransientRead(err) {
		c.Reason, c.Transient = model.ReasonUnreadable, true
	}
	w.addArchiveCause(c)
}

// recordReadFailure records a member dropped because reading it failed; a read
// error a retry may clear is marked Transient so the result is not cached.
func (w *walker) recordReadFailure(name string, declared int64, err error) {
	if errors.Is(err, errUnpackLimit) {
		w.stopUnpacking()
		return
	}
	w.addMemberCause(model.Cause{Reason: model.ReasonUnreadable, Transient: model.IsTransientRead(err), Err: err}, name, declared)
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
// order, and records the cause of a member it turns away.
func (w *walker) gate(name string, size uint64) bool {
	declared := int64(size)
	switch {
	case name == "":
		w.addMemberCause(model.Cause{Reason: model.ReasonNameless}, "", declared)
	case size > uint64(w.lim.MaxFileSize):
		w.addMemberCause(model.Cause{Reason: model.ReasonSize, Limit: w.lim.MaxFileSize}, name, declared)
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

// emit hands a member's content to yield, its own bytes as UTF-8 (UTF8Text). The caller has counted
// extracted text toward MaxUnpackedSize before its notes: a stop there leaves no note on unscanned text.
func (w *walker) emit(name string, content []byte, extracted bool) {
	if !extracted {
		content = UTF8Text(content)
	}
	switch {
	case w.stop:
	case len(w.queue) > 0 && !w.settling:
		w.queue = append(w.queue, &pending{name: name, text: content, extracted: extracted, held: w.held})
		w.held = Reservation{}
	case !w.yield(Member{Name: name, Content: content, Extracted: extracted, Causes: len(w.causes)}):
		w.stop = true
	}
}

// tar opens a tar or tar.gz archive and walks its stream.
func (w *walker) tar(gz bool, names *model.MemberList) {
	file, err := os.Open(w.archive.Path)
	if err != nil {
		w.recordUnreadableArchive(err)
		return
	}
	defer file.Close()
	var stream io.Reader = file
	if gz {
		gzipReader, err := gzip.NewReader(file)
		if err != nil {
			w.recordUnreadableArchive(err)
			return
		}
		defer gzipReader.Close()
		w.counter = &countingReader{r: gzipReader, count: &w.unpacked, slack: config.HeaderSlack}
		stream = w.counter
		w.names = names
	}
	w.walkTar(tar.NewReader(stream))
}

// walkTar walks a tar stream, exactly once. Skipped members are discarded by the next tar.Next
// call (a Seek on plain tar files, counted against MaxUnpackedSize for tar.gz).
func (w *walker) walkTar(tarReader *tar.Reader) {
	headerSeen := false
	for !w.stop {
		header, err := tarReader.Next()
		if err != nil {
			w.endTar(err, headerSeen)
			return
		}
		headerSeen = true

		name := folderEntry(header.Name, header.Typeflag == tar.TypeDir)
		junk, folder := w.junk.visit(name)
		if w.names != nil {
			junk = w.noteTarNames(name, folder, junk, header.Size)
		}

		// tar.gz: stop before decompressing a member that would pass MaxUnpackedSize anyway; its name is noted above.
		if w.counter != nil && w.room(header.Size) != nil {
			w.stopUnpacking()
			return
		}
		if !w.tarMember(tarReader, header, junk) {
			return
		}
	}
}

// endTar records why the tar walk ended. The end of the archive alone finishes the member list;
// any other exit leaves a partial list, which dispatch checks with a note that the rest were not.
// A failure after the first header is mid-walk damage rather than an unreadable archive.
func (w *walker) endTar(err error, headerSeen bool) {
	switch {
	case errors.Is(err, errUnpackLimit):
		w.stopUnpacking()
	case errors.Is(err, io.EOF):
		if w.names != nil {
			w.names.Finish()
		}
	case !headerSeen || model.IsTransientRead(err):
		w.recordUnreadableArchive(err)
		if w.names != nil {
			w.names.Fail()
		}
	default:
		w.addArchiveCause(model.Cause{Reason: model.ReasonDamaged, Err: err})
		if w.names != nil {
			w.names.Fail()
		}
	}
}

// noteTarNames notes every header but the junk, before any admission gate: the name checks
// see the directories and the zero-size members too. Once the list is full, only the junk
// folders it holds stay left out. It returns junk.
func (w *walker) noteTarNames(name, folder string, junk bool, size int64) bool {
	container := model.File{Path: w.archive.Path, Name: w.archive.Name}
	full := w.names.Truncated()
	if folder != "" {
		w.names.Note(model.NewMember(container, folder, 0))
	}
	if !junk {
		w.names.Note(model.NewMember(container, name, size))
	}
	if !full && w.names.Truncated() {
		unlisted := folder
		if unlisted == "" {
			unlisted = name
		}
		w.junk.stopListing(unlisted)
		junk = false
	}
	return junk
}

// tarMember gates one member, then reads it; false ends the walk. Note precedence: junk, name
// filter (both silent) -> member count -> nameless -> size -> unpack limit. A truncated member
// yields its truncated content: tar errors are sticky, so the next Next call ends the walk.
func (w *walker) tarMember(tarReader *tar.Reader, header *tar.Header, junk bool) bool {
	if junk || header.Typeflag == tar.TypeDir || header.Size <= 0 || !w.admitMember(header.Name) {
		return true
	}
	if !w.countCandidate() {
		return false
	}
	if w.gate(header.Name, uint64(header.Size)) {
		w.read(header.Name, header.Size, w.memberReader(tarReader))
	}
	return true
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
		w.addArchiveCause(model.Cause{Reason: model.ReasonMemberCountStop, Limit: int64(w.lim.MaxArchiveMemberCount)})
		return false
	}
	return true
}

// walkIndexed walks a zip or 7z index; entry is the memory of one index entry.
func walkIndexed[F indexedFile](w *walker, files []F, entry int64, meta func(F) (string, uint64), folderOf func(F) int) {
	if w.index = int64(len(files)) * entry; w.index >= w.pool.Capacity() {
		w.addArchiveCause(model.Cause{Reason: model.ReasonPool, Limit: w.pool.Capacity()})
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
		// Note precedence: junk, name filter (both silent) -> member count ->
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
			w.recordReadFailure(name, int64(size), err)
			continue
		}
		w.read(name, int64(size), w.memberReader(rc))
		rc.Close()
		if folderOf != nil {
			passed[folder] = size - min(size, uint64(w.member.got)) // decoded when the next member of the folder opens
		}
	}
}

// read runs one gated member through classify, read, then note or yield.
func (w *walker) read(name string, declared int64, r io.Reader) {
	defer w.release()
	w.makeRoom(config.TextSniff)
	if strings.EqualFold(filepath.Ext(name), ".pdf") {
		w.readPDF(name, declared, r, nil, true)
		return
	}
	if kind := office.Kind(name); kind != "" {
		if w.settle(0) { // its reading may wait for memory
			w.readOOXML(name, declared, r, kind)
		}
		return
	}
	isText, content, overrun, err := w.sniffThenRead(r, name, declared)
	if err != nil {
		if err != errNotHeld {
			w.recordReadFailure(name, declared, err)
		}
		return
	}
	if !isText {
		// A PDF without the .pdf extension looks binary: route it by its magic bytes.
		if prefix := w.sniff[:w.sniffLen]; pdf.HasMagic(prefix) {
			w.readPDF(name, declared, r, prefix, false)
			return
		}
		w.addMemberCause(model.Cause{Reason: model.ReasonBinary}, name, declared)
		return
	}
	if overrun {
		w.addMemberCause(model.Cause{Reason: model.ReasonOverrun}, name, declared)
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

// readOOXML yields an xlsx/docx member's text as one block; its size and its text count toward MaxUnpackedSize.
func (w *walker) readOOXML(name string, declared int64, r io.Reader, kind string) {
	if w.ctx.Err() != nil {
		w.stop = true
		return
	}
	if err := w.room(declared); err != nil {
		w.recordReadFailure(name, declared, err)
		return
	}
	// Its parts are known only once it is read: it holds its size, then grows by 3 copies of them.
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
		w.recordReadFailure(name, declared, err)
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
		// Misnamed member: its first bytes decide by the text rule; a PDF named as OOXML is binary.
		if sample := data[:min(len(data), len(w.sniff))]; isPDFSample(sample) || !isTextSample(sample) {
			w.addMemberCause(model.Cause{Reason: model.ReasonBinary}, name, declared)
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
		w.addMemberCause(ooxmlCause(err, w.pool), name, declared)
		return
	}

	text := bytes.Join(content, []byte("\n"))
	if len(text) > 0 && !w.unpack(uint64(len(text))) {
		return // a small container can expand to much more text
	}
	if incomplete {
		w.addMemberCause(model.Cause{Reason: incompleteReason(kind)}, name, declared)
	}
	if len(text) == 0 {
		return
	}
	if truncated {
		w.addMemberCause(model.Cause{Reason: model.ReasonTextTruncated, Limit: limits.MaxText}, name, declared)
	}
	w.emit(name, text, true)
}

// readPDF extracts the text of a PDF archive member and yields it as one
// concatenated block, as a top-level PDF is scanned: no page is cited.
func (w *walker) readPDF(name string, declared int64, r io.Reader, consumed []byte, byName bool) {
	if w.pdfOverLimit(name, declared, byName) {
		return
	}
	prefix, ok := w.pdfPrefix(r, name, declared, consumed)
	if !ok {
		return
	}
	if !pdf.HasMagic(prefix) {
		w.readMisnamedPDF(r, name, declared, prefix)
		return
	}
	// Only a genuine PDF spends the archive's PDF time, never the misnamed-text fallback.
	w.extractMemberPDF(r, name, declared, prefix, byName)
}

// pdfOverLimit turns away a PDF member over the size limits by its declared size, known from
// the header, before any of it is decompressed.
func (w *walker) pdfOverLimit(name string, declared int64, byName bool) bool {
	if declared <= min(w.lim.MaxPDFFileSize, config.PDFInputMax) {
		return false
	}
	switch {
	case !byName:
		w.addMemberCause(model.Cause{Reason: model.ReasonBinary}, name, declared)
	case declared > w.lim.MaxPDFFileSize:
		w.addMemberCause(model.Cause{Reason: model.ReasonPDFTooLarge, Limit: w.lim.MaxPDFFileSize}, name, declared)
	default:
		w.addMemberCause(model.Cause{Reason: model.ReasonPDFInputMax, Limit: config.PDFInputMax}, name, declared)
	}
	return true
}

// pdfPrefix reads the member's first TextSniff bytes, the consumed ones included. A short
// delivery is still scanned (see readDeclaredMember); false means the read failed, its cause recorded.
func (w *walker) pdfPrefix(r io.Reader, name string, declared int64, consumed []byte) ([]byte, bool) {
	prefix := make([]byte, min(declared, config.TextSniff)) // consumed is at most TextSniff
	copy(prefix, consumed)
	if int64(len(consumed)) < int64(len(prefix)) {
		pn, err := io.ReadFull(r, prefix[len(consumed):])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			w.recordReadFailure(name, declared, err)
			return nil, false
		}
		prefix = prefix[:len(consumed)+pn]
	}
	return prefix, true
}

// readRest reads the member after its prefix; nil means the read failed, its cause recorded.
func (w *walker) readRest(r io.Reader, name string, declared int64, prefix []byte) []byte {
	if err := w.room(declared - int64(len(prefix))); err != nil {
		w.recordReadFailure(name, declared, err)
		return nil
	}
	data, err := readDeclaredMember(r, declared, prefix)
	if err != nil {
		w.recordReadFailure(name, declared, err)
		return nil
	}
	return data
}

// readMisnamedPDF reads a member named like a PDF without the PDF magic: its first bytes
// decide by the text rule, as for any member whose name is no text one.
func (w *walker) readMisnamedPDF(r io.Reader, name string, declared int64, prefix []byte) {
	if !isTextSample(prefix) {
		w.addMemberCause(model.Cause{Reason: model.ReasonBinary}, name, declared) // without decompressing the rest
		return
	}
	if !w.hold(name, declared, config.TextMemberFactor*declared) {
		return
	}
	if data := w.readRest(r, name, declared, prefix); data != nil {
		w.emit(name, data, false)
	}
}

// extractMemberPDF reads a genuine PDF member and starts its extraction, within the archive's
// PDF time: one note once it is spent. A cancelled walk ends here, silently: a note would blame
// a readable document.
func (w *walker) extractMemberPDF(r io.Reader, name string, declared int64, prefix []byte, byName bool) {
	for w.pdfs > w.pdfsKept() {
		if !w.settle(w.pdfs - 1) {
			return
		}
	}
	remainingBudget := config.ArchivePDFTime - w.pdfTime
	if remainingBudget <= 0 {
		w.pdfBudgetUsed()
		return
	}
	if w.ctx.Err() != nil {
		w.stop = true
		return
	}
	if !w.hold(name, declared, w.lim.PDFNeed(declared)) {
		return
	}
	data := w.readRest(r, name, declared, prefix)
	if data == nil {
		return
	}
	w.startPDF(&pending{name: name, declared: declared, byName: byName, held: w.held, done: make(chan struct{})}, data, w.pdfLimits(remainingBudget))
	w.held = Reservation{}
	w.makeRoom(0)
}

// pdfsKept is how many PDFs may stay in flight when the next one starts: one per helper, and only
// while the archive's PDF time leaves PDFTimeout to each of them and the next, so the time check
// at each one's turn decides as if they were read one by one.
func (w *walker) pdfsKept() int {
	return max(0, min(config.PDFWorkersMax-1, int((config.ArchivePDFTime-w.pdfTime)/config.PDFTimeout)-1))
}

// pending waits in the queue: a PDF member a helper extracts (done set), a note (cause set), or
// the content of another member.
type pending struct {
	name      string
	declared  int64
	byName    bool
	held      Reservation // a PDF's bytes and helper, then its text's copies; or the content's
	done      chan struct{}
	text      []byte // a PDF's text or the member's content
	extracted bool
	cause     model.Cause

	cut      pdf.Cut
	took     time.Duration // extraction only: waiting for a helper is not charged to the PDF time
	err      error
	panicked any // handed on to the walk, as if the walk had read the member itself
}

func (w *walker) startPDF(p *pending, data []byte, limits pdf.Limits) {
	w.queue = append(w.queue, p)
	w.pdfs++
	ctx, logger, index := w.ctx, w.logger, w.index
	go func() {
		defer close(p.done)
		defer func() { p.panicked = recover() }()
		var pages [][]byte
		pages, p.cut, p.took, p.err = pdf.ReadTimed(ctx, logger, data, limits)
		if p.err == nil {
			p.text = joinPages(pages)
			p.held.shrink(config.PDFTextCopies*int64(len(p.text)) + index)
		}
	}()
}

// settle hands the queue over, in order, until at most keep PDFs are left in it and one of them is
// first; false: the walk has stopped. What it records comes before what the caller records.
func (w *walker) settle(keep int) bool {
	if w.settling {
		return !w.stop
	}
	w.settling = true
	for len(w.queue) > 0 && (w.pdfs > keep || w.queue[0].done == nil) && !w.stop {
		q := w.queue[0]
		w.queue[0], w.queue = nil, w.queue[1:]
		w.handOver(q)
	}
	w.settling = false
	return !w.stop
}

func (w *walker) handOver(q *pending) {
	switch {
	case q.done != nil:
		w.pdfs--
		w.finishPDF(q)
	case q.cause.Reason != 0:
		w.causes = append(w.causes, q.cause)
	default:
		defer q.held.Release()
		w.emit(q.name, q.text, q.extracted)
	}
}

// finishPDF records a PDF member as if it had been read in its turn: against the archive's PDF
// time as it stands now. Only a read charged more than its timeout can leave less than
// PDFTimeout to a later one (see pdfsKept); that one is then cut as one-by-one reading would.
func (w *walker) finishPDF(p *pending) {
	<-p.done
	defer p.held.Release()
	if p.panicked != nil {
		panic(p.panicked)
	}
	remainingBudget := config.ArchivePDFTime - w.pdfTime
	limits := w.pdfLimits(remainingBudget)
	w.pdfTime += p.took
	if remainingBudget <= 0 || p.took > limits.Timeout && limits.Timeout < config.PDFTimeout {
		w.pdfBudgetUsed()
		return
	}
	if p.err != nil {
		w.pdfFailed(p.err, limits, p.name, p.declared, p.byName)
		return
	}
	w.emitPDFText(p.name, p.declared, p.text, p.cut, limits)
}

// discard waits for the PDFs still in the queue once the walk has ended, and drops the queue.
func (w *walker) discard() {
	for _, q := range w.queue {
		if q.done != nil {
			<-q.done
		}
		q.held.Release()
	}
	w.queue, w.pdfs = nil, 0
}

// makeRoom hands the queue over unless the archive has room for n more bytes beside the most text
// its PDFs can add and HeaderSlack: maxUnpackedSize then decides as if they were read one by one.
func (w *walker) makeRoom(n uint64) {
	text := int64(w.pdfs) * (w.lim.PDFTextCap() + int64(w.lim.MaxPDFPages))
	if text > 0 && !w.unpacked.fits(addSat(n, uint64(text+config.HeaderSlack))) {
		w.settle(0)
	}
}

// pdfLimits are one PDF member's limits, its timeout clamped to the archive's remaining PDF
// time: config.ArchivePDFTime is then a real ceiling rather than a floor the last member can
// overshoot by a full config.PDFTimeout.
func (w *walker) pdfLimits(remainingBudget time.Duration) pdf.Limits {
	return pdf.Limits{
		MaxPages:    w.lim.MaxPDFPages,
		MaxPageText: config.PDFPageText,
		Timeout:     min(config.PDFTimeout, remainingBudget),
	}
}

// emitPDFText yields the text of a PDF member's pages. The bytes and the helper are done
// with by now: only the text's copies and the index stay held.
func (w *walker) emitPDFText(name string, declared int64, text []byte, cut pdf.Cut, limits pdf.Limits) {
	if len(text) > 0 && !w.unpack(uint64(len(text))) {
		return
	}
	if c, ok := pdfTextCause(len(text), cut, limits); ok {
		w.addMemberCause(c, name, declared)
		if len(text) == 0 {
			return
		}
	}
	w.emit(name, text, true)
}

// joinPages joins the pages that hold text: an n-page image-only PDF would otherwise
// yield n-1 newline bytes and dodge the empty check.
func joinPages(pages [][]byte) []byte {
	nonEmpty := pages[:0]
	for _, p := range pages {
		if len(p) > 0 {
			nonEmpty = append(nonEmpty, p)
		}
	}
	return bytes.Join(nonEmpty, []byte("\n"))
}

// pdfFailed records why a PDF member gave no text; a cancelled scan records nothing.
func (w *walker) pdfFailed(err error, limits pdf.Limits, name string, declared int64, byName bool) {
	c, ok := pdfCause(err, limits)
	switch {
	case !ok:
		// Abandoned scan: a note would blame a readable document.
		return
	case c.Reason == model.ReasonPDFEngine:
		// One archive-level note beats a bogus parse failure per PDF.
		if !w.pdfNoted {
			w.pdfNoted = true
			w.addArchiveCause(model.Cause{Reason: model.ReasonPDFEngineMembers, Transient: true})
		}
		return
	case c.Reason == model.ReasonPDFTimeout && limits.Timeout < config.PDFTimeout:
		w.pdfBudgetUsed()
		return
	case c.Reason == model.ReasonPDFUnparsable && !byName:
		w.addMemberCause(model.Cause{Reason: model.ReasonBinary}, name, declared) // content-routed non-PDF
		return
	}
	w.addMemberCause(c, name, declared)
}

// pdfBudgetUsed records the archive's one note that its PDF time is used up.
func (w *walker) pdfBudgetUsed() {
	if !w.pdfNoted {
		w.pdfNoted = true
		w.addArchiveCause(model.Cause{Reason: model.ReasonPDFTime, Limit: int64(config.ArchivePDFTime / time.Second)})
	}
}

// sniffThenRead classifies a member like a top-level file: its name, then its first TextSniff bytes.
func (w *walker) sniffThenRead(rc io.Reader, name string, declared int64) (isText bool, content []byte, overrun bool, err error) {
	n, err := io.ReadFull(rc, w.sniff[:])
	w.sniffLen = n
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return false, nil, false, err
	}
	if sample := w.sniff[:n]; !hasTextExtension(name) && (isPDFSample(sample) || !isTextSample(sample)) {
		return false, nil, false, nil
	}
	if int64(n) > declared {
		return true, nil, true, nil
	}
	if err := w.room(declared - int64(n)); err != nil {
		return true, nil, false, err
	}
	// Held whole: the bytes plus the consumer's lowercase copy, up to 3x (TextMemberFactor).
	if !w.hold(name, declared, config.TextMemberFactor*declared) {
		return true, nil, false, errNotHeld
	}

	content = make([]byte, declared)
	copy(content, w.sniff[:n])
	if int64(n) < declared {
		m, err := io.ReadFull(rc, content[n:])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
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

	// Probe one byte past declared: catches lying streams and lets zip run its CRC check.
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
