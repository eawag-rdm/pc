package checks

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// matchRules picks the rules of one check that admit this file, read from the
// subjects the caller Set for it - so an ignoreCase literal gate folds its
// subject once per file however many rules and checks read it. It returns a
// sub-slice of backing, which the caller preallocates once per file so the
// selection pass allocates per file rather than per (file, check).
//
// marks, when non-nil, is the run's rule report writing down what this gate
// decided: entryIdx is the entry's position in the scope, which together with
// the rule index is the rule's identity. The unreported path is a separate loop
// because this is the selection inner loop - it must not carry a per-rule branch
// for the marks. ApplyAllChecks always builds a report, so that path is not the
// common case: it is what the tests and benchmarks (no report at all) and the
// archive-member scope take - see newRuleReport. The other unreported scope,
// repository, never reaches here at all: it dispatches per entry through
// RunRepository, with no per-file selection.
func matchRules(entry PlanEntry, subjects *Subjects, backing []*BoundRule, marks *ruleMarks, entryIdx int) ([]*BoundRule, []*BoundRule) {
	start := len(backing)
	if marks == nil {
		for _, rule := range entry.Rules {
			if rule.Match(subjects) {
				backing = append(backing, rule)
			}
		}
		return backing[start:len(backing):len(backing)], backing
	}
	hit := marks.hit[entryIdx]
	marks.idx = marks.idx[:0]
	for j, rule := range entry.Rules {
		if rule.Match(subjects) {
			backing = append(backing, rule)
			hit[j] = true
			marks.idx = append(marks.idx, j)
		}
	}
	if len(marks.idx) > 1 {
		marks.recordOverlaps(entryIdx)
	}
	return backing[start:len(backing):len(backing)], backing
}

// matchScratch is the selection scratch of a SEQUENTIAL walk: both slices are
// allocated once for the whole phase and reused per file, where the walk used
// to allocate a pair per file (and, for an archive file list, per member).
type matchScratch struct {
	backing []*BoundRule
	matched []PlanEntry
	marks   *ruleMarks // the walk's own rule-report buffer; nil when reporting is off

	// subjects carries the file the walk is on, set once for every rule of every
	// check: an ignoreCase literal gate reads its subject folded, and the fold
	// happens at most once per file per subject.
	subjects Subjects
}

// newMatchScratch sizes the scratch to the worst case of one file: every rule
// of every check matches. backing therefore never grows during a file, so the
// sub-slices handed out within one file stay valid.
func newMatchScratch(entries []PlanEntry, marks *ruleMarks) matchScratch {
	return matchScratch{
		backing: make([]*BoundRule, 0, ruleCount(entries)),
		matched: make([]PlanEntry, 0, len(entries)),
		marks:   marks,
	}
}

// match is matchChecksForFile over the scratch. The result is valid until the
// next call - the caller must run the checks before matching the next file.
func (s *matchScratch) match(entries []PlanEntry, file model.File) []PlanEntry {
	s.backing, s.matched = s.backing[:0], s.matched[:0]
	s.subjects.Set(file)
	for i, entry := range entries {
		var rules []*BoundRule
		rules, s.backing = matchRules(entry, &s.subjects, s.backing, s.marks, i)
		if len(rules) > 0 {
			hit := entry
			hit.Rules = rules
			s.matched = append(s.matched, hit)
		}
	}
	return s.matched
}

// ruleCount is the size the per-file backing array is preallocated to.
func ruleCount(entries []PlanEntry) int {
	total := 0
	for _, entry := range entries {
		total += len(entry.Rules)
	}
	return total
}

// allUnfiltered reports whether every rule of every entry admits every file -
// the shipped configs' case, decided once per pass, not per file.
func allUnfiltered(entries []PlanEntry) bool {
	for _, entry := range entries {
		for _, rule := range entry.Rules {
			if !rule.Unfiltered() {
				return false
			}
		}
	}
	return true
}

// filterChecksForFiles builds the work list: one entry per file that has at
// least one check with a matching rule.
//
// When no rule filters at all, selection is the identity: every work item
// shares the plan's own (immutable) entries and the pass allocates only the
// work list itself - no arenas, no Match calls.
//
// Otherwise a work item's slices outlive the call - the pool reads them - so,
// unlike the sequential walks, they cannot come from a reused scratch. They
// come from two arenas instead, each sized to the whole pass's worst case
// (every rule of every check matches every file) and therefore never
// reallocated: sub-slices carved out of them stay valid, and the pass
// allocates twice rather than twice per file. Workers only read them.
func filterChecksForFiles(entries []PlanEntry, scope Scope, files []model.File, marks *ruleMarks) []workItem {
	if len(entries) == 0 {
		return nil
	}
	workItems := make([]workItem, 0, len(files))
	if allUnfiltered(entries) {
		// Every rule admits every file, so one file is proof of life for all of
		// them - and, for two rules of one check, proof that they meet on every
		// file: mark once per pass rather than once per (file, rule), and only
		// if there was a file at all.
		if marks != nil && len(files) > 0 {
			marks.markAllAlive()
		}
		for _, file := range files {
			workItems = append(workItems, workItem{File: file, Scope: scope, Checks: entries})
		}
		return workItems
	}
	total := ruleCount(entries)
	ruleArena := make([]*BoundRule, 0, len(files)*total)
	checkArena := make([]PlanEntry, 0, len(files)*len(entries))
	var subjects Subjects
	for _, file := range files {
		subjects.Set(file)
		start := len(checkArena)
		for i, entry := range entries {
			var rules []*BoundRule
			rules, ruleArena = matchRules(entry, &subjects, ruleArena, marks, i)
			if len(rules) > 0 {
				hit := entry
				hit.Rules = rules
				checkArena = append(checkArena, hit)
			}
		}
		if len(checkArena) > start {
			matched := checkArena[start:len(checkArena):len(checkArena)]
			workItems = append(workItems, workItem{File: file, Scope: scope, Checks: matched})
		}
	}
	return workItems
}

// applyFileChecks is the whole file phase of ApplyAllChecks: the PDF pre-pass,
// selection, then execution of the work list. begin, when non-nil, is handed
// the work-item count once that list exists and before any check runs - the
// progress path needs it for its total up front - and returns the tick (or nil,
// for no progress).
//
// Two work items are enough to be worth a pool. The pass is NOT gated on the
// CPU budget: most of its time is spent blocked on reads (and on PDF
// extraction), and a blocked goroutine releases its P - so even a one-CPU budget
// overlaps that waiting, which a sequential walk turns into a sum. At least two
// workers for the same reason.
func applyFileChecks(ctx context.Context, sink *diagSink, entries []PlanEntry, files []model.File, begin func(int) func(int)) []model.Message {
	for _, file := range files {
		sink.pdfs.AddFileIfPDF(file)
	}
	marks := sink.rules.local(ScopeFile, entries)
	workItems := filterChecksForFiles(entries, ScopeFile, files, marks)
	// Selection is over before the pool starts, so folding here - rather than at
	// every return below - keeps the buffer off the worker path entirely. The
	// scope counts as exercised only if there was anything to select over.
	sink.rules.fold(ScopeFile, marks, len(files) > 0)
	var tick func(int)
	if begin != nil {
		tick = begin(len(workItems))
	}
	return runItems(ctx, sink, workItems, max(2, runtime.GOMAXPROCS(0)), tick)
}

// refuseStreamListArchives takes the archives the two archive passes may not
// open away from them: a stream-list archive over the content-scan cap, whose
// member list cannot be had without decompressing its stream. It returns the
// acknowledgements dispatch owes for them and the file set both passes run on -
// files itself when nothing is refused, so the common case copies nothing. It
// runs once, before either pass, because the two have to refuse the same
// archives and only one message stands for both.
//
// The size comes from os.Stat, like the checks' content gates: a CKAN
// File.Size is metadata. A stat error leaves the archive to the passes, whose
// own reads report it. A cancelled run refuses nothing: the passes stop at their
// own cancellation points.
//
// general is nil only for a config built in code - a loaded one without
// [general] is a load error (Compile) - and its cap is then unknown, so
// nothing is refused.
func refuseStreamListArchives(ctx context.Context, general *config.GeneralConfig, listEntries, memberEntries []PlanEntry, files []model.File) ([]model.Message, []model.File) {
	if ctx.Err() != nil || general == nil {
		return nil, files
	}
	limit := general.EffectiveMaxContentScanFileSize()
	var refusals []model.Message
	var remaining []model.File // nil until the first refusal: no refusal, no copy
	var scratch matchScratch
	for i, file := range files {
		var size int64
		refused := false
		if file.IsArchive && parsers.IsStreamListArchive(file.Name) {
			if info, err := os.Stat(file.Path); err == nil && info.Size() > limit {
				size, refused = info.Size(), true
			}
		}
		if !refused {
			if remaining != nil {
				remaining = append(remaining, file)
			}
			continue
		}
		if remaining == nil {
			remaining = append(make([]model.File, 0, len(files)), files[:i]...)
			// The container gate of the member pass: the refusal matches the
			// container against the member-scope entries with the same rule
			// matching that pass applies to it, so the two agree on the verdict
			// and the message cannot claim a content scan the pass would never
			// have scheduled.
			scratch = newMatchScratch(memberEntries, nil)
		}
		if skipped := skippedArchiveWork(len(listEntries) > 0, len(scratch.match(memberEntries, file)) > 0); skipped != "" {
			refusals = append(refusals, archiveSizeSkipMessage(file, size, limit, skipped))
		}
	}
	if remaining == nil {
		remaining = files
	}
	return refusals, remaining
}

// skippedArchiveWork names the work a refused archive loses: the member-name
// checks when the plan schedules any, the content scan when a member-scope entry
// admits the container. Neither means nothing was scheduled for this archive, so
// nothing is owed an acknowledgement.
func skippedArchiveWork(names, content bool) string {
	switch {
	case names && content:
		return "member-name checks and content scan"
	case names:
		return "member-name checks"
	case content:
		return "content scan"
	}
	return ""
}

func applyChecksFilteredByFileOnArchiveFileList(ctx context.Context, sink *diagSink, config config.Config, entries []PlanEntry, files []model.File) []model.Message {
	// No file-list entries: nothing consumes a listing, so skip it. This drops the
	// pass's side effects for these archives - pdf_files member rows, the walk-cap
	// skip message, the reader-error warning - accepted: nothing was scheduled.
	if len(entries) == 0 {
		return []model.Message{}
	}

	// One work item per archive the walk can open (a bare .gz is none), minus
	// the stream-list ones: listing those costs a decompression, and the member
	// phase owns their listing instead (streamListArchiveChecks). Each archive is
	// one item, so its members stay sequential while archives run in parallel,
	// on up to the whole CPU budget.
	var workItems []workItem
	run := func(ctx context.Context, archiveFile model.File) []model.Message {
		return processArchiveFileList(ctx, sink, config, entries, archiveFile)
	}
	for _, file := range files {
		if file.IsArchive && parsers.IsSupportedArchive(file.Name) && !parsers.IsStreamListArchive(file.Name) {
			workItems = append(workItems, workItem{File: file, Scope: ScopeArchiveFileList, Run: run})
		}
	}
	return runItems(ctx, sink, workItems, runtime.GOMAXPROCS(0), nil)
}

// processArchiveFileList processes all file list checks for a single archive
// This keeps files within each archive sequential while allowing parallelism across archives.
// The whole body runs under safeRun (not just the check invocations):
// ReadArchiveFileList parses untrusted archive bytes, and on the parallel path
// this function runs in a bare worker goroutine where an unrecovered panic
// would kill the process.
func processArchiveFileList(ctx context.Context, sink *diagSink, cfg config.Config, entries []PlanEntry, archiveFile model.File) []model.Message {
	messages, panicked := safeRun(sink, "Processing archive '"+archiveFile.Name+"'", &archiveFile, func() []model.Message {
		return archiveFileListChecks(ctx, sink, cfg, entries, archiveFile)
	})
	if panicked {
		return archivePanicSkips(archiveFile, entries)
	}
	return messages
}

// archivePanicSkips returns one skip on archiveFile per distinct check across
// entryLists. Handed a whole archive pass's entries it acknowledges every check
// of the pass, including one whose rules would not have selected this archive:
// a deliberate fail-safe over-report, since the guard cannot tell which checks
// the panic cost.
func archivePanicSkips(archiveFile model.File, entryLists ...[]PlanEntry) []model.Message {
	var skips []model.Message
	for _, entries := range entryLists {
		for _, entry := range entries {
			name := entry.Def.Name
			if slices.ContainsFunc(skips, func(m model.Message) bool { return m.TestName == name }) {
				continue
			}
			skips = append(skips, panicSkip(archiveFile, name, archivePanicReason))
		}
	}
	return skips
}

// archiveWalkLimits derives the file-list walk bounds from the single defaulting
// site, so a hand-built config (General nil or zero fields) gets the documented
// defaults instead of "unlimited".
func archiveWalkLimits(cfg config.Config) (maxMembers int, maxTotalMemory int64) {
	general := cfg.General
	if general == nil {
		general = &config.GeneralConfig{}
	}
	_, totalMemory, memberCount := general.ArchiveLimits()
	return memberCount, totalMemory
}

// archiveWalkSkipMessage acknowledges an archive whose member list busts the
// walk bounds, mirroring the content path's member-count skip. It must be a
// Message, not a logger warning: warnings collapse into the generic unscanned
// acknowledgement in server responses, hiding the reason.
func archiveWalkSkipMessage(archiveFile model.File, maxMembers int, maxTotalMemory int64) model.Message {
	reason := fmt.Sprintf("Skipped name checks of archive members: member count exceeds maximum (%d).", maxMembers)
	// A stream-list walk stops on the member cap OR on its decompressed-byte
	// budget and reports both as one truncation flag, so both are named.
	if parsers.IsStreamListArchive(archiveFile.Name) {
		reason = fmt.Sprintf("Skipped name checks of archive members: member count exceeds maximum (%d) or decompressed size exceeds the walk budget set by the total archive memory limit (%d bytes).", maxMembers, maxTotalMemory)
	}
	skip := model.Skip(archiveFile, reason)
	skip.TestName = "ArchiveFileList"
	return skip
}

// archiveReadSkipMessage acknowledges an archive whose member list could not be
// read, whether opening it or listing it part-way failed, so its member names
// never read as checked and clean. A read error a retry may clear is marked
// Transient (uncached); any other error a retry cannot clear is acknowledged as
// a corrupt archive.
func archiveReadSkipMessage(archiveFile model.File, err error) model.Message {
	transient := parsers.IsTransientReadError(err)
	reason := "Skipped name checks of archive members: archive is corrupt or not a valid archive."
	if transient {
		reason = "Skipped name checks of archive members: archive could not be read."
	}
	skip := model.Skip(archiveFile, reason)
	skip.TestName = "ArchiveFileList"
	skip.Transient = transient
	return skip
}

// archiveSizeSkipMessage acknowledges a stream-list archive the file-list and
// member passes never see. It carries both of them: skipped names the work each
// loses, and the content half is worded by the caller exactly when a member-scope
// entry had admitted the container - the check that would otherwise acknowledge
// that half is never invoked. It shares archiveWalkSkipMessage's TestName: both
// are dispatch's word about one archive's member list, and renderers group by it.
func archiveSizeSkipMessage(archiveFile model.File, size, limit int64, skipped string) model.Message {
	reason := fmt.Sprintf("Skipped archive checks (%s): file size (%d bytes) exceeds maximum (%d bytes).", skipped, size, limit)
	skip := model.Skip(archiveFile, reason)
	skip.TestName = "ArchiveFileList"
	return skip
}

func archiveFileListChecks(ctx context.Context, sink *diagSink, cfg config.Config, entries []PlanEntry, archiveFile model.File) []model.Message {
	var messages []model.Message

	maxMembers, maxTotalMemory := archiveWalkLimits(cfg)
	fileList, truncated, err := parsers.ReadArchiveFileList(archiveFile, maxMembers, maxTotalMemory)
	if err != nil {
		sink.add(model.DiagWarning, &archiveFile, "Error (archive filelist checks) reading archive file list of '%s' -> %v", archiveFile.Name, err)
		return append(messages, archiveReadSkipMessage(archiveFile, err))
	}
	if truncated {
		// The list is partial by construction: run no checks on it.
		return append(messages, archiveWalkSkipMessage(archiveFile, maxMembers, maxTotalMemory))
	}
	return archiveFileListMemberChecks(ctx, sink, entries, archiveFile, fileList)
}

// archiveFileListMemberChecks runs the file-list scope over one archive's member
// list, whichever walk produced it: the reader's own listing pass, or the fused
// content walk that noted the same names on its way through.
func archiveFileListMemberChecks(ctx context.Context, sink *diagSink, entries []PlanEntry, archiveFile model.File, fileList []model.File) []model.Message {
	var messages []model.Message

	// One rule-report buffer per ARCHIVE, taken and folded here: on the parallel
	// path this function is the worker goroutine, so a buffer shared with the
	// other archives would be a data race. The scope counts as exercised only
	// past the caller's own returns, and only for a member list some walk really
	// produced - one that was never walked proves nothing about its rules.
	marks := sink.rules.local(ScopeArchiveFileList, entries)
	walked := len(fileList) > 0
	defer func() { sink.rules.fold(ScopeArchiveFileList, marks, walked) }()

	// A check that panics on one member likely panics on all of them: its
	// member skips are folded into one per check on the archive.
	var panicked []PlanEntry
	scratch := newMatchScratch(entries, marks)
	for _, archivedFile := range fileList {
		// Stop between archived files once the deadline fired / the caller
		// cancelled.
		if ctx.Err() != nil {
			break
		}
		sink.pdfs.AddFileIfPDF(archivedFile)

		for _, entry := range scratch.match(entries, archivedFile) {
			ret, failed := safeRunCheck(ctx, sink, entry, archivedFile, ScopeArchiveFileList)
			if failed {
				if !slices.ContainsFunc(panicked, func(p PlanEntry) bool { return p.Def.Name == entry.Def.Name }) {
					panicked = append(panicked, entry)
				}
				// Its member skip is dropped: the fold below emits one per
				// check, on the archive.
				continue
			}
			if ret != nil {
				for j := range ret {
					ret[j].TestName = entry.Def.Name
				}
				messages = append(messages, ret...)
			}
		}
	}
	if panicked != nil {
		messages = append(messages, archivePanicSkips(archiveFile, panicked)...)
	}
	return messages
}

// applyChecksFilteredByFileOnArchive is the archive-member phase. Its own
// selection takes no rule marks: what it decides is the CONTAINER's gate, not
// the member rule's own selector, so nothing observable here is reportable
// (newRuleReport). The stream-list archives it hands over to the fused walk DO
// fold marks - of the file-list scope, whose checks that walk runs too.
func applyChecksFilteredByFileOnArchive(ctx context.Context, sink *diagSink, cfg config.Config, listEntries, memberEntries []PlanEntry, files []model.File) []model.Message {
	// Filter to only archive files the walk can open (a bare .gz is none). The
	// stream-list ones skip this phase's
	// selection - one routine owns both halves of them and matches the container
	// itself - but they ride the same pool: what they do is extraction like any
	// other archive's, and the pool's worker count is what bounds it.
	var archiveFiles, streamList []model.File
	for _, file := range files {
		if !file.IsArchive || !parsers.IsSupportedArchive(file.Name) {
			continue
		}
		if parsers.IsStreamListArchive(file.Name) {
			streamList = append(streamList, file)
			continue
		}
		archiveFiles = append(archiveFiles, file)
	}

	// One work list for the whole phase: a stream-list archive's item is the
	// fused walk of both its archive scopes.
	workItems := filterChecksForFiles(memberEntries, ScopeArchiveMember, archiveFiles, nil)
	if len(streamList) > 0 {
		run := streamListRun(sink, cfg, listEntries, memberEntries)
		for _, file := range streamList {
			workItems = append(workItems, workItem{File: file, Scope: ScopeArchiveMember, Run: run})
		}
	}

	// Archive extraction is memory-intensive, so the phase uses a fraction of the
	// CPU budget - and every archive of the phase rides this one runner, so that
	// fraction is the whole phase's concurrent-extraction bound.
	return runItems(ctx, sink, workItems, archiveWorkers(runtime.GOMAXPROCS(0)), nil)
}

// streamListRun is the processing of a stream-list archive's item in the
// archive-member phase: the fused walk of both its archive scopes. The
// member-name checks of these archives therefore run from the member phase - a
// narrow exception to the phase split, because the walk that scans their
// content is also the only affordable way to list them.
func streamListRun(sink *diagSink, cfg config.Config, listEntries, memberEntries []PlanEntry) func(context.Context, model.File) []model.Message {
	return func(ctx context.Context, archiveFile model.File) []model.Message {
		// The whole body runs under ONE guard (not just the check invocations):
		// it walks untrusted archive bytes on a bare worker goroutine, where an
		// unrecovered panic would kill the process, and one guard for both scopes
		// is the intent - a panic in either half discards this archive's
		// findings as a unit rather than leaving half of them to stand for the
		// archive.
		messages, panicked := safeRun(sink, "Processing archive '"+archiveFile.Name+"'", &archiveFile, func() []model.Message {
			return streamListArchiveChecks(ctx, sink, cfg, listEntries, memberEntries, archiveFile)
		})
		if panicked {
			return archivePanicSkips(archiveFile, listEntries, memberEntries)
		}
		return messages
	}
}

// streamListArchiveChecks runs both archive scopes over ONE stream-list archive
// off a single decompression of its stream.
//
// When a single member-scope entry admits the container, the content walk notes
// the member names it passes and the file-list entries then run on that list.
// Everywhere else - nothing content-scans this archive, several entries do, the
// check bailed before opening it, or its walk stopped short of the archive's end
// - the plain file-list walk runs here instead, exactly as it would have in its
// own pass, and owns whatever findings, acknowledgement or diagnostic that
// archive has coming.
func streamListArchiveChecks(ctx context.Context, sink *diagSink, cfg config.Config, listEntries, memberEntries []PlanEntry, archiveFile model.File) []model.Message {
	scratch := newMatchScratch(memberEntries, nil)
	matched := scratch.match(memberEntries, archiveFile)
	if len(matched) == 0 {
		if ctx.Err() != nil || len(listEntries) == 0 {
			return nil
		}
		return archiveFileListChecks(ctx, sink, cfg, listEntries, archiveFile)
	}

	// The collector rides ONE walk: a second content check would open the archive
	// again and its fill would be refused, so with more than one matched entry
	// the names come from the listing walk instead - two decompressions, correct
	// output. With no file-list check to run there is nothing to collect for.
	// Its cap comes from the same config resolution as the walk's own member cap
	// (config.GeneralConfig.ArchiveLimits, via archiveWalkLimits here and via
	// archiveLimits in the checks), so the two bounds cannot drift apart - they
	// count different things, headers against unpack candidates, which is why
	// either can bust while the other holds.
	maxMembers, _ := archiveWalkLimits(cfg)
	var collector *model.ArchiveNameCollector
	handed := archiveFile
	if len(matched) == 1 && len(listEntries) > 0 {
		collector = model.NewArchiveNameCollector(maxMembers)
		handed.MemberNames = collector
	}

	var messages []model.Message
	for _, entry := range matched {
		ret, _ := safeRunCheck(ctx, sink, entry, handed, ScopeArchiveMember)
		if ret != nil {
			for j := range ret {
				ret[j].TestName = entry.Def.Name
			}
			messages = append(messages, ret...)
		}
	}
	if collector != nil {
		// The collector is dispatch's private hand-off to the calls above, and a
		// check that acknowledges the archive sources its message at the File it
		// was handed: strip it before any of these travel on, or one finding pins
		// a whole member list in the result set.
		for i := range messages {
			if src, ok := messages[i].Source.(model.File); ok && src.MemberNames != nil {
				src.MemberNames = nil
				messages[i].Source = src
			}
		}

		if members, ok := collector.Result(); ok {
			// The walk labels its members with the archive's Name, the file-list
			// reader with its display name - which for a CKAN resource is a
			// different string, and what every finding of this archive has always
			// carried.
			display := archiveFile.GetDisplayName()
			for i := range members {
				members[i].ArchiveName = display
			}
			return append(messages, archiveFileListMemberChecks(ctx, sink, listEntries, archiveFile, members)...)
		}
	}
	// No member list came out of the content walk, whatever stopped it: the
	// listing the file-list pass would have done is then still owed, and it
	// reaches its own verdict on the same bytes - the acknowledgement for a list
	// that busts the walk bounds or an archive it cannot read, the diagnostic for
	// one it cannot parse.
	if ctx.Err() != nil || len(listEntries) == 0 {
		return messages
	}
	return append(messages, archiveFileListChecks(ctx, sink, cfg, listEntries, archiveFile)...)
}

// archiveWorkers sizes the archive-member pass: half the CPU budget as a proxy
// for "fewer concurrent extractions, lower peak memory" - the constraint is
// extraction MEMORY, which no CPU quota bounds. Halving alone would collapse a
// 2- or 3-core budget to one extraction at a time (harmless under NumCPU, where
// that floor was unreachable above 3 cores; live once the budget can be capped),
// so the floor is two - never more than the budget itself.
func archiveWorkers(procs int) int {
	return min(procs, max(2, procs/2))
}

func applyChecksFilteredByRepository(ctx context.Context, sink *diagSink, entries []PlanEntry, files []model.File) []model.Message {
	var messages = []model.Message{}
	repo := model.Repository{Files: files}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return messages
		}
		testName := entry.Def.Name
		ret, panicked := safeRun(sink, "Check "+testName, nil, func() []model.Message {
			return entry.Def.RunRepository(ctx, repo, entry.Batch, entry.Rules)
		})
		if panicked {
			ret = []model.Message{panicSkip(model.Repository{}, testName, checkPanicReason)}
		}
		if ret != nil {
			// Add test name to each message
			for i := range ret {
				ret[i].TestName = testName
			}
			messages = append(messages, ret...)
		}
	}
	return messages
}

// ProgressCallback is called during scanning to report progress. Every report
// runs on the goroutine that called the engine - the file phase ticks from the
// pool's collect loop, which is that same goroutine - so the callback is never
// invoked concurrently, and whatever it spends is spent on the scan.
//
// The panic guard is ASYMMETRIC: a panic in a tick is recovered and logged
// (letting it escape the collect loop would strand the pool's workers), a
// panic in a phase's opening report is not and takes the process down.
type ProgressCallback func(model.Progress)

// noFilesNotice returns a skip-style acknowledgement that no files were found to
// analyse. ApplyAllChecks appends it whenever the collected file set is empty,
// so every output (CLI plain/TUI/JSON and the server) surfaces the same clear,
// non-issue message - rather than the CLI erroring or the server returning a
// silent empty result. It is modelled on a per-file skip but is
// repository-scoped.
func noFilesNotice() model.Message {
	skip := model.Skip(model.Repository{}, "No files were found to analyse.")
	skip.TestName = "FilesPresent"
	return skip
}

// ApplyAllChecks runs every scope of the plan over the collected files. ctx
// bounds the work coarsely: once its deadline fires (the server's whole-analysis
// timeout) or it is cancelled, the scan stops at the next cancellation point -
// between files, but also mid-archive, so the file in progress does NOT
// necessarily finish. The CLI passes a context that SIGINT or SIGTERM cancels.
//
// CONTRACT ON CANCELLATION: the returned set is partial in an UNSPECIFIED way -
// no error, no marker, and no way to tell it from a clean run that found the
// same messages. Findings the workers had already delivered are kept; whatever
// they abandoned is lost. A caller that cares must consult ctx.Err() itself.
//
// plan must come from Compile; both frontends compile it once at startup and
// carry it. The temp directory of the secrets scan is removed before this
// returns, on every path: a normal end, cancellation, a panic. Intended entry point is Run, which pairs this with
// the metadata checks; call it rather than this directly.
// Panics on a nil plan: dispatching nothing would report every package clean.
//
// progress, when non-nil, gets each phase's opening report and the file phase's
// ticks (rate limited in the pool's collect loop); nil reports nothing and adds
// no work. Reporting never changes the messages. The file phase is pooled, so
// its messages arrive in completion order and the order varies between runs.
//
// The second return value carries the scan's diagnostics, none of them a
// finding: first what checks and parsers reported through the run's
// Session, then what the ENGINE emits - what happened to the SCAN (an archive
// whose file list could not be read, a check that panicked), and - on a run
// that was not cancelled - verdicts on the rule CONFIGURATION, namely a
// configured rule that matched no file and two rules of one check that both
// applied to one file. Only two of the four scopes are reported that way;
// newRuleReport says why the other two cannot be. What the collectors reported
// before the scan is not among them: Run adds it. See
// model.Diagnostic for who may see which.
//
// The third return value is the run's PDF list: top-level files named like a
// PDF in input order, then archive members (as the walk built their File) in
// the order the archive walks reached them, which varies with the pool.
func ApplyAllChecks(ctx context.Context, config config.Config, plan *Plan, files []model.File, progress ProgressCallback) ([]model.Message, []model.Diagnostic, []model.File) {
	if plan == nil {
		panic("checks: ApplyAllChecks requires a compiled *Plan")
	}
	var messages []model.Message
	sink := &diagSink{rules: newRuleReport(plan)}

	// The run's own state - its diagnostics, the secrets scan's temp
	// directory - lives in the session. End runs once every phase has returned,
	// and each phase joins its workers before it returns; the defer also covers
	// a panic escaping.
	sess := plan.Begin(&sink.logger)
	defer sess.End()
	fileChecks := sess.Scope(ScopeFile)
	listChecks := sess.Scope(ScopeArchiveFileList)
	memberChecks := sess.Scope(ScopeArchiveMember)
	repositoryChecks := sess.Scope(ScopeRepository)

	// The archives the two archive passes may not open, taken away from them
	// once: both have to refuse the same ones, and one message stands for both.
	refusals, remaining := refuseStreamListArchives(ctx, config.General, listChecks, memberChecks, files)

	// Progress counters, counted only when someone listens. Total is completed
	// by begin below: the file phase's term counts WORK ITEMS (one per file)
	// where phases 2-4 count checks, so the counter is not "tests" and the file
	// phase's share of the bar is ~6x smaller than a files x checks count.
	// Archives count with all their checks, skipped ones included.
	archives, totalTests, testsRun := 0, 0, 0
	// begin completes the total from the work list the file phase built, then
	// hands back the tick. Without a callback it stays nil: no closures, and a
	// nil tick down the file phase.
	var begin func(int) func(int)
	if progress != nil {
		for _, file := range files {
			if file.IsArchive && parsers.IsSupportedArchive(file.Name) {
				archives++
			}
		}
		totalTests = archives*(len(listChecks)+len(memberChecks)) + len(repositoryChecks)
		begin = func(items int) func(int) {
			totalTests += items
			progress(model.Progress{Phase: model.PhaseFileChecks, Current: testsRun, Total: totalTests, Start: true})
			return func(current int) {
				// The tick runs caller code inside the runner's collect loop: a
				// panic there would leave its workers blocked on the result
				// channel. Progress is cosmetic - drop the tick and keep
				// scanning.
				defer func() {
					if r := recover(); r != nil {
						logPanic(sink, "Progress callback", nil, r)
					}
				}()
				testsRun = current
				progress(model.Progress{Phase: model.PhaseFileChecks, Current: testsRun, Total: totalTests})
			}
		}
	}
	messages = append(messages, applyFileChecks(ctx, sink, fileChecks, files, begin)...)

	if progress != nil {
		progress(model.Progress{Phase: model.PhaseArchiveFileList, Current: testsRun, Total: totalTests, Start: true})
	}
	messages = append(messages, refusals...)
	messages = append(messages, applyChecksFilteredByFileOnArchiveFileList(ctx, sink, config, listChecks, remaining)...)
	testsRun += archives * len(listChecks)

	if progress != nil {
		progress(model.Progress{Phase: model.PhaseArchiveContent, Current: testsRun, Total: totalTests, Start: true})
	}
	messages = append(messages, applyChecksFilteredByFileOnArchive(ctx, sink, config, listChecks, memberChecks, remaining)...)
	testsRun += archives * len(memberChecks)

	if progress != nil {
		progress(model.Progress{Phase: model.PhaseRepository, Current: testsRun, Total: totalTests, Start: true})
	}
	messages = append(messages, applyChecksFilteredByRepository(ctx, sink, repositoryChecks, files)...)
	testsRun += len(repositoryChecks)

	if progress != nil {
		progress(model.Progress{Phase: model.PhaseFinalizing, Current: testsRun, Total: totalTests, Start: true})
	}
	// Surface a clear, non-issue notice when there was nothing to analyse.
	if len(files) == 0 {
		messages = append(messages, noFilesNotice())
	}

	// Drained HERE, once, after every phase has returned: each phase's runner
	// joins every worker it started before it returns - which is also what makes
	// the rule report's folded marks complete.
	diagnostics := append(sink.logger.Drain(), sink.drain()...)
	// A cancelled run must not accuse the configuration: the scan stopped where
	// the deadline caught it, so "this rule matched nothing" would be a statement
	// about the walk rather than about the config - and on a server timeout it
	// tells the operator a correct config is broken. The overlap half goes with
	// it: one call site is simpler than two, and the pairs a truncated run
	// happened to see are not worth the second one.
	if ctx.Err() == nil {
		diagnostics = append(diagnostics, sink.rules.diagnostics()...)
	}
	return messages, diagnostics, sink.pdfs.SnapshotFiles()
}
