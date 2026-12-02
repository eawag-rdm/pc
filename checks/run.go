package checks

import (
	"cmp"
	"context"
	"runtime"
	"slices"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// matchRules picks the rules of one check that admit this file, as a sub-slice
// of backing. marks, when non-nil, records what the gate decided.
func matchRules(entry PlanEntry, subjects *gateSubjects, backing []*BoundRule, marks *ruleMarks, entryIdx int) ([]*BoundRule, []*BoundRule) {
	start := len(backing)
	if marks == nil {
		for _, rule := range entry.Rules {
			if rule.match(subjects) {
				backing = append(backing, rule)
			}
		}
		return backing[start:len(backing):len(backing)], backing
	}
	hit := marks.hit[entryIdx]
	marks.idx = marks.idx[:0]
	for j, rule := range entry.Rules {
		if rule.match(subjects) {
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

// matchScratch is the selection scratch of a sequential walk: both slices are
// allocated once for the whole phase and reused per file (per member for an
// archive file list).
type matchScratch struct {
	backing []*BoundRule
	matched []PlanEntry
	marks   *ruleMarks // the walk's own rule-report buffer; nil when reporting is off

	// subjects carries the file the walk is on, set once for every rule of every
	// check: an ignoreCase literal gate reads its subject folded, and the fold
	// happens at most once per file per subject.
	subjects gateSubjects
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
	s.subjects.set(file)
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
			if !rule.unfiltered {
				return false
			}
		}
	}
	return true
}

// filterChecksForFiles builds the work list: one item per file with at least
// one matching rule. The items' slices come from two arenas sized once.
func filterChecksForFiles(entries []PlanEntry, scope Scope, files []model.File, marks *ruleMarks) []workItem {
	if len(entries) == 0 {
		return nil
	}
	workItems := make([]workItem, 0, len(files))
	if allUnfiltered(entries) {
		// Every rule admits every file, so one file is proof of life for all of
		// them - and, for two rules of one check, proof that they meet on every
		// file.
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
	var subjects gateSubjects
	for _, file := range files {
		subjects.set(file)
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

// applyFileChecks is the file phase: PDF pre-pass, selection, then the work
// list on a pool of at least two workers. begin gets the item count before any
// check runs.
func applyFileChecks(ctx context.Context, sink *diagSink, entries []PlanEntry, files []model.File, begin func(int) func(int)) []model.Message {
	for _, file := range files {
		sink.pdfs.addFileIfPDF(file)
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

// archiveTotals decides once, before any worker starts, which archives with
// content work stay out: per type, first fit in RelPath order against the
// type's package total, sizes from os.Stat (a stat error counts as 0).
func archiveTotals(lim config.Limits, stage *secretStage, listEntries, memberEntries []PlanEntry, files []model.File) ([]model.Message, map[string]bool) {
	var counted []model.File
	scratch := newMatchScratch(memberEntries, nil)
	for _, f := range files {
		kind := parsers.ArchiveKind(f.Name)
		if f.IsArchive && kind != "" && (len(scratch.match(memberEntries, f)) > 0 ||
			stage != nil && stage.admits(f) != nil || kind == "tar.gz" && len(listEntries) > 0) {
			counted = append(counted, f)
		}
	}
	slices.SortFunc(counted, func(a, b model.File) int {
		return cmp.Or(strings.Compare(a.RelPath, b.RelPath), strings.Compare(a.Path, b.Path))
	})
	var notes []model.Message
	var refused map[string]bool
	sums := map[string]int64{}
	for _, f := range counted {
		kind := parsers.ArchiveKind(f.Name)
		limit := packageTotal(lim, kind)
		if size := model.FileSize(f.Path); sums[kind]+size <= limit {
			sums[kind] += size
			continue
		}
		if refused == nil {
			refused = map[string]bool{}
		}
		refused[f.Path] = true
		// A tar.gz loses its name checks too: listing it costs a decompression.
		what := model.ContentScan
		if kind == "tar.gz" && len(listEntries) > 0 {
			what = model.ContentAndNameChecks
		}
		notes = append(notes, model.NewSkip(f, what, model.Cause{Reason: model.ReasonArchiveTotal, Name: kind, Limit: limit}))
	}
	return notes, refused
}

func packageTotal(lim config.Limits, kind string) int64 {
	switch kind {
	case "zip":
		return lim.MaxSizeZip
	case "7z":
		return lim.MaxSize7z
	case "tar":
		return lim.MaxSizeTar
	}
	return lim.MaxSizeTarGz
}

func applyChecksFilteredByFileOnArchiveFileList(ctx context.Context, sink *diagSink, lim config.Limits, entries []PlanEntry, files []model.File) []model.Message {
	// No file-list entries: nothing consumes a listing, so skip it. This drops the
	// pass's side effects for these archives - pdf_files member rows, the walk-cap
	// skip message, the reader-error warning - accepted: nothing was scheduled.
	if len(entries) == 0 {
		return []model.Message{}
	}

	// One work item per archive the walk can open (a bare .gz is none), minus
	// the stream-list ones: listing those costs a decompression, and the member
	// phase owns their listing instead (streamListArchiveChecks).
	var workItems []workItem
	// One guard around the whole listing: it parses untrusted archive bytes on a worker goroutine.
	run := func(ctx context.Context, archiveFile model.File) []model.Message {
		messages, panicked := safeRun(sink, "Processing archive '"+archiveFile.Name+"'", &archiveFile, func() []model.Message {
			return archiveFileListChecks(ctx, sink, lim, entries, archiveFile)
		})
		if panicked {
			return archivePanicSkips(archiveFile, entries)
		}
		return messages
	}
	for _, file := range files {
		if file.IsArchive && parsers.IsSupportedArchive(file.Name) && !parsers.IsStreamListArchive(file.Name) {
			workItems = append(workItems, workItem{File: file, Scope: ScopeArchiveFileList, Run: run})
		}
	}
	return runItems(ctx, sink, workItems, runtime.GOMAXPROCS(0), nil)
}

// archivePanicSkips returns one skip on archiveFile per distinct check across
// entryLists.
func archivePanicSkips(archiveFile model.File, entryLists ...[]PlanEntry) []model.Message {
	var skips []model.Message
	for _, entries := range entryLists {
		for _, entry := range entries {
			name := entry.Def.Name
			if slices.ContainsFunc(skips, func(m model.Message) bool { return m.TestName == name }) {
				continue
			}
			skips = append(skips, panicSkip(archiveFile, name, true))
		}
	}
	return skips
}

func archiveFileListChecks(ctx context.Context, sink *diagSink, lim config.Limits, entries []PlanEntry, archiveFile model.File) []model.Message {
	var messages []model.Message

	junk := junkOf(entries)
	fileList, stop, err := parsers.ReadArchiveFileList(archiveFile, lim, junk.listTest())
	if err != nil {
		sink.logger.FileWarningOf(archiveFile, "Error (archive filelist checks) reading archive file list of '%s' -> %v", archiveFile.Name, err)
		c := model.Cause{Reason: model.ReasonCorrupt, Level: model.CauseArchive}
		if parsers.IsTransientReadError(err) {
			c.Reason, c.Transient = model.ReasonUnreadable, true
		}
		return append(messages, model.NewSkip(archiveFile, model.NameChecks, c))
	}
	if stop != 0 {
		// The list is partial by construction: run no checks on it.
		c := model.Cause{Reason: stop, Limit: int64(lim.MaxArchiveMemberCount)}
		switch stop {
		case model.ReasonUnpackLimit:
			c.Limit = lim.MaxUnpackedSize
		case model.ReasonZipDirectory:
			c.Limit = parsers.MaxZipDirectory
		}
		return append(messages, model.NewSkip(archiveFile, model.NameChecks, c))
	}
	messages, checked := archiveFileListMemberChecks(ctx, sink, entries, archiveFile, fileList)
	if checked {
		junk.listedInFull(archiveFile)
	}
	return messages
}

// archiveFileListMemberChecks runs the file-list scope over one archive's
// member list, whichever walk produced it.
func archiveFileListMemberChecks(ctx context.Context, sink *diagSink, entries []PlanEntry, archiveFile model.File, fileList []model.File) (messages []model.Message, checked bool) {

	// One rule-report buffer per archive, taken and folded here: on the
	// parallel path this function is the worker goroutine, so a buffer shared
	// with the other archives would be a data race.
	marks := sink.rules.local(ScopeArchiveFileList, entries)
	walked := len(fileList) > 0
	defer func() { sink.rules.fold(ScopeArchiveFileList, marks, walked) }()

	// A check that panics on one member likely panics on all of them: its
	// member skips are folded into one per check on the archive, and its
	// findings on the other members are dropped with them.
	var panicked []PlanEntry
	scratch := newMatchScratch(entries, marks)
	for _, archivedFile := range fileList {
		// Stop between archived files once the deadline fired / the caller
		// cancelled.
		if ctx.Err() != nil {
			break
		}
		sink.pdfs.addFileIfPDF(archivedFile)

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
			messages = append(messages, ret...)
		}
	}
	if panicked != nil {
		messages = slices.DeleteFunc(messages, func(m model.Message) bool {
			return slices.ContainsFunc(panicked, func(p PlanEntry) bool { return p.Def.Name == m.TestName })
		})
		messages = append(messages, archivePanicSkips(archiveFile, panicked)...)
	}
	return messages, panicked == nil && ctx.Err() == nil
}

// applyChecksFilteredByFileOnArchive is the archive-member phase.
func applyChecksFilteredByFileOnArchive(ctx context.Context, sink *diagSink, lim config.Limits, listEntries, memberEntries []PlanEntry, files []model.File) []model.Message {
	// Filter to only archive files the walk can open (a bare .gz is none).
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
		run := streamListRun(sink, lim, listEntries, memberEntries)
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
// archive-member phase: the fused walk of both its archive scopes.
func streamListRun(sink *diagSink, lim config.Limits, listEntries, memberEntries []PlanEntry) func(context.Context, model.File) []model.Message {
	return func(ctx context.Context, archiveFile model.File) []model.Message {
		// One guard for both scopes: a panic discards this archive's findings
		// as a unit.
		messages, panicked := safeRun(sink, "Processing archive '"+archiveFile.Name+"'", &archiveFile, func() []model.Message {
			return streamListArchiveChecks(ctx, sink, lim, listEntries, memberEntries, archiveFile)
		})
		if panicked {
			return archivePanicSkips(archiveFile, listEntries, memberEntries)
		}
		return messages
	}
}

// streamListArchiveChecks runs both archive scopes over one stream-list
// archive, off a single decompression where one member-scope entry admits it.
func streamListArchiveChecks(ctx context.Context, sink *diagSink, lim config.Limits, listEntries, memberEntries []PlanEntry, archiveFile model.File) []model.Message {
	scratch := newMatchScratch(memberEntries, nil)
	matched := scratch.match(memberEntries, archiveFile)
	if len(matched) == 0 {
		if ctx.Err() != nil || len(listEntries) == 0 {
			return nil
		}
		return archiveFileListChecks(ctx, sink, lim, listEntries, archiveFile)
	}

	// The collector rides one walk, so it is used only when exactly one entry
	// matched and a file-list check will read the names.
	maxMembers := lim.MaxArchiveMemberCount
	var collector *model.ArchiveNameCollector
	handed := archiveFile
	if len(matched) == 1 && len(listEntries) > 0 {
		collector = model.NewArchiveNameCollector(maxMembers)
		handed.MemberNames = collector
	}

	var messages []model.Message
	for _, entry := range matched {
		ret, _ := safeRunCheck(ctx, sink, entry, handed, ScopeArchiveMember)
		messages = append(messages, ret...)
	}
	if collector != nil {
		// The collector is dispatch's private hand-off: strip it from the Files
		// the messages carry.
		for i := range messages {
			if src, ok := messages[i].Source.(model.File); ok && src.MemberNames != nil {
				src.MemberNames = nil
				messages[i].Source = src
			}
		}

		// A walk that stopped early still saw the names before that point: they
		// are checked, and one note says the rest were not.
		members, complete := collector.Result()
		if complete || (members != nil && ctx.Err() == nil) {
			transient := model.AnyTransient(messages)
			// The walk labels its members with the archive's Name, the
			// file-list reader with its display name.
			display := archiveFile.GetDisplayName()
			for i := range members {
				members[i].ArchiveName = display
			}
			listed, checked := archiveFileListMemberChecks(ctx, sink, listEntries, archiveFile, members)
			messages = append(messages, listed...)
			if complete && checked {
				junkOf(listEntries).listedInFull(archiveFile)
			}
			switch {
			case collector.Truncated():
				messages = append(messages, model.NewWarning(archiveFile, model.NameChecks, model.Cause{Reason: model.ReasonMemberCountStop, Limit: int64(maxMembers)}))
			case !complete:
				messages = append(messages, model.NewWarning(archiveFile, model.NameChecks, model.Cause{Reason: model.ReasonListStopped, Transient: transient}))
			}
			return messages
		}
	}
	// No member list came out of the content walk: it never opened the archive
	// or stopped before its first member.
	if ctx.Err() != nil || len(listEntries) == 0 {
		return messages
	}
	return append(messages, archiveFileListChecks(ctx, sink, lim, listEntries, archiveFile)...)
}

// archiveWorkers sizes the archive-member pass: half the CPU budget (extraction
// memory is the constraint), at least two, never more than the budget.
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
			return stampTestName(entry.Def.RunRepository(ctx, repo, entry.Batch, entry.Rules), testName)
		})
		if panicked {
			ret = []model.Message{panicSkip(model.Repository{}, testName, false)}
		}
		messages = append(messages, ret...)
	}
	return messages
}

// ProgressCallback reports scan progress. It is never called concurrently.
type ProgressCallback func(model.Progress)

// applyAllChecks runs every scope of the plan over the collected files and
// returns the messages, the diagnostics and the run's PDF list. A cancelled ctx
// stops the scan at the next cancellation point; the result is then partial.
func applyAllChecks(ctx context.Context, logger *model.Logger, plan *Plan, files []model.File, progress ProgressCallback) ([]model.Message, []model.Diagnostic, []model.File) {
	if plan == nil {
		panic("checks: applyAllChecks requires a compiled *Plan")
	}
	var messages []model.Message
	sink := &diagSink{logger: logger, rules: newRuleReport(plan)}

	// The run's own state - its diagnostics, the secrets scan's temp directory
	// - lives in the session.
	sess := plan.Begin(logger)
	defer sess.End()
	fileChecks := sess.scope(ScopeFile)
	listChecks := sess.scope(ScopeArchiveFileList)
	memberChecks := sess.scope(ScopeArchiveMember)
	repositoryChecks := sess.scope(ScopeRepository)

	// What lies below a junk folder is left out of every check, before
	// anything else: the folder's own finding is all that is reported of it.
	files = dropJunk(files, plan.junkFiles)

	// The archives over their type's package total, decided before any worker
	// starts: the member pass and the secrets scan leave them out.
	refusals, refused := archiveTotals(plan.limits, sess.stage, listChecks, memberChecks, files)
	sess.refused = refused
	remaining := files
	if refused != nil {
		remaining = slices.DeleteFunc(slices.Clone(files), func(f model.File) bool { return refused[f.Path] })
	}

	// Progress counters, counted only when someone listens.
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
				// channel.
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
	messages = append(messages, applyChecksFilteredByFileOnArchiveFileList(ctx, sink, plan.limits, listChecks, files)...)
	testsRun += archives * len(listChecks)

	if progress != nil {
		progress(model.Progress{Phase: model.PhaseArchiveContent, Current: testsRun, Total: totalTests, Start: true})
	}
	messages = append(messages, applyChecksFilteredByFileOnArchive(ctx, sink, plan.limits, listChecks, memberChecks, remaining)...)
	testsRun += archives * len(memberChecks)

	if progress != nil {
		progress(model.Progress{Phase: model.PhaseRepository, Current: testsRun, Total: totalTests, Start: true})
	}
	messages = append(messages, applyChecksFilteredByRepository(ctx, sink, repositoryChecks, files)...)
	testsRun += len(repositoryChecks)

	if progress != nil {
		progress(model.Progress{Phase: model.PhaseFinalizing, Current: testsRun, Total: totalTests, Start: true})
	}
	if len(files) == 0 {
		messages = append(messages, model.NewSkip(model.Repository{}, model.AllChecks, model.Cause{Reason: model.ReasonNoFiles}))
	}

	// Drained HERE, once, after every phase has returned: each phase's runner
	// joins every worker it started before it returns - which is also what makes
	// the rule report's folded marks complete.
	diagnostics := logger.Drain()
	// A cancelled run must not accuse the configuration: its rule verdicts
	// would describe the walk, not the config.
	if ctx.Err() == nil {
		diagnostics = append(diagnostics, sink.rules.diagnostics()...)
	}
	return messages, diagnostics, sink.pdfs.snapshotFiles()
}

// Result is one run's output: what the checks found, and what happened to the
// scan while finding it.
type Result struct {
	// Messages are the findings, metadata checks first (see Run).
	Messages []model.Message
	// Diagnostics are the run's operator-facing notes, in the order they were
	// emitted: what the collectors reported before Run, then the scan's, then
	// the verdicts on the rule configuration.
	Diagnostics []model.Diagnostic
	// PDFFiles is the run's PDF list (applyAllChecks says in which
	// order). It belongs to this run alone: nothing carries it across runs.
	PDFFiles []model.File
	// Transient reports whether any of Messages records something the scan
	// could not read this time, which makes the result unfit for a cache.
	// A message a caller appends afterwards is not counted.
	Transient bool
}

// Run is the single entry point for the checks, shared by the CLI and the
// server. md and progress may be nil. A cancelled ctx gives a partial result
// without a marker: the caller reads ctx.Err().
func Run(ctx context.Context, logger *model.Logger, plan *Plan, files []model.File, md *CKANMetadata, progress ProgressCallback) Result {
	messages := RunMetadataChecks(md)
	fileMessages, diagnostics, pdfs := applyAllChecks(ctx, logger, plan, files, progress)
	messages = append(messages, fileMessages...)
	return Result{
		Messages:    messages,
		Diagnostics: diagnostics,
		PDFFiles:    pdfs,
		Transient:   model.AnyTransient(messages),
	}
}
