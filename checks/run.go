package checks

import (
	"cmp"
	"context"
	"runtime"
	"slices"
	"strings"

	"github.com/eawag-rdm/pc/checks/metadata"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// matchRules picks the rules of one check that admit this file, as a sub-slice
// of backing.
func matchRules(entry PlanEntry, subjects *gateSubjects, backing []*BoundRule) ([]*BoundRule, []*BoundRule) {
	start := len(backing)
	for _, rule := range entry.Rules {
		if rule.match(subjects) {
			backing = append(backing, rule)
		}
	}
	return backing[start:len(backing):len(backing)], backing
}

// matchScratch is the selection scratch of a sequential walk: both slices are
// allocated once for the whole phase and reused per file (per member for an
// archive file list).
type matchScratch struct {
	backing []*BoundRule
	matched []PlanEntry

	// subjects carries the file the walk is on, set once for every rule of every
	// check: an ignoreCase literal gate reads its subject folded, and the fold
	// happens at most once per file per subject.
	subjects gateSubjects
}

// newMatchScratch sizes the scratch to the worst case of one file: every rule
// of every check matches. backing therefore never grows during a file, so the
// sub-slices handed out within one file stay valid.
func newMatchScratch(entries []PlanEntry) matchScratch {
	return matchScratch{
		backing: make([]*BoundRule, 0, ruleCount(entries)),
		matched: make([]PlanEntry, 0, len(entries)),
	}
}

// match is matchChecksForFile over the scratch. The result is valid until the
// next call - the caller must run the checks before matching the next file.
func (s *matchScratch) match(entries []PlanEntry, file model.File) []PlanEntry {
	s.backing, s.matched = s.backing[:0], s.matched[:0]
	s.subjects.set(file)
	for _, entry := range entries {
		var rules []*BoundRule
		rules, s.backing = matchRules(entry, &s.subjects, s.backing)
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

// fileItems builds the work list: one item per file with at least
// one matching rule. The items' slices come from two arenas sized once.
func fileItems(entries []PlanEntry, scope Scope, files []model.File) []workItem {
	if len(entries) == 0 {
		return nil
	}
	workItems := make([]workItem, 0, len(files))
	if allUnfiltered(entries) {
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
		for _, entry := range entries {
			var rules []*BoundRule
			rules, ruleArena = matchRules(entry, &subjects, ruleArena)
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

// runFileChecks is the file phase: PDF pre-pass, selection, then the work
// list on a pool of at least two workers. begin gets the item count before any
// check runs.
func runFileChecks(ctx context.Context, sess *Session, entries []PlanEntry, files []model.File, begin func(int) func(int)) []model.Message {
	for _, file := range files {
		sess.addPDF(file)
	}
	workItems := fileItems(entries, ScopeFile, files)
	var tick func(int)
	if begin != nil {
		tick = begin(len(workItems))
	}
	return runItems(ctx, workItems, max(config.MinFileWorkers, runtime.GOMAXPROCS(0)), tick)
}

// archiveTotals decides once, before any worker starts, which archives with
// content work stay out: per type, first fit in RelPath order against the
// type's package total, sizes from os.Stat (a stat error counts as 0).
func archiveTotals(lim config.Limits, stage *secretStage, listEntries, memberEntries []PlanEntry, files []model.File) ([]model.Message, map[string]bool) {
	var counted []model.File
	scratch := newMatchScratch(memberEntries)
	for _, f := range files {
		if f.IsArchive && (len(scratch.match(memberEntries, f)) > 0 || stage != nil && stage.admits(f) != nil ||
			model.ArchiveKindOf(f.Name) == model.ArchiveTarGz && len(listEntries) > 0) {
			counted = append(counted, f)
		}
	}
	slices.SortFunc(counted, func(a, b model.File) int {
		return cmp.Or(strings.Compare(a.RelPath, b.RelPath), strings.Compare(a.Path, b.Path))
	})
	var notes []model.Message
	var refused map[string]bool
	sums := map[model.ArchiveKind]int64{}
	for _, f := range counted {
		kind := model.ArchiveKindOf(f.Name)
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
		if kind == model.ArchiveTarGz && len(listEntries) > 0 {
			what = model.ContentAndNameChecks
		}
		notes = append(notes, model.NewNote(f, what, model.Cause{Reason: model.ReasonArchiveTotal, Name: kind.String(), Limit: limit}))
	}
	return notes, refused
}

func packageTotal(lim config.Limits, kind model.ArchiveKind) int64 {
	switch kind {
	case model.ArchiveZip:
		return lim.MaxSizeZip
	case model.Archive7z:
		return lim.MaxSize7z
	case model.ArchiveTar:
		return lim.MaxSizeTar
	}
	return lim.MaxSizeTarGz
}

func runListChecks(ctx context.Context, sess *Session, lim config.Limits, entries []PlanEntry, files []model.File) []model.Message {
	// No file-list entries: nothing consumes a listing, so skip it. This drops the
	// pass's side effects for these archives - pdf_files member rows, the walk-cap
	// note, the read-failure note - accepted: nothing was scheduled.
	if len(entries) == 0 {
		return []model.Message{}
	}

	// One work item per archive, minus the tar.gz ones: listing those costs a
	// decompression, and the member phase owns their listing (streamListChecks).
	var workItems []workItem
	// One guard around the whole listing: it parses untrusted archive bytes on a worker goroutine.
	run := func(ctx context.Context, archiveFile model.File) []model.Message {
		messages, panicked := safeRun("Processing archive '"+archiveFile.Name+"'", func() []model.Message {
			return archiveFileListChecks(ctx, sess, lim, entries, archiveFile)
		})
		if panicked {
			return archivePanicNotes(archiveFile, entries)
		}
		return messages
	}
	for _, file := range files {
		if file.IsArchive && model.ArchiveKindOf(file.Name) != model.ArchiveTarGz {
			workItems = append(workItems, workItem{File: file, Scope: ScopeArchiveFileList, Run: run})
		}
	}
	return runItems(ctx, workItems, runtime.GOMAXPROCS(0), nil)
}

// archivePanicNotes returns one note on archiveFile per distinct check across
// entryLists.
func archivePanicNotes(archiveFile model.File, entryLists ...[]PlanEntry) []model.Message {
	var notes []model.Message
	for _, entries := range entryLists {
		for _, entry := range entries {
			name := entry.Def.Name
			if slices.ContainsFunc(notes, func(m model.Message) bool { return m.Check == name }) {
				continue
			}
			notes = append(notes, panicNote(archiveFile, name, true))
		}
	}
	return notes
}

func archiveFileListChecks(ctx context.Context, sess *Session, lim config.Limits, entries []PlanEntry, archiveFile model.File) []model.Message {
	var messages []model.Message

	junk := junkOf(entries)
	fileList, stop, err := parsers.ListArchive(ctx, archiveFile, lim, junk.listTest(), sess.pool)
	if err != nil && ctx.Err() != nil {
		return nil // cancelled while waiting for the pool
	}
	if err != nil {
		c := model.Cause{Reason: model.ReasonCorrupt, Level: model.CauseArchive, Err: err}
		if model.IsTransientRead(err) {
			c.Reason, c.Transient = model.ReasonUnreadable, true
		}
		return append(messages, model.NewNote(archiveFile, model.NameChecks, c))
	}
	if stop != 0 {
		// The list is partial by construction: run no checks on it.
		c := model.Cause{Reason: stop, Limit: int64(lim.MaxArchiveMemberCount), Unscanned: true}
		switch stop {
		case model.ReasonUnpackLimit:
			c.Limit = lim.MaxUnpackedSize
		case model.ReasonZipDirectory:
			c.Limit = config.ZipDirectoryMax
		case model.ReasonPool:
			c.Limit = sess.pool.Capacity()
		}
		return append(messages, model.NewNote(archiveFile, model.NameChecks, c))
	}
	messages, checked := memberNameChecks(ctx, sess, entries, archiveFile, fileList)
	if checked {
		junk.listedInFull(archiveFile)
	}
	return messages
}

// memberNameChecks runs the file-list scope over one archive's
// member list, whichever walk produced it.
func memberNameChecks(ctx context.Context, sess *Session, entries []PlanEntry, archiveFile model.File, fileList []model.File) (messages []model.Message, checked bool) {
	// A check that panics on one member likely panics on all of them: its
	// member notes are folded into one per check on the archive, and its
	// findings on the other members are dropped with them.
	var panicked []PlanEntry
	scratch := newMatchScratch(entries)
	for _, archivedFile := range fileList {
		// Stop between archived files once the deadline fired / the caller
		// cancelled.
		if ctx.Err() != nil {
			break
		}
		sess.addPDF(archivedFile)

		for _, entry := range scratch.match(entries, archivedFile) {
			ret, failed := safeRunCheck(ctx, entry, archivedFile, ScopeArchiveFileList)
			if failed {
				if !slices.ContainsFunc(panicked, func(p PlanEntry) bool { return p.Def.Name == entry.Def.Name }) {
					panicked = append(panicked, entry)
				}
				// Its member note is dropped: the fold below emits one per
				// check, on the archive.
				continue
			}
			messages = append(messages, ret...)
		}
	}
	if panicked != nil {
		messages = slices.DeleteFunc(messages, func(m model.Message) bool {
			return slices.ContainsFunc(panicked, func(p PlanEntry) bool { return p.Def.Name == m.Check })
		})
		messages = append(messages, archivePanicNotes(archiveFile, panicked)...)
	}
	return messages, panicked == nil && ctx.Err() == nil
}

// runMemberChecks is the archive-member phase.
func runMemberChecks(ctx context.Context, sess *Session, lim config.Limits, listEntries, memberEntries []PlanEntry, files []model.File) []model.Message {
	var archiveFiles, streamList []model.File
	for _, file := range files {
		if !file.IsArchive {
			continue
		}
		if model.ArchiveKindOf(file.Name) == model.ArchiveTarGz {
			streamList = append(streamList, file)
			continue
		}
		archiveFiles = append(archiveFiles, file)
	}

	// One work list for the whole phase: a stream-list archive's item is the
	// fused walk of both its archive scopes.
	workItems := fileItems(memberEntries, ScopeArchiveMember, archiveFiles)
	if len(streamList) > 0 {
		run := streamListRun(sess, lim, listEntries, memberEntries)
		for _, file := range streamList {
			workItems = append(workItems, workItem{File: file, Scope: ScopeArchiveMember, Run: run})
		}
	}

	// Archive extraction is memory-intensive, so the phase uses a fraction of the
	// CPU budget - and every archive of the phase rides this one runner, so that
	// fraction is the whole phase's concurrent-extraction bound.
	return runItems(ctx, workItems, archiveWorkers(runtime.GOMAXPROCS(0)), nil)
}

// streamListRun is the processing of a stream-list archive's item in the
// archive-member phase: the fused walk of both its archive scopes.
func streamListRun(sess *Session, lim config.Limits, listEntries, memberEntries []PlanEntry) func(context.Context, model.File) []model.Message {
	return func(ctx context.Context, archiveFile model.File) []model.Message {
		// One guard for both scopes: a panic discards this archive's findings
		// as a unit.
		messages, panicked := safeRun("Processing archive '"+archiveFile.Name+"'", func() []model.Message {
			return streamListChecks(ctx, sess, lim, listEntries, memberEntries, archiveFile)
		})
		if panicked {
			return archivePanicNotes(archiveFile, listEntries, memberEntries)
		}
		return messages
	}
}

// streamListChecks runs both archive scopes over one stream-list
// archive, off a single decompression where one member-scope entry admits it.
func streamListChecks(ctx context.Context, sess *Session, lim config.Limits, listEntries, memberEntries []PlanEntry, archiveFile model.File) []model.Message {
	scratch := newMatchScratch(memberEntries)
	matched := scratch.match(memberEntries, archiveFile)
	if len(matched) == 0 {
		if ctx.Err() != nil || len(listEntries) == 0 {
			return nil
		}
		return archiveFileListChecks(ctx, sess, lim, listEntries, archiveFile)
	}

	// The collector rides one walk, so it is used only when exactly one entry
	// matched and a file-list check will read the names.
	maxMembers := lim.MaxArchiveMemberCount
	var collector *model.MemberList
	handed := archiveFile
	if len(matched) == 1 && len(listEntries) > 0 {
		collector = model.NewMemberList(maxMembers)
		handed.MemberNames = collector
	}

	var messages []model.Message
	for _, entry := range matched {
		ret, _ := safeRunCheck(ctx, entry, handed, ScopeArchiveMember)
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
			display := archiveFile.Label()
			for i := range members {
				members[i].ArchiveName = display
			}
			listed, checked := memberNameChecks(ctx, sess, listEntries, archiveFile, members)
			messages = append(messages, listed...)
			if complete && checked {
				junkOf(listEntries).listedInFull(archiveFile)
			}
			switch {
			case collector.Truncated():
				messages = append(messages, model.NewNote(archiveFile, model.NameChecks, model.Cause{Reason: model.ReasonMemberCountStop, Limit: int64(maxMembers)}))
			case collector.Failed():
				messages = append(messages, model.NewNote(archiveFile, model.NameChecks, model.Cause{Reason: model.ReasonListFailed, Transient: transient}))
			case !complete:
				messages = append(messages, model.NewNote(archiveFile, model.NameChecks, model.Cause{Reason: model.ReasonListStopped, Transient: transient}))
			}
			return messages
		}
	}
	// No member list came out of the content walk: it never opened the archive
	// or stopped before its first member.
	if ctx.Err() != nil || len(listEntries) == 0 {
		return messages
	}
	return append(messages, archiveFileListChecks(ctx, sess, lim, listEntries, archiveFile)...)
}

// archiveWorkers sizes the archive-member pass: the CPU budget / ArchiveWorkerDivisor
// (extraction memory is the constraint), at least MinArchiveWorkers, never more than the budget.
func archiveWorkers(procs int) int {
	return min(procs, max(config.MinArchiveWorkers, procs/config.ArchiveWorkerDivisor))
}

func runRepositoryChecks(ctx context.Context, entries []PlanEntry, files []model.File) []model.Message {
	var messages = []model.Message{}
	repo := model.Repository{Files: files}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return messages
		}
		name := entry.Def.Name
		ret, panicked := safeRun("Check "+name, func() []model.Message {
			return stampCheck(entry.Def.RunRepository(ctx, repo, entry.Batch, entry.Rules), name)
		})
		if panicked {
			ret = []model.Message{panicNote(model.Repository{}, name, false)}
		}
		messages = append(messages, ret...)
	}
	return messages
}

// ProgressFunc reports scan progress. It is never called concurrently.
type ProgressFunc func(model.Progress)

// runAll runs every scope of the plan over the collected files and
// returns the messages, the diagnostics and the run's PDF list. A cancelled ctx
// stops the scan at the next cancellation point; the result is then partial.
func runAll(ctx context.Context, logger *model.Logger, plan *Plan, files []model.File, progress ProgressFunc) ([]model.Message, []string, []model.File) {
	if plan == nil {
		panic("checks: runAll requires a compiled *Plan")
	}
	var messages []model.Message
	// The run's own state - its diagnostics, PDF list and the secrets scan's
	// temp directory - lives in the session.
	sess := plan.Begin(logger)
	defer sess.End()
	fileChecks := sess.scope(ScopeFile)
	listChecks := sess.scope(ScopeArchiveFileList)
	memberChecks := sess.scope(ScopeArchiveMember)
	repositoryChecks := sess.scope(ScopeRepository)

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
			if file.IsArchive {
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
						logPanic("Progress callback", r)
					}
				}()
				testsRun = current
				progress(model.Progress{Phase: model.PhaseFileChecks, Current: testsRun, Total: totalTests})
			}
		}
	}
	messages = append(messages, runFileChecks(ctx, sess, fileChecks, files, begin)...)

	if progress != nil {
		progress(model.Progress{Phase: model.PhaseArchiveFileList, Current: testsRun, Total: totalTests, Start: true})
	}
	messages = append(messages, refusals...)
	messages = append(messages, runListChecks(ctx, sess, plan.limits, listChecks, files)...)
	testsRun += archives * len(listChecks)

	if progress != nil {
		progress(model.Progress{Phase: model.PhaseArchiveContent, Current: testsRun, Total: totalTests, Start: true})
	}
	messages = append(messages, runMemberChecks(ctx, sess, plan.limits, listChecks, memberChecks, remaining)...)
	testsRun += archives * len(memberChecks)

	if progress != nil {
		progress(model.Progress{Phase: model.PhaseRepository, Current: testsRun, Total: totalTests, Start: true})
	}
	messages = append(messages, runRepositoryChecks(ctx, repositoryChecks, files)...)
	testsRun += len(repositoryChecks)

	if progress != nil {
		progress(model.Progress{Phase: model.PhaseFinalizing, Current: testsRun, Total: totalTests, Start: true})
	}
	if len(files) == 0 {
		messages = append(messages, model.NewNote(model.Repository{}, model.AllChecks, model.Cause{Reason: model.ReasonNoFiles}))
	}

	// Drained HERE, once, after every phase has returned: each phase's runner
	// joins every worker it started before it returns.
	return messages, logger.Drain(), sess.pdfFiles()
}

// Result is one run's output: what the checks found, and what happened to the
// scan while finding it.
type Result struct {
	// Messages are the findings, metadata checks first (see Run).
	Messages []model.Message
	// Diagnostics are the run's run-wide lines for the operator, in the order
	// they were emitted; no report shows them.
	Diagnostics []string
	// PDFFiles is the run's PDF list (runAll says in which
	// order). It belongs to this run alone: nothing carries it across runs.
	PDFFiles []model.File
	// Transient reports whether any of Messages records something the scan
	// could not read this time, which makes the result unfit for a cache.
	// A message a caller appends afterwards is not counted.
	Transient bool
}

// Run is the single entry point for the checks, shared by the CLI and the
// server. files hold nothing below a junk folder (Plan.JunkFolder); md and
// progress may be nil. A cancelled ctx gives a partial result without a
// marker: the caller reads ctx.Err().
func Run(ctx context.Context, logger *model.Logger, plan *Plan, files []model.File, md *metadata.Package, progress ProgressFunc) Result {
	messages := metadata.Check(md)
	fileMessages, diagnostics, pdfs := runAll(ctx, logger, plan, files, progress)
	messages = append(messages, fileMessages...)
	return Result{
		Messages:    messages,
		Diagnostics: diagnostics,
		PDFFiles:    pdfs,
		Transient:   model.AnyTransient(messages),
	}
}
