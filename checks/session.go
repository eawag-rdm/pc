package checks

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// Session is one analysis run over a Plan.
type Session struct {
	scopes [numScopes][]PlanEntry
	spool  *spool       // nil when no enabled rule writes temp copies
	stage  *secretStage // likewise
	scans  []*ruleScan  // one per secrets rule: scans[i] is the stage's gates[i]
	logger *model.Logger
	pool   *parsers.MemoryPool // the run's RAM pool for file content
	// refused holds the archives over their type's package total, keyed by path:
	// written by archiveTotals before any worker starts, read-only after.
	refused map[string]bool

	// extractions and walks count the top-level containers the run's checks
	// extracted and the archives they walked, while the run has a secrets
	// scan: they show what the checks share (export_test.go reads them).
	extractions, walks atomic.Int64
}

// Begin starts a run that reports its diagnostics to logger. Pair every Begin
// with an End: it may create the run's temp directory.
func (p *Plan) Begin(logger *model.Logger) *Session {
	s := &Session{scopes: p.scopes, logger: logger}
	var junk *junkRun
	if p.junkMembers != nil {
		junk = &junkRun{test: p.junkMembers}
	}
	spools := p.spools()
	s.pool = parsers.NewMemoryPool(p.limits.PoolCapacity(spools))
	if spools {
		s.stage = p.newSecretStage()
		for _, g := range s.stage.gates {
			s.addScan(g.rule.secrets)
		}
		s.spool = newSpool(p.limits.SpoolBudget(), s.flushBatch)
	}
	for sc, entries := range p.scopes {
		if len(entries) == 0 {
			continue
		}
		copied := slices.Clone(entries)
		for i := range copied {
			var batch Batch
			if copied[i].Batch != nil {
				batch = *copied[i].Batch
			}
			batch.logger = logger
			batch.pool = s.pool
			batch.junk = junk
			if spools {
				batch.run = s
			}
			copied[i].Batch = &batch
		}
		s.scopes[sc] = copied
	}
	if p.onBegin != nil {
		p.onBegin(s)
	}
	return s
}

// spools reports whether some rule of the plan writes temp copies.
func (p *Plan) spools() bool {
	for _, entries := range p.scopes {
		for i := range entries {
			if slices.ContainsFunc(entries[i].Rules, func(r *BoundRule) bool { return r.secrets != nil }) {
				return true
			}
		}
	}
	return false
}

// newSecretStage is the run's empty stage, with what the secrets side reads:
// one gate per enabled secrets rule, the limits its walks run under, and
// whether every rule wants every member of an archive.
func (p *Plan) newSecretStage() *secretStage {
	st := &secretStage{wantsAllMembers: true, files: map[string]*stagedFile{}, archives: map[string]*stagedFile{}}
	for _, entry := range p.scopes[ScopeRepository] {
		if entry.Batch == nil {
			continue // a hand-built entry: its rules share nothing
		}
		for _, r := range entry.Rules {
			if r.secrets == nil {
				continue
			}
			limit, _ := secretSizeLimit(*r.secrets, entry.Batch.limits.MaxFileSize)
			st.gates = append(st.gates, secretGate{rule: r, limit: limit})
			st.limits = entry.Batch.limits // one entry per check: the same for every rule
			// The selector is also the rule's member filter.
			st.wantsAllMembers = st.wantsAllMembers && r.sel.Unfiltered()
		}
	}
	return st
}

// offerText hands the run the text the keyword check extracted from a top-level
// file under batch - parsers.ExtractText's results - for the secrets scan to
// reuse.
func (s *Session) offerText(ctx context.Context, batch *Batch, f model.File, text [][]byte, skips []parsers.Skip, ok bool) {
	if s == nil || !ok {
		return
	}
	s.stageText(ctx, batch, f, text, skips)
}

// scope returns the bound rules of one dispatch scope for this run, grouped
// by check: Plan.scope, with the run's diagnostics on every batch, and the run
// itself when it writes temp copies.
func (s *Session) scope(sc Scope) []PlanEntry {
	return s.scopes[sc]
}

// End removes the run's temp directory. Call it once every check of the run
// has returned. It is idempotent, and safe beside RemoveScanTempDirs.
func (s *Session) End() {
	if s.spool != nil {
		s.spool.remove()
	}
}

// diagSink is the diagnostic state of one scan: the run's logger, the rule
// report and the PDF list. A sink is never nil.
type diagSink struct {
	logger *model.Logger
	rules  *ruleReport
	pdfs   fileTracker
}

// fileTracker lists the files named like PDFs, in the order they were added.
// Its zero value is ready to use. Each run owns one (the engine's run state in
// diagSink); it is safe for concurrent use.
type fileTracker struct {
	// files is unexported on purpose: it is mutated under mu, so an exported
	// field would be a racy bypass of snapshotFiles.
	files []model.File
	mu    sync.Mutex
}

// addFileIfPDF records file if its name ends in ".pdf", ignoring case. A
// member is recorded as the File the walk built for it, ArchiveName and all.
func (ft *fileTracker) addFileIfPDF(file model.File) {
	if !strings.EqualFold(file.Suffix, ".pdf") && !parsers.HasSuffixFold(file.Name, ".pdf") {
		return
	}
	ft.mu.Lock()
	ft.files = append(ft.files, file)
	ft.mu.Unlock()
}

// snapshotFiles returns a copy of the tracked files taken under the tracker's
// lock. It is the only way out of the tracker: ft.files is mutated under ft.mu
// by addFileIfPDF, so any unsynchronized read would be a data race.
func (ft *fileTracker) snapshotFiles() []model.File {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	return append([]model.File(nil), ft.files...)
}
