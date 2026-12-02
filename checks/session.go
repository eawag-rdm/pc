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

// Session is one analysis run over a Plan: the run's state, shared by its workers.
type Session struct {
	scopes [numScopes][]PlanEntry
	spool  *spool       // nil when no enabled rule writes temp copies
	stage  *secretStage // likewise
	scans  []*ruleScan  // one per secrets rule: scans[i] is the stage's gates[i]
	logger *model.Logger
	rules  *ruleReport         // what the rule configuration did in this run
	pool   *parsers.MemoryPool // the run's RAM pool for file content
	// refused holds the archives over their type's package total, keyed by path:
	// written by archiveTotals before any worker starts, read-only after.
	refused map[string]bool

	pdfMu sync.Mutex
	pdfs  []model.File // the files named like PDFs, in the order added; under pdfMu

	// extractions and walks count the top-level containers the checks extracted
	// and the archives they walked under a secrets scan (export_test.go reads them).
	extractions, walks atomic.Int64
}

// Begin starts a run that reports its diagnostics to logger. Pair every Begin
// with an End: it may create the run's temp directory.
func (p *Plan) Begin(logger *model.Logger) *Session {
	s := &Session{scopes: p.scopes, logger: logger, rules: newRuleReport(p)}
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
func (s *Session) offerText(ctx context.Context, batch *Batch, f model.File, text [][]byte, skips []model.Cause, ok bool) {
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

// addPDF records file if its name or suffix ends in ".pdf", ignoring case. A
// member is recorded as the File the walk built for it, ArchiveName and all.
func (s *Session) addPDF(file model.File) {
	if !strings.EqualFold(file.Suffix, ".pdf") && !parsers.HasSuffixFold(file.Name, ".pdf") {
		return
	}
	s.pdfMu.Lock()
	s.pdfs = append(s.pdfs, file)
	s.pdfMu.Unlock()
}

// pdfFiles returns a copy of the PDF list, taken under pdfMu: workers append
// to it, so this is the only safe way to read it.
func (s *Session) pdfFiles() []model.File {
	s.pdfMu.Lock()
	defer s.pdfMu.Unlock()
	return append([]model.File(nil), s.pdfs...)
}
