package checks

import (
	"context"
	"slices"
	"sync/atomic"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// Session is one analysis run over a Plan. It owns what a run creates and
// must remove when it ends: the temp directory the secrets scan writes its
// copies to, the stage index of what is in it, and what the scans of its
// batches found (secrets_batch.go). Its batches carry the run's diagnostics.
// The Plan stays immutable and shared; a Session is the run's own.
type Session struct {
	scopes [numScopes][]PlanEntry
	spool  *spool       // nil when no enabled rule writes temp copies
	stage  *secretStage // likewise
	scans  []*ruleScan  // one per secrets rule: scans[i] is the stage's gates[i]
	logger *model.Logger
	pool   *parsers.MemoryPool // the run's RAM pool for file content (design-limits 3.1)
	// refused holds the archives over their type's package total, keyed by path:
	// written by archiveTotals before any worker starts, read-only after.
	refused map[string]bool

	// extractions and walks count the top-level containers the run's checks
	// extracted and the archives they walked, while the run has a secrets
	// scan: they show what the checks share (export_test.go reads them).
	extractions, walks atomic.Int64
}

// Begin starts a run that reports its diagnostics to logger. It serves a copy
// of every scope, whose batches - copies too - carry logger, so every check of
// the run reaches it. With no enabled secrets rule no directory is created.
// Otherwise it creates the run's one temp directory, and the batches point at
// the run too. Every secrets rule of the run writes to that one directory.
// Each Begin must be paired with an End.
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

// offerText hands the run the text the keyword check extracted from a
// top-level file under batch - parsers.ExtractText's results - for the secrets
// scan to reuse. It is nil-safe: in a run without a secrets scan the receiver
// is nil, and this nil check is all the keyword check pays.
func (s *Session) offerText(ctx context.Context, batch *Batch, f model.File, text [][]byte, skips []parsers.Skip, ok bool) {
	if s == nil || !ok {
		return
	}
	s.stageText(ctx, batch, f, text, skips)
}

// beginArchive starts staging, for the secrets scan, the members of the
// archive the keyword check walks with it under batch; it is called before the
// walk. nil when the run has no secrets scan, the walk cannot serve it, or no
// secrets rule reads f - and then addMember and endArchive cost a nil check
// each.
func (s *Session) beginArchive(batch *Batch, f model.File) *archiveStage {
	if s == nil {
		return nil
	}
	return s.stageArchive(batch, f)
}

// addMember stages the member the walk has just handed over. A write that
// fills the spool's budget scans the batch first, under ctx.
func (s *Session) addMember(ctx context.Context, a *archiveStage, m parsers.Member) {
	if a == nil {
		return
	}
	a.add(ctx, m)
}

// endArchive ends the staging when the walk stops, for whatever reason, with
// the walk's skips.
func (s *Session) endArchive(ctx context.Context, a *archiveStage, skips []parsers.Skip) {
	if a == nil {
		return
	}
	a.end(ctx, skips)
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
