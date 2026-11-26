package checks

import (
	"context"
	"slices"
	"sync/atomic"

	"github.com/eawag-rdm/pc/pkg/readers"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// Session is one analysis run over a Plan. It owns what a run creates and
// must remove when it ends: the temp directory the secrets scan writes its
// copies to, and the stage index of what is in it. The Plan stays immutable
// and shared; a Session is the run's own.
type Session struct {
	scopes [NumScopes][]PlanEntry
	spool  *spool       // nil when no enabled rule writes temp copies
	stage  *secretStage // likewise

	// extractions and walks count the top-level containers the run's checks
	// extracted and the archives they walked, while the run has a secrets
	// scan: they show what the checks share (export_test.go reads them).
	extractions, walks atomic.Int64
}

// Begin starts a run. With no enabled secrets rule it serves the plan's own
// entries: nothing is copied and no directory is created. Otherwise it
// creates the run's one temp directory and serves a copy of every scope,
// whose batches - copies too - point at the run, so every check of the run
// reaches it. Every secrets rule of the run writes to that one directory.
// Each Begin must be paired with an End.
func (p *Plan) Begin() *Session {
	s := &Session{scopes: p.scopes}
	if p.spools() {
		s.spool = newSpool()
		s.stage = p.newSecretStage()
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
				batch.run = s
				copied[i].Batch = &batch
			}
			s.scopes[sc] = copied
		}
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
// one gate per enabled secrets rule, and the limits it extracts under.
func (p *Plan) newSecretStage() *secretStage {
	st := &secretStage{files: map[string]*stagedFile{}}
	for _, entry := range p.scopes[ScopeRepository] {
		if entry.Batch == nil {
			continue // a hand-built entry: its rules share nothing
		}
		for _, r := range entry.Rules {
			if r.secrets == nil {
				continue
			}
			limit, _ := secretSizeLimit(*r.secrets, entry.Batch.maxContentScan)
			st.gates = append(st.gates, secretGate{rule: r, limit: limit})
			st.limits = entry.Batch.limits // one entry per check: the same for every rule
		}
	}
	return st
}

// offerText hands the run the text the keyword check extracted from a
// top-level file under batch - extractFileText's results - for the secrets
// scan to reuse. It is nil-safe: in a run without a secrets scan the receiver
// is nil, and this nil check is all the keyword check pays.
func (s *Session) offerText(ctx context.Context, batch *Batch, f structs.File, text fileText, skips []readers.Skip, ok bool) {
	if s == nil || !ok {
		return
	}
	s.stageText(ctx, batch, f, text, skips)
}

// Scope returns the bound rules of one dispatch scope for this run, grouped
// by check: Plan.Scope, with the run on every batch when it writes temp copies.
func (s *Session) Scope(sc Scope) []PlanEntry {
	return s.scopes[sc]
}

// End removes the run's temp directory. Call it once every check of the run
// has returned. It is idempotent, and safe beside RemoveScanTempDirs.
func (s *Session) End() {
	if s.spool != nil {
		s.spool.remove()
	}
}
