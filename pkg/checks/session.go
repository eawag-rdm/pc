package checks

import "slices"

// Session is one analysis run over a Plan. It owns what a run creates and
// must remove when it ends: the temp directory the secrets scan writes its
// copies to. The Plan stays immutable and shared; a Session is the run's own.
type Session struct {
	scopes [NumScopes][]PlanEntry
	spool  *spool // nil when no enabled rule writes temp copies
}

// Begin starts a run. With no enabled secrets rule it serves the plan's own
// entries: nothing is copied and no directory is created. Otherwise it
// creates the run's one temp directory and serves a copy of each scope that
// holds a spooling entry, whose batch - a copy too - points at it. Every
// secrets rule of the run writes to that one directory. Each Begin must be
// paired with an End.
func (p *Plan) Begin() *Session {
	s := &Session{scopes: p.scopes}
	for sc, entries := range p.scopes {
		var copied []PlanEntry
		for i := range entries {
			if !slices.ContainsFunc(entries[i].Rules, func(r *BoundRule) bool { return r.spools }) {
				continue
			}
			if s.spool == nil {
				s.spool = newSpool()
			}
			if copied == nil {
				copied = slices.Clone(entries)
				s.scopes[sc] = copied
			}
			var batch Batch
			if entries[i].Batch != nil {
				batch = *entries[i].Batch
			}
			batch.spool = s.spool
			copied[i].Batch = &batch
		}
	}
	return s
}

// Scope returns the bound rules of one dispatch scope for this run, grouped
// by check: Plan.Scope, with the run's spool on the secrets scan's batch.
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
