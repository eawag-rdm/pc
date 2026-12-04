package checks

import (
	"slices"
	"strings"
	"sync"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// Session is one analysis run over a Plan: the run's state, shared by its workers.
type Session struct {
	scopes [numScopes][]PlanEntry
	state  runState // what a check keeps for the run; nil when none keeps any
	logger *model.Logger
	pool   *parsers.MemoryPool // the run's RAM pool for file content
	// refused holds the archives over their type's package total, keyed by path:
	// written by archiveTotals before any worker starts, read-only after.
	refused map[string]bool

	pdfMu sync.Mutex
	pdfs  []model.File // the files named like PDFs, in the order added; under pdfMu
}

// runState is what one check keeps for a whole run. reads says whether the check
// reads the archive's content, which then counts toward the package totals.
type runState interface {
	reads(archive model.File) bool
	end()
}

// begin starts a run that reports its diagnostics to logger. Pair every begin
// with an end, which releases what a check's run state holds.
func (p *Plan) begin(logger *model.Logger) *Session {
	s := &Session{scopes: p.scopes, logger: logger}
	var junk *junkRun
	if p.junkMembers != nil {
		junk = &junkRun{test: p.junkMembers}
	}
	for _, entry := range p.scopes[ScopeRepository] {
		if entry.Def.start != nil {
			s.state = entry.Def.start(s, entry)
		}
	}
	s.pool = parsers.NewMemoryPool(p.limits.PoolCapacity(s.state != nil))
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
			batch.run = s.state
			copied[i].Batch = &batch
		}
		s.scopes[sc] = copied
	}
	return s
}

// scope returns the bound rules of one dispatch scope for this run, grouped
// by check: the plan's entries, with the run's diagnostics on every batch, and
// the run state a check keeps.
func (s *Session) scope(sc Scope) []PlanEntry {
	return s.scopes[sc]
}

// end ends the run state a check kept. Call it once every check of the run has
// returned. It is idempotent, and safe beside RemoveTempDirs.
func (s *Session) end() {
	if s.state != nil {
		s.state.end()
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
