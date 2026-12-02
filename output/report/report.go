// Package report is the one model of a run's result that every output reads.
package report

import (
	"cmp"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/model"
)

// Report is one run's result and, with json tags, the JSON document's layout
// (docs/content/docs/output.md). Build makes every list non-nil, so the JSON
// writes [] for an empty one; Finding.Rules alone stays nil without rules.
type Report struct {
	Timestamp  time.Time   `json:"-"` // output/json writes it in UTC
	Summary    Summary     `json:"summary"`
	Files      []Subject   `json:"files"` // top-level files by Path, each archive's members right after it
	Repository Block       `json:"repository"`
	Metadata   []Entity    `json:"metadata"`  // first-seen order
	Checks     []Count     `json:"checks"`    // by check name
	Rules      []RuleCount `json:"rules"`     // by rule name
	PDFFiles   []Ref       `json:"pdf_files"` // in the order of Files
	Errors     []Notice    `json:"errors"`    // input order
	Warnings   []Notice    `json:"warnings"`  // input order
}

// Subject is a file or an archive member. Archive is empty for a top-level
// file; for a member it is the archive's path and Path is the path inside it.
type Subject struct {
	Name       string    `json:"name"`
	Path       string    `json:"path"`
	Archive    string    `json:"archive,omitempty"`
	Findings   []Finding `json:"findings"`   // by Check, then in the order the check reported them
	Skipped    []Note    `json:"skipped"`    // by Check, then Reason
	Incomplete []Note    `json:"incomplete"` // as Skipped
}

// Block is the repository's own findings and notes.
type Block struct {
	Findings   []Finding `json:"findings"`
	Skipped    []Note    `json:"skipped"`
	Incomplete []Note    `json:"incomplete"`
}

// Finding is one failed check.
type Finding struct {
	Check    string         `json:"check"`
	Rules    []string       `json:"rules,omitempty"`
	Priority model.Priority `json:"priority"`
	Message  string         `json:"message"`
}

// Note says that something was not checked on its subject (Skipped) or only
// in part (Incomplete). Type is model.Message.Type; Check is empty for a note
// of the engine or a setting; Reason is the note's sentence.
type Note struct {
	Type   string `json:"type"`
	Check  string `json:"check,omitempty"`
	Reason string `json:"reason"`
}

// Entity is a metadata entity (a package or a resource) and its findings.
type Entity struct {
	Kind     string    `json:"kind"`
	Name     string    `json:"name"`
	Findings []Finding `json:"findings"`
}

// Count is the number of findings of one check over files, members and the
// repository.
type Count struct {
	Check    string `json:"check"`
	Findings int    `json:"findings"`
}

// RuleCount is the number of findings that name a rule, with the rule's own
// data from checks.RuleInfo.
type RuleCount struct {
	Rule     string         `json:"rule"`
	Check    string         `json:"check"`
	Priority model.Priority `json:"priority"`
	Findings int            `json:"findings"`
	Message  string         `json:"message,omitempty"`
}

// PriorityCount is the number of findings of one priority.
type PriorityCount struct {
	Priority model.Priority `json:"priority"`
	Findings int            `json:"findings"`
}

// Ref names a file the way Subject does, without findings.
type Ref struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Archive string `json:"archive,omitempty"`
}

// Label is how every output names a file: its path, a member as
// "<archive> > <path>".
func Label(archive, path string) string {
	if archive != "" {
		return archive + " > " + path
	}
	return path
}

// Notice is a diagnostic about the run. Name, Path and Archive name the file
// it concerns the way Subject does; a diagnostic that knows only the file's
// display name has just Name, a run-wide one none.
type Notice struct {
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
	Name      string `json:"name,omitempty"`
	Path      string `json:"path,omitempty"`
	Archive   string `json:"archive,omitempty"`
}

// Summary holds the counts every output shows.
type Summary struct {
	Files              int `json:"files"`
	FilesWithFindings  int `json:"files_with_findings"`
	FileFindings       int `json:"file_findings"`
	RepositoryFindings int `json:"repository_findings"`
	MetadataFindings   int `json:"metadata_findings"`
	FilesSkipped       int `json:"files_skipped"`
	FilesIncomplete    int `json:"files_incomplete"`

	ByPriority []PriorityCount `json:"by_priority"`
}

// key identifies a subject while building: a top-level file by its absolute
// path, a member by its container's absolute path and its path inside it.
// It is never exposed.
type key struct {
	path, member string
	inArchive    bool
}

// place is where a file sorts: by its top-level path (the archive's for a
// member), case-insensitive first, then exact.
type place struct {
	topFold, top, abs string
	inArchive         bool
	fold, member      string
}

func (a *place) compare(b *place) int {
	if c := cmp.Compare(a.topFold, b.topFold); c != 0 {
		return c
	}
	if c := cmp.Compare(a.top, b.top); c != 0 {
		return c
	}
	if c := cmp.Compare(a.abs, b.abs); c != 0 {
		return c
	}
	if a.inArchive != b.inArchive {
		if a.inArchive {
			return 1
		}
		return -1
	}
	if c := cmp.Compare(a.fold, b.fold); c != 0 {
		return c
	}
	return cmp.Compare(a.member, b.member)
}

type entry struct {
	place
	Subject
	dir bool // a directory entry: listed, but not counted as a file
}

// archive is an archive's relative path and its case fold, shared by all of
// its members.
type archive struct {
	rel, fold string
}

type builder struct {
	files    []model.File
	archives map[string]*archive // absolute path -> archive; built on first use
	index    map[key]int
	entries  []entry
	info     map[string]checks.RuleInfo // Build's rules argument
	rules    map[*string]ruleSet        // first element of a message's Rules -> the report's copy
}

// ruleSet is the report's copy of a message's Rules and their priority.
type ruleSet struct {
	names    []string
	priority model.Priority
}

// Build makes the report. files is the collected file list; pdfs the PDFs the
// run saw; rules the rules' own data by rule name (checks.Plan.RuleInfo; nil:
// none). Build only reads rules. now is the report's timestamp.
func Build(msgs []model.Message, diags []model.Diagnostic, files []model.File, pdfs []model.File, rules map[string]checks.RuleInfo, now time.Time) *Report {
	r := &Report{Timestamp: now, Repository: Block{Findings: []Finding{}, Skipped: []Note{}, Incomplete: []Note{}},
		Metadata: []Entity{}, Checks: []Count{}, Rules: []RuleCount{}, Errors: []Notice{}, Warnings: []Notice{}}
	// Most runs have about one subject per file: a hint, not a bound.
	b := &builder{files: files, index: make(map[key]int, len(files)), entries: make([]entry, 0, len(files)), info: rules}
	var entities map[*checks.MetaEntity]int

	for i := range msgs {
		m := &msgs[i]
		file, isFile := m.Source.(model.File)
		switch {
		case isFile && m.Kind != model.Finding:
			e := b.subject(file)
			addNote(&e.Skipped, &e.Incomplete, m)
		case isFile:
			e := b.subject(file)
			e.Findings = append(e.Findings, b.finding(m))
		case m.Kind != model.Finding:
			// The repository's own notes, and any note without a file.
			addNote(&r.Repository.Skipped, &r.Repository.Incomplete, m)
		default:
			ent, ok := m.Source.(*checks.MetaEntity)
			if !ok {
				// model.Repository, or a source no check produces today: it is
				// the repository's.
				r.Repository.Findings = append(r.Repository.Findings, b.finding(m))
				continue
			}
			if entities == nil {
				entities = make(map[*checks.MetaEntity]int)
			}
			idx, seen := entities[ent]
			if !seen {
				idx = len(r.Metadata)
				entities[ent] = idx
				r.Metadata = append(r.Metadata, Entity{Kind: ent.Kind, Name: ent.Name})
			}
			f := b.finding(m)
			f.Priority = checks.MetadataPriority
			r.Metadata[idx].Findings = append(r.Metadata[idx].Findings, f)
			r.Summary.MetadataFindings++
		}
	}

	order := make([]int, len(b.entries))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(x, y int) int { return b.entries[x].compare(&b.entries[y].place) })

	checks := make(map[string]int)
	ruleCounts := make(map[string]*RuleCount)
	byPriority := make(map[model.Priority]int)
	count := func(fs []Finding) {
		for _, f := range fs {
			checks[f.Check]++
			byPriority[f.Priority]++
			for _, name := range f.Rules {
				rc := ruleCounts[name]
				if rc == nil {
					rc = &RuleCount{Rule: name, Check: f.Check, Priority: b.priority(name), Message: b.info[name].Message}
					ruleCounts[name] = rc
				}
				rc.Findings++
			}
		}
	}

	// A file counts once, for itself and all of its members: by its absolute
	// path, which a member shares with its archive. A directory is no file.
	withFindings := make(map[string]bool, len(files))
	withSkips, withParts := make(map[string]bool), make(map[string]bool)
	r.Files = make([]Subject, 0, len(order))
	for _, j := range order {
		e := &b.entries[j]
		sortSubject(e.Findings, e.Skipped, e.Incomplete)
		r.Files = append(r.Files, e.Subject)
		count(e.Findings)
		r.Summary.FileFindings += len(e.Findings)
		if e.dir {
			continue
		}
		if len(e.Findings) > 0 {
			withFindings[e.abs] = true
		}
		if len(e.Skipped) > 0 {
			withSkips[e.abs] = true
		}
		if len(e.Incomplete) > 0 {
			withParts[e.abs] = true
		}
	}
	r.Summary.FilesWithFindings, r.Summary.FilesSkipped, r.Summary.FilesIncomplete = len(withFindings), len(withSkips), len(withParts)

	sortSubject(r.Repository.Findings, r.Repository.Skipped, r.Repository.Incomplete)
	count(r.Repository.Findings)
	r.Summary.RepositoryFindings = len(r.Repository.Findings)

	for _, e := range r.Metadata {
		for _, f := range e.Findings {
			byPriority[f.Priority]++
		}
	}
	for _, p := range model.Priorities() {
		r.Summary.ByPriority = append(r.Summary.ByPriority, PriorityCount{Priority: p, Findings: byPriority[p]})
	}

	for _, f := range files {
		if !f.IsDir {
			r.Summary.Files++
		}
	}

	for name, n := range checks {
		r.Checks = append(r.Checks, Count{Check: name, Findings: n})
	}
	slices.SortFunc(r.Checks, func(x, y Count) int { return cmp.Compare(x.Check, y.Check) })
	for _, rc := range ruleCounts {
		r.Rules = append(r.Rules, *rc)
	}
	slices.SortFunc(r.Rules, func(x, y RuleCount) int { return cmp.Compare(x.Rule, y.Rule) })

	r.PDFFiles = b.refs(pdfs)

	for _, d := range diags {
		n := Notice{Message: d.Message, Timestamp: d.Timestamp, Name: relative(d.Subject)}
		if d.File != nil {
			_, n.Name, n.Path, n.Archive = b.locate(*d.File)
		}
		switch d.Level {
		case model.DiagError:
			r.Errors = append(r.Errors, n)
		case model.DiagWarning:
			r.Warnings = append(r.Warnings, n)
		}
	}
	return r
}

// addNote adds note m to incomplete if it is a warning, else to skipped.
func addNote(skipped, incomplete *[]Note, m *model.Message) {
	to := skipped
	if m.Kind == model.Warning {
		to = incomplete
	}
	*to = append(*to, Note{Type: m.Type(), Check: m.TestName, Reason: m.Content})
}

// checkName is m's check, "Unknown" when it has none.
func checkName(m *model.Message) string {
	if m.TestName == "" {
		return "Unknown"
	}
	return m.TestName
}

// finding is m as a Finding. Its Rules is a copy: the message's slice belongs
// to the compiled plan, which the server reuses across analyses.
func (b *builder) finding(m *model.Message) Finding {
	f := Finding{Check: checkName(m), Message: m.Content, Priority: model.DefaultPriority}
	if len(m.Rules) > 0 {
		if b.rules == nil {
			b.rules = make(map[*string]ruleSet)
		}
		rs, ok := b.rules[&m.Rules[0]]
		if !ok || len(rs.names) != len(m.Rules) {
			rs = ruleSet{names: slices.Clip(slices.Clone(m.Rules)), priority: b.priority(m.Rules[0])}
			for _, name := range m.Rules[1:] {
				rs.priority = min(rs.priority, b.priority(name))
			}
			b.rules[&m.Rules[0]] = rs
		}
		f.Rules, f.Priority = rs.names, rs.priority
	}
	return f
}

// priority is the rule's priority; model.DefaultPriority for a rule the plan
// does not know. Plan.RuleInfo gives every declared rule one, so the fallback
// only serves callers that build the rules argument by hand: tests.
func (b *builder) priority(rule string) model.Priority {
	if p := b.info[rule].Priority; p != model.PriorityNone {
		return p
	}
	return model.DefaultPriority
}

// sortSubject orders a subject's findings by check, keeping each check's own
// order (the engine runs one check on one subject on one goroutine, so that is
// the order the check reported them), and its notes by check and reason.
func sortSubject(fs []Finding, notes ...[]Note) {
	slices.SortStableFunc(fs, func(x, y Finding) int { return cmp.Compare(x.Check, y.Check) })
	for _, ns := range notes {
		slices.SortFunc(ns, func(x, y Note) int {
			if c := cmp.Compare(x.Check, y.Check); c != 0 {
				return c
			}
			return cmp.Compare(x.Reason, y.Reason)
		})
	}
}

// subject returns f's entry, adding it on first sight. The pointer is valid
// until the next call.
func (b *builder) subject(f model.File) *entry {
	k := key{path: f.Path}
	if f.ArchiveName != "" {
		k.member, k.inArchive = f.RelPath, true
	}
	if i, ok := b.index[k]; ok {
		return &b.entries[i]
	}
	e := entry{Subject: Subject{Findings: []Finding{}, Skipped: []Note{}, Incomplete: []Note{}}}
	e.place, e.Name, e.Path, e.Archive = b.locate(f)
	e.dir = f.IsDir
	b.index[k] = len(b.entries)
	b.entries = append(b.entries, e)
	return &b.entries[len(b.entries)-1]
}

// locate is where f sorts and how it is named.
func (b *builder) locate(f model.File) (p place, name, rel, arch string) {
	p.abs = f.Path
	if f.ArchiveName == "" {
		p.top, p.topFold = f.RelPath, strings.ToLower(f.RelPath)
		return p, relative(f.GetDisplayName()), relative(f.RelPath), ""
	}
	a := b.archive(f)
	p.top, p.topFold = a.rel, a.fold
	p.inArchive, p.member, p.fold = true, f.RelPath, strings.ToLower(f.RelPath)
	return p, relative(path.Base(f.RelPath)), relative(f.RelPath), a.rel
}

// relative is name as a naming field holds it.
func relative(name string) string {
	if !path.IsAbs(name) {
		return name
	}
	return strings.TrimPrefix(path.Base(name), "/")
}

// archive is member m's archive: its RelPath among the collected files.
func (b *builder) archive(m model.File) *archive {
	if b.archives == nil {
		b.archives = make(map[string]*archive)
		for _, f := range b.files {
			if f.ArchiveName == "" {
				b.archives[f.Path] = &archive{rel: relative(f.RelPath)}
			}
		}
	}
	a := b.archives[m.Path]
	if a == nil {
		// The archive is not among the collected files: only a caller that
		// passes an incomplete file list gets here. Its display name is the
		// best relative name left, and it is never a path.
		a = &archive{rel: relative(m.ArchiveName)}
		b.archives[m.Path] = a
	}
	if a.fold == "" {
		a.fold = strings.ToLower(a.rel)
	}
	return a
}

// refs names pdfs as Build names subjects, in the same order.
func (b *builder) refs(pdfs []model.File) []Ref {
	type ref struct {
		place
		Ref
	}
	rs := make([]ref, len(pdfs))
	for i, f := range pdfs {
		rs[i].place, rs[i].Name, rs[i].Path, rs[i].Archive = b.locate(f)
	}
	slices.SortFunc(rs, func(x, y ref) int { return x.compare(&y.place) })
	out := make([]Ref, len(rs))
	for i := range rs {
		out[i] = rs[i].Ref
	}
	return out
}
