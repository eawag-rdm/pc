// Package report is the one model of a run's result that every output reads.
// Build turns the engine's messages into it: each file, archive member, the
// repository and each metadata entity once, with its own findings and skips,
// in a fixed order, with the counts defined once.
//
// The model is data only: no JSON tags, no terminal escaping. No naming field
// (Name, Path, Archive) holds an absolute path: a file is named by its path
// relative to the scanned folder (local), its resource name (CKAN) or its path
// inside the archive (members). Message, reason and notice texts are carried
// as the checks wrote them.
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

// Report is one run's result. Every slice in the model is nil when empty
// (Summary.ByPriority, which lists every level, excepted); renderers write []
// for nil.
type Report struct {
	Timestamp  time.Time
	Summary    Summary
	Files      []Subject // top-level files by Path, each archive's members right after it
	Repository Block
	Metadata   []Entity    // first-seen order
	Checks     []Count     // by check name
	Rules      []RuleCount // by rule name
	PDFFiles   []Ref       // in the order of Files
	Errors     []Notice    // input order
	Warnings   []Notice    // input order
}

// Subject is a file or an archive member. Archive is empty for a top-level
// file; for a member it is the archive's path and Path is the path inside it.
type Subject struct {
	Name, Path, Archive string
	Findings            []Finding // by Check, then in the order the check reported them
	Skipped             []Skip    // by Check, then Reason
}

// Block is the repository's own findings and skips.
type Block struct {
	Findings []Finding
	Skipped  []Skip
}

// Finding is one failed check. Rules names the rules it matched; it is the
// report's own copy, shared by all findings of the same rules, and must not
// be written to. Priority is the most urgent of those rules' priorities;
// model.DefaultPriority without a rule, checks.MetadataPriority for metadata.
type Finding struct {
	Check, Message string
	Rules          []string
	Priority       model.Priority
}

// Skip is a check that did not run (or not in full) on its subject.
type Skip struct {
	Check, Reason string
}

// Entity is a metadata entity (a package or a resource) and its findings.
type Entity struct {
	Kind, Name string
	Findings   []Finding
}

// Count is the number of findings of one check over files, members and the
// repository.
type Count struct {
	Check    string
	Findings int
}

// RuleCount is the number of findings that name a rule, with the rule's own
// data from checks.RuleInfo.
type RuleCount struct {
	Rule, Check string
	Findings    int
	Priority    model.Priority
	Message     string
}

// PriorityCount is the number of findings of one priority.
type PriorityCount struct {
	Priority model.Priority
	Findings int
}

// Ref names a file the way Subject does, without findings.
type Ref struct {
	Name, Path, Archive string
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
	Message, Timestamp  string
	Name, Path, Archive string
}

// Summary holds the counts every output shows. Files counts the collected
// files without directories; FilesWithFindings and FilesSkipped count
// top-level files, a member counting for its archive, never a directory.
// FileFindings counts the findings of every subject, directories included.
// ByPriority counts all findings per priority, every level most urgent first;
// it adds up to FileFindings + RepositoryFindings + MetadataFindings.
type Summary struct {
	Files, FilesWithFindings, FileFindings, RepositoryFindings, MetadataFindings, FilesSkipped int

	ByPriority []PriorityCount
}

// key identifies a subject while building: a top-level file by its absolute
// path, a member by its container's absolute path and its path inside it.
// It is never exposed.
type key struct {
	path, member string
	inArchive    bool
}

// place is where a file sorts: by its top-level path (the archive's for a
// member), case-insensitive first, then exact; then by the absolute path, so
// two CKAN resources of one name keep a fixed order and each archive's members
// stay with it; then the archive itself before its members, the members by
// their path the same way.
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
	r := &Report{Timestamp: now}
	// Most runs have about one subject per file: a hint, not a bound.
	b := &builder{files: files, index: make(map[key]int, len(files)), entries: make([]entry, 0, len(files)), info: rules}
	var entities map[*checks.MetaEntity]int

	for i := range msgs {
		m := &msgs[i]
		file, isFile := m.Source.(model.File)
		switch {
		case isFile && m.Skipped:
			e := b.subject(file)
			e.Skipped = append(e.Skipped, Skip{Check: checkName(m), Reason: m.Content})
		case isFile:
			e := b.subject(file)
			e.Findings = append(e.Findings, b.finding(m))
		case m.Skipped:
			// The repository's own skips, and any skip without a file.
			r.Repository.Skipped = append(r.Repository.Skipped, Skip{Check: checkName(m), Reason: m.Content})
		default:
			ent, ok := m.Source.(*checks.MetaEntity)
			if !ok {
				// model.Repository, or a source no check produces today: as
				// in the old JSON, it is the repository's.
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
	withSkips := make(map[string]bool)
	if len(order) > 0 {
		r.Files = make([]Subject, 0, len(order))
	}
	for _, j := range order {
		e := &b.entries[j]
		sortSubject(e.Findings, e.Skipped)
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
	}
	r.Summary.FilesWithFindings, r.Summary.FilesSkipped = len(withFindings), len(withSkips)

	sortSubject(r.Repository.Findings, r.Repository.Skipped)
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

// checkName is m's check, "Unknown" when it has none (as the old JSON names it).
func checkName(m *model.Message) string {
	if m.TestName == "" {
		return "Unknown"
	}
	return m.TestName
}

// finding is m as a Finding. Its Rules is a copy: the message's slice belongs
// to the compiled plan, which the server reuses across analyses. Each
// distinct slice is copied, and its priority worked out, once, so the
// findings of one rule share the copy.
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
// the order the check reported them), and its skips by check and reason.
func sortSubject(fs []Finding, ss []Skip) {
	slices.SortStableFunc(fs, func(x, y Finding) int { return cmp.Compare(x.Check, y.Check) })
	slices.SortFunc(ss, func(x, y Skip) int {
		if c := cmp.Compare(x.Check, y.Check); c != 0 {
			return c
		}
		return cmp.Compare(x.Reason, y.Reason)
	})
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
	var e entry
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

// relative is name as a naming field holds it. A relative path or name is
// untrusted text (a CKAN resource name, an archive member path) and can be
// absolute; that would expose where a file lives, so it is cut to its base
// name.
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
	if len(pdfs) == 0 {
		return nil
	}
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
