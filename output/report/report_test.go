package report

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/outputtest"
)

var now = time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)

// TestBuildOrderIndependent: the order of the subjects, of the checks within
// a subject, and the counts do not depend on the order the engine's messages
// and the files arrive in.
func TestBuildOrderIndependent(t *testing.T) {
	f := outputtest.Build()
	want := Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, now)
	md := 0
	for md < len(f.Messages) {
		if _, ok := f.Messages[md].Source.(*checks.MetaEntity); !ok {
			break
		}
		md++
	}
	if md != 2 {
		t.Fatalf("fixture: %d leading metadata messages, want 2", md)
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 20 {
		msgs := slices.Clone(f.Messages)
		files := slices.Clone(f.Files)
		pdfs := slices.Clone(f.PDFs)
		engine := msgs[md:]
		rng.Shuffle(len(engine), func(a, b int) { engine[a], engine[b] = engine[b], engine[a] })
		rng.Shuffle(len(files), func(a, b int) { files[a], files[b] = files[b], files[a] })
		rng.Shuffle(len(pdfs), func(a, b int) { pdfs[a], pdfs[b] = pdfs[b], pdfs[a] })
		if got := Build(msgs, f.Diagnostics, files, pdfs, f.Rules, now); !reflect.DeepEqual(got, want) {
			t.Fatalf("shuffle %d: report differs", i)
		}
	}
}

func top(rel string) model.File {
	i := strings.LastIndex(rel, "/")
	return model.File{Path: "/root/" + rel, Name: rel[i+1:], RelPath: rel, DisplayName: rel[i+1:]}
}

func hit(src model.File, check, msg string) model.Message {
	return model.Message{Source: src, TestName: check, Content: msg}
}

// TestBuildOrder: case-insensitive first, then exact; members after their
// archive, also when the archive has no subject of its own; a check's
// findings keep their order.
func TestBuildOrder(t *testing.T) {
	big, small, lower := top("B.txt"), top("a.txt"), top("b.txt")
	upper := top("A.txt")
	zip := top("m.zip") // no finding of its own
	l, n := top("l.txt"), top("n.txt")
	files := []model.File{big, small, lower, upper, zip, l, n}
	msgs := []model.Message{
		hit(lower, "C", "x"), hit(big, "C", "x"), hit(small, "C", "x"), hit(upper, "C", "x"),
		hit(n, "C", "x"), hit(l, "C", "x"),
		hit(model.NewMember(zip, "b", 1), "C", "x"),
		hit(model.NewMember(zip, "A", 1), "C", "x"),
		hit(model.NewMember(zip, "a", 1), "C", "second"),
		hit(model.NewMember(zip, "a", 1), "B", "x"),
		hit(model.NewMember(zip, "a", 1), "C", "first"),
	}
	r := Build(msgs, nil, files, nil, nil, now)
	var got []string
	for _, s := range r.Files {
		got = append(got, s.Archive+">"+s.Path)
	}
	want := []string{">A.txt", ">a.txt", ">B.txt", ">b.txt", ">l.txt", "m.zip>A", "m.zip>a", "m.zip>b", ">n.txt"}
	if !slices.Equal(got, want) {
		t.Errorf("order:\n got %q\nwant %q", got, want)
	}
	var fs []string
	for _, f := range r.Files[6].Findings {
		fs = append(fs, f.Check+":"+f.Message)
	}
	if want := []string{"B:x", "C:second", "C:first"}; !slices.Equal(fs, want) {
		t.Errorf("m.zip > a findings = %q, want %q", fs, want)
	}
	// m.zip counts once, for its three members.
	if r.Summary.FilesWithFindings != 7 || r.Summary.FileFindings != 11 {
		t.Errorf("summary = %+v", r.Summary)
	}
}

// TestBuildFindingOrder: past the size where the sort is stable by accident,
// each check's findings keep the order the check reported them in.
func TestBuildFindingOrder(t *testing.T) {
	file := top("f.txt")
	var msgs []model.Message
	for i := range 40 {
		msgs = append(msgs, hit(file, []string{"C", "B", "A"}[i%3], fmt.Sprint(i)))
	}
	r := Build(msgs, nil, []model.File{file}, nil, nil, now)
	last := map[string]int{}
	for _, f := range r.Files[0].Findings {
		var n int
		fmt.Sscan(f.Message, &n)
		if prev, ok := last[f.Check]; ok && n < prev {
			t.Fatalf("check %s: finding %d after %d", f.Check, n, prev)
		}
		last[f.Check] = n
	}
	if got := r.Files[0].Findings[0].Check; got != "A" {
		t.Errorf("first check = %s, want A", got)
	}
}

// TestBuildArchivePath: a member's Archive is its archive's RelPath among the
// files, not its display name, also when the archive has no subject of its
// own; members sort by that path, and among themselves case-insensitively.
func TestBuildArchivePath(t *testing.T) {
	zip := top("sub/x.zip") // display name x.zip
	r1, t1 := top("r.txt"), top("t.txt")
	msgs := []model.Message{
		hit(t1, "C", "x"),
		hit(model.NewMember(zip, "B", 1), "C", "x"),
		hit(model.NewMember(zip, "a", 1), "C", "x"),
		hit(r1, "C", "x"),
	}
	r := Build(msgs, nil, []model.File{r1, zip, t1}, nil, nil, now)
	var got []string
	for _, s := range r.Files {
		got = append(got, s.Archive+">"+s.Path)
	}
	if want := []string{">r.txt", "sub/x.zip>a", "sub/x.zip>B", ">t.txt"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestBuildArchiveFallback: a member whose archive is not among the files
// takes the archive's display name; the archive still counts once.
func TestBuildArchiveFallback(t *testing.T) {
	zip := top("sub/y.zip")
	msgs := []model.Message{
		hit(zip, "C", "x"),
		hit(model.NewMember(zip, "m", 1), "C", "x"),
	}
	r := Build(msgs, nil, nil, nil, nil, now)
	var got []string
	for _, s := range r.Files {
		got = append(got, s.Archive+">"+s.Path)
	}
	if want := []string{">sub/y.zip", "y.zip>m"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if r.Summary.FilesWithFindings != 1 {
		t.Errorf("files with findings = %d, want 1", r.Summary.FilesWithFindings)
	}
}

// TestBuildNotes: a subject's skips of one check sort by reason; a warning
// is a note of a part scan.
func TestBuildNotes(t *testing.T) {
	file := top("f.txt")
	msgs := []model.Message{
		{Source: file, TestName: "C", Content: "z", Kind: model.Skip},
		{Source: file, TestName: "", Content: "b", Kind: model.Skip},
		{Source: file, TestName: "C", Content: "a", Kind: model.Skip},
		{Source: file, TestName: "C", Content: "w", Kind: model.Warning, Subtype: model.ContentScan},
	}
	r := Build(msgs, nil, []model.File{file}, nil, nil, now)
	want := []Note{{Type: "Skipped", Reason: "b"}, {Type: "Skipped", Check: "C", Reason: "a"}, {Type: "Skipped", Check: "C", Reason: "z"}}
	if !slices.Equal(r.Files[0].Skipped, want) {
		t.Errorf("skips = %+v, want %+v", r.Files[0].Skipped, want)
	}
	if want := []Note{{Type: "IncompleteContentScan", Check: "C", Reason: "w"}}; !slices.Equal(r.Files[0].Incomplete, want) {
		t.Errorf("incomplete = %+v, want %+v", r.Files[0].Incomplete, want)
	}
	if r.Summary.FilesSkipped != 1 || r.Summary.FilesIncomplete != 1 {
		t.Errorf("summary = %+v, want one file skipped and one scanned in part", r.Summary)
	}
}

// TestBuildRepositoryFile: a file named repository and the repository stay
// apart; an empty TestName is "Unknown" as in the old JSON.
func TestBuildRepositoryFile(t *testing.T) {
	file := top("repository")
	msgs := []model.Message{
		hit(file, "", "file"),
		{Source: model.Repository{}, TestName: "HasReadme", Content: "repo"},
	}
	r := Build(msgs, nil, []model.File{file}, nil, nil, now)
	if len(r.Files) != 1 || r.Files[0].Findings[0].Check != "Unknown" || r.Files[0].Findings[0].Message != "file" {
		t.Errorf("files = %+v", r.Files)
	}
	if len(r.Repository.Findings) != 1 || r.Repository.Findings[0].Message != "repo" {
		t.Errorf("repository = %+v", r.Repository)
	}
	if r.Summary.FileFindings != 1 || r.Summary.RepositoryFindings != 1 {
		t.Errorf("summary = %+v", r.Summary)
	}
}

// TestBuildNoticeNames: a notice with a File is named like a subject, a member
// with its archive's path; one with only a display name keeps just that.
func TestBuildNoticeNames(t *testing.T) {
	archive := top("a/data.zip")
	member := model.NewMember(archive, "docs/x.txt", 1)
	diags := []model.Diagnostic{
		{Level: model.DiagWarning, Message: "m", Subject: member.GetDisplayName(), File: &member},
		{Level: model.DiagError, Message: "n", Subject: "only.txt"},
	}
	r := Build(nil, diags, []model.File{archive}, nil, nil, now)
	if want := []Notice{{Message: "m", Name: "x.txt", Path: "docs/x.txt", Archive: "a/data.zip"}}; !slices.Equal(r.Warnings, want) {
		t.Errorf("warnings = %+v, want %+v", r.Warnings, want)
	}
	if want := []Notice{{Message: "n", Name: "only.txt"}}; !slices.Equal(r.Errors, want) {
		t.Errorf("errors = %+v, want %+v", r.Errors, want)
	}
}

// TestBuildDirectories: a directory's findings and skips are listed and its
// findings counted, but a directory is no file in the file counts.
func TestBuildDirectories(t *testing.T) {
	named, skipped, file := top("ä1"), top("empty"), top("ä1/x.txt")
	named.IsDir, skipped.IsDir = true, true
	msgs := []model.Message{
		hit(named, "HasOnlyASCII", "non-ASCII name"),
		hit(file, "HasOnlyASCII", "non-ASCII name"),
		{Source: skipped, TestName: "C", Content: "skipped", Kind: model.Skip},
	}
	r := Build(msgs, nil, []model.File{named, file, skipped}, nil, nil, now)
	if len(r.Files) != 3 {
		t.Fatalf("files = %+v, want the two directories and the file", r.Files)
	}
	want := Summary{Files: 1, FilesWithFindings: 1, FileFindings: 2,
		ByPriority: []PriorityCount{{model.PriorityMust, 0}, {model.PriorityShould, 2}, {model.PriorityRecommended, 0}}}
	if !reflect.DeepEqual(r.Summary, want) {
		t.Errorf("summary = %+v, want %+v", r.Summary, want)
	}
}

// TestBuildMetadataFinding: a metadata finding is built like a file's,
// its rules included, but its priority is checks.MetadataPriority.
func TestBuildMetadataFinding(t *testing.T) {
	ent := &checks.MetaEntity{Kind: "package", Name: "p"}
	msgs := []model.Message{{Source: ent, TestName: "Required", Content: "missing", Rules: []string{"meta"}}}
	r := Build(msgs, nil, nil, nil, nil, now)
	want := Finding{Check: "Required", Message: "missing", Rules: []string{"meta"}, Priority: checks.MetadataPriority}
	if len(r.Metadata) != 1 || len(r.Metadata[0].Findings) != 1 || !reflect.DeepEqual(r.Metadata[0].Findings[0], want) {
		t.Errorf("metadata = %+v", r.Metadata)
	}
}

// TestBuildNoAbsoluteNames: a relative path that is absolute (an untrusted
// CKAN resource name, an archive member path) is shown by its base name in
// subjects, archives, PDFs and notices.
func TestBuildNoAbsoluteNames(t *testing.T) {
	res := model.File{Path: "/store/resources/abc", Name: "/etc/passwd", RelPath: "/etc/passwd", DisplayName: "/etc/passwd"}
	member := model.NewMember(res, "/home/u/secret.txt", 1)
	diags := []model.Diagnostic{{Level: model.DiagWarning, Message: "m", File: &member}}
	r := Build([]model.Message{hit(res, "C", "x"), hit(member, "C", "x")}, diags, []model.File{res}, []model.File{member}, nil, now)
	want := []Subject{
		{Name: "passwd", Path: "passwd", Findings: []Finding{{Check: "C", Message: "x", Priority: model.DefaultPriority}}, Skipped: []Note{}, Incomplete: []Note{}},
		{Name: "secret.txt", Path: "secret.txt", Archive: "passwd", Findings: []Finding{{Check: "C", Message: "x", Priority: model.DefaultPriority}}, Skipped: []Note{}, Incomplete: []Note{}},
	}
	if !reflect.DeepEqual(r.Files, want) {
		t.Errorf("files = %+v, want %+v", r.Files, want)
	}
	if want := []Ref{{Name: "secret.txt", Path: "secret.txt", Archive: "passwd"}}; !slices.Equal(r.PDFFiles, want) {
		t.Errorf("pdfs = %+v", r.PDFFiles)
	}
	if want := []Notice{{Message: "m", Name: "secret.txt", Path: "secret.txt", Archive: "passwd"}}; !slices.Equal(r.Warnings, want) {
		t.Errorf("warnings = %+v", r.Warnings)
	}
	// The fallback archive name (the archive is not among the files) and a
	// name-only notice too.
	diags = []model.Diagnostic{{Level: model.DiagError, Message: "n", Subject: "/etc/shadow"}}
	r = Build([]model.Message{hit(member, "C", "x")}, diags, nil, nil, nil, now)
	if got := r.Files[0].Archive; got != "passwd" {
		t.Errorf("fallback archive = %q", got)
	}
	if got := r.Errors[0].Name; got != "shadow" {
		t.Errorf("name-only notice = %q", got)
	}
}

// TestBuildPriority: a finding takes the most urgent priority of its rules,
// whatever their order; without a rule, or with a rule the plan does not
// know, the default; a metadata finding checks.MetadataPriority.
func TestBuildPriority(t *testing.T) {
	file := model.File{Path: "/scan/a.txt", Name: "a.txt", RelPath: "a.txt", DisplayName: "a.txt"}
	md := &checks.CKANMetadata{}
	md.Entity("package", "p").Field("author", nil, checks.MetaRequired())
	msgs := append(checks.RunMetadataChecks(md),
		model.Message{Content: "strict first", Source: file, TestName: "A", Rules: []string{"strict", "loose"}},
		model.Message{Content: "loose first", Source: file, TestName: "B", Rules: []string{"loose", "strict"}},
		model.Message{Content: "loose and nice", Source: file, TestName: "C", Rules: []string{"loose", "nice"}},
		model.Message{Content: "no rule", Source: file, TestName: "D"},
		model.Message{Content: "unknown rule", Source: model.Repository{}, TestName: "E", Rules: []string{"gone"}},
		model.Message{Kind: model.Skip, Content: "skipped", Source: file},
		model.Message{Kind: model.Skip, Content: "skipped", Source: model.Repository{}},
	)
	rules := map[string]checks.RuleInfo{
		"strict": {Priority: model.PriorityMust},
		"loose":  {Priority: model.PriorityShould},
		"nice":   {Priority: model.PriorityRecommended},
	}
	r := Build(msgs, nil, []model.File{file}, nil, rules, now)

	got := map[string]model.Priority{}
	for _, f := range append(append(r.Files[0].Findings, r.Repository.Findings...), r.Metadata[0].Findings...) {
		got[f.Message] = f.Priority
	}
	want := map[string]model.Priority{
		"strict first":   model.PriorityMust,
		"loose first":    model.PriorityMust,
		"loose and nice": model.PriorityShould,
		"no rule":        model.DefaultPriority,
		"unknown rule":   model.DefaultPriority,
		`package "p", field "author": required, but not set`: checks.MetadataPriority,
	}
	if checks.MetadataPriority != model.PriorityMust {
		t.Errorf("MetadataPriority = %v, want must", checks.MetadataPriority)
	}
	if !maps.Equal(got, want) {
		t.Errorf("finding priorities = %v, want %v", got, want)
	}
	wantByPriority := []PriorityCount{{model.PriorityMust, 3}, {model.PriorityShould, 3}, {model.PriorityRecommended, 0}}
	if !slices.Equal(r.Summary.ByPriority, wantByPriority) {
		t.Errorf("by priority = %+v, want %+v", r.Summary.ByPriority, wantByPriority)
	}
	wantRules := []RuleCount{
		{"gone", "E", model.DefaultPriority, 1, ""},
		{"loose", "A", model.PriorityShould, 3, ""},
		{"nice", "C", model.PriorityRecommended, 1, ""},
		{"strict", "A", model.PriorityMust, 2, ""},
	}
	if !slices.Equal(r.Rules, wantRules) {
		t.Errorf("rules = %+v, want %+v", r.Rules, wantRules)
	}
}
