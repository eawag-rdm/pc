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

	"github.com/eawag-rdm/pc/checks/metadata"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

var now = time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)

func TestBuildOrderIndependent(t *testing.T) {
	f := testkit.Build()
	want := Build(f.Messages, f.Files, f.PDFs, f.Rules, now)
	md := 0
	for md < len(f.Messages) {
		if _, ok := f.Messages[md].Source.(*model.Entity); !ok {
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
		if got := Build(msgs, files, pdfs, f.Rules, now); !reflect.DeepEqual(got, want) {
			t.Fatalf("shuffle %d: report differs", i)
		}
	}
}

func top(rel string) model.File {
	i := strings.LastIndex(rel, "/")
	return model.File{Path: "/root/" + rel, Name: rel[i+1:], RelPath: rel, DisplayName: rel[i+1:]}
}

func hit(src model.File, check, msg string) model.Message {
	return model.Message{Source: src, Check: check, Content: msg}
}

func TestBuildOrder(t *testing.T) {
	big, small, lower := top("B.txt"), top("a.txt"), top("b.txt")
	upper := top("A.txt")
	zip := top("m.zip") // no finding of its own
	l, n := top("l.txt"), top("n.txt")
	files := []model.File{big, small, lower, upper, zip, l, n}
	msgs := []model.Message{
		hit(lower, "C", "x"), hit(big, "C", "x"), hit(small, "C", "x"), hit(upper, "C", "x"),
		hit(n, "C", "x"), hit(l, "C", "x"),
		hit(model.NewMember(zip, "B", 1), "C", "x"),
		hit(model.NewMember(zip, "A", 1), "C", "x"),
		hit(model.NewMember(zip, "a", 1), "C", "second"),
		hit(model.NewMember(zip, "a", 1), "B", "x"),
		hit(model.NewMember(zip, "a", 1), "C", "first"),
		{Source: model.NewMember(zip, "A", 1), Content: "w", Kind: model.Warning},
		{Source: model.NewMember(zip, "B", 1), Content: "w", Kind: model.Warning},
	}
	r := Build(msgs, files, nil, nil, now)
	var got []string
	for _, s := range r.Files {
		got = append(got, s.Archive+">"+s.Path)
	}
	want := []string{">A.txt", ">a.txt", ">B.txt", ">b.txt", ">l.txt", "m.zip>A", "m.zip>a", "m.zip>B", ">n.txt"}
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
	// m.zip counts once, for its three members, and once for two with warnings.
	if r.Summary.FilesWithFindings != 7 || r.Summary.FileFindings != 11 || r.Summary.FilesWithWarnings != 1 {
		t.Errorf("summary = %+v", r.Summary)
	}
}

func TestBuildFindingOrder(t *testing.T) {
	// 40 findings: below 12 the sort is stable by accident.
	file := top("f.txt")
	var msgs []model.Message
	for i := range 40 {
		msgs = append(msgs, hit(file, []string{"C", "B", "A"}[i%3], fmt.Sprint(i)))
	}
	r := Build(msgs, []model.File{file}, nil, nil, now)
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

func TestBuildNotesAndUnknownCheck(t *testing.T) {
	file := top("f.txt")
	msgs := []model.Message{
		hit(file, "", "no check"),
		{Source: file, Check: "C", Content: "z", Kind: model.Warning},
		{Source: file, Check: "", Content: "b", Kind: model.Warning},
		{Source: file, Check: "C", Content: "a", Kind: model.Warning},
		{Source: file, Check: "C", Content: "w", Kind: model.Warning, Partial: true, Subtype: model.ContentScan},
		{Source: file, Check: "C", Content: "e", Kind: model.Error, Subtype: model.ContentScan},
		{Source: file, Check: "C", Content: "d", Kind: model.Error, Partial: true, Subtype: model.ContentScan},
	}
	r := Build(msgs, []model.File{file}, nil, nil, now)
	want := []Note{{Type: "Skipped", Reason: "b"}, {Type: "Skipped", Check: "C", Reason: "a"},
		{Type: "IncompleteContentScan", Check: "C", Reason: "w"}, {Type: "Skipped", Check: "C", Reason: "z"}}
	if !slices.Equal(r.Files[0].Warnings, want) {
		t.Errorf("warnings = %+v, want %+v", r.Files[0].Warnings, want)
	}
	if want := []Finding{{Check: "Unknown", Message: "no check", Priority: model.DefaultPriority}}; !reflect.DeepEqual(r.Files[0].Findings, want) {
		t.Errorf("findings = %+v, want %+v", r.Files[0].Findings, want)
	}
	if want := []Note{{Type: "IncompleteContentScan", Check: "C", Reason: "d"}, {Type: "FailedContentScan", Check: "C", Reason: "e"}}; !slices.Equal(r.Files[0].Errors, want) {
		t.Errorf("errors = %+v, want %+v", r.Files[0].Errors, want)
	}
	if r.Summary.FilesWithWarnings != 1 || r.Summary.FilesWithErrors != 1 {
		t.Errorf("summary = %+v, want one file with warnings and one with errors", r.Summary)
	}
}

func TestBuildDirectories(t *testing.T) {
	named, unreadable, file := top("ä1"), top("locked"), top("ä1/x.txt")
	named.IsDir, unreadable.IsDir = true, true
	msgs := []model.Message{
		hit(named, "HasOnlyASCII", "non-ASCII name"),
		hit(file, "HasOnlyASCII", "non-ASCII name"),
		{Source: unreadable, Content: "failed", Kind: model.Error},
	}
	r := Build(msgs, []model.File{named, file, unreadable}, nil, nil, now)
	if len(r.Files) != 3 {
		t.Fatalf("files = %+v, want the two directories and the file", r.Files)
	}
	want := Summary{Files: 1, FilesWithFindings: 1, FileFindings: 2, FilesWithErrors: 1,
		ByPriority: []PriorityCount{{model.PriorityMust, 0}, {model.PriorityShould, 2}, {model.PriorityRecommended, 0}}}
	if !reflect.DeepEqual(r.Summary, want) {
		t.Errorf("summary = %+v, want %+v", r.Summary, want)
	}
}

func TestBuildNoAbsoluteNames(t *testing.T) {
	res := model.File{Path: "/store/resources/abc", Name: "/etc/passwd", RelPath: "/etc/passwd", DisplayName: "/etc/passwd"}
	member := model.NewMember(res, "/home/u/secret.txt", 1)
	r := Build([]model.Message{hit(res, "C", "x"), hit(member, "C", "x")}, []model.File{res}, []model.File{member}, nil, now)
	want := []Subject{
		{Name: "passwd", Path: "passwd", Findings: []Finding{{Check: "C", Message: "x", Priority: model.DefaultPriority}}, Warnings: []Note{}, Errors: []Note{}},
		{Name: "secret.txt", Path: "secret.txt", Archive: "passwd", Findings: []Finding{{Check: "C", Message: "x", Priority: model.DefaultPriority}}, Warnings: []Note{}, Errors: []Note{}},
	}
	if !reflect.DeepEqual(r.Files, want) {
		t.Errorf("files = %+v, want %+v", r.Files, want)
	}
	if want := []Ref{{Name: "secret.txt", Path: "secret.txt", Archive: "passwd"}}; !slices.Equal(r.PDFFiles, want) {
		t.Errorf("pdfs = %+v", r.PDFFiles)
	}
	// The fallback archive name: the archive is not among the files.
	r = Build([]model.Message{hit(member, "C", "x")}, nil, nil, nil, now)
	if got := r.Files[0].Archive; got != "passwd" {
		t.Errorf("fallback archive = %q", got)
	}
}

func TestBuildPriority(t *testing.T) {
	file := model.File{Path: "/scan/a.txt", Name: "a.txt", RelPath: "a.txt", DisplayName: "a.txt"}
	md := &metadata.Package{}
	md.Entity("package", "p").Field("author", nil, metadata.Required())
	msgs := append(metadata.Check(md),
		model.Message{Content: "strict first", Source: file, Check: "A", Rules: []string{"strict", "loose"}},
		model.Message{Content: "loose first", Source: file, Check: "B", Rules: []string{"loose", "strict"}},
		model.Message{Content: "loose and nice", Source: file, Check: "C", Rules: []string{"loose", "nice"}},
		model.Message{Content: "no rule", Source: file, Check: "D"},
		model.Message{Content: "unknown rule", Source: model.Repository{}, Check: "E", Rules: []string{"gone"}},
		model.Message{Kind: model.Warning, Content: "skipped", Source: file},
		model.Message{Kind: model.Warning, Content: "skipped", Source: model.Repository{}},
	)
	rules := map[string]model.RuleInfo{
		"strict": {Priority: model.PriorityMust},
		"loose":  {Priority: model.PriorityShould},
		"nice":   {Priority: model.PriorityRecommended},
	}
	r := Build(msgs, []model.File{file}, nil, rules, now)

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
		`package "p", field "author": required, but not set`: model.MetadataPriority,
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
