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

func buildFixture() *Report {
	f := outputtest.Build()
	return Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, now)
}

// line is a subject in one line: archive, path, name, then the checks of its
// findings and skips.
func line(s Subject) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%s|%s|", s.Archive, s.Path, s.Name)
	for _, f := range s.Findings {
		b.WriteString(" " + f.Check)
	}
	b.WriteString(" |")
	for _, sk := range s.Skipped {
		b.WriteString(" " + sk.Check)
	}
	return b.String()
}

// TestBuildFixtureFiles pins the file list of plan-output-json.md's "After"
// block: the four former merges are separate subjects, members follow their
// archive, the skip-only member and file are listed.
func TestBuildFixtureFiles(t *testing.T) {
	r := buildFixture()
	want := []string{
		"|a/data.zip|data.zip| IsValidName |",
		"a/data.zip|readme.txt|readme.txt| IsFreeOfKeywords |",
		"a/data.zip|secret.txt|secret.txt| | IsFreeOfKeywords",
		"|a/notes.txt|notes.txt| IsFreeOfKeywords IsValidName |",
		"|b/data.zip|data.zip| IsValidName |",
		"b/data.zip|config/.env|.env| IsFreeOfSecrets |",
		"b/data.zip|readme.txt|readme.txt| IsFreeOfKeywords |",
		"|b/notes.txt|notes.txt| IsFreeOfKeywords | IsFreeOfKeywords",
		"|readme.txt|readme.txt| IsFreeOfKeywords |",
		"|repository|repository| IsValidName | IsFreeOfKeywords",
		"|results.csv|results.csv| IsFreeOfKeywords |",
		"|results.csv|results.csv| IsFreeOfKeywords |",
		"|tables/big.xlsx|big.xlsx| | IsFreeOfKeywords IsFreeOfSecrets",
	}
	var got []string
	for _, s := range r.Files {
		got = append(got, line(s))
	}
	if !slices.Equal(got, want) {
		t.Errorf("files:\n got %q\nwant %q", got, want)
	}
	// The two same-named CKAN resources keep a fixed order: by FileStore path.
	if m := r.Files[10].Findings[0].Message; !strings.Contains(m, "confidential") {
		t.Errorf("first results.csv = %q, want the /store/resources/abc one", m)
	}
	if rules := r.Files[6].Findings[0].Rules; !slices.Equal(rules, []string{"keywords", "keywords-strict"}) {
		t.Errorf("b/data.zip > readme.txt rules = %q", rules)
	}
	// Rules is the report's copy, one per distinct slice, never the message's.
	f := outputtest.Build()
	r = Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, now)
	var src *string
	for _, m := range f.Messages {
		if len(m.Rules) == 2 {
			src = &m.Rules[0]
		}
	}
	if got := &r.Files[6].Findings[0].Rules[0]; got == src {
		t.Error("Finding.Rules aliases the message's slice")
	}
	for _, s := range r.Files {
		for _, v := range []string{s.Name, s.Path, s.Archive} {
			if strings.HasPrefix(v, "/") {
				t.Errorf("absolute path %q in %+v", v, s)
			}
		}
	}
}

// TestBuildFixtureRest pins the repository, metadata, counts, PDFs and
// notices against the "After" block.
func TestBuildFixtureRest(t *testing.T) {
	r := buildFixture()

	// Every finding counts under its priority: the two-rule finding as must,
	// the metadata as must, the skips not at all.
	wantSummary := Summary{Files: 12, FilesWithFindings: 8, FileFindings: 12, RepositoryFindings: 1, MetadataFindings: 2, FilesSkipped: 4,
		ByPriority: []PriorityCount{{model.PriorityMust, 5}, {model.PriorityShould, 6}, {model.PriorityRecommended, 4}}}
	if !reflect.DeepEqual(r.Summary, wantSummary) {
		t.Errorf("summary = %+v, want %+v", r.Summary, wantSummary)
	}
	if !r.Timestamp.Equal(now) {
		t.Errorf("timestamp = %v", r.Timestamp)
	}

	wantRepo := Block{
		Findings: []Finding{{Check: "HasReadme", Message: "No ReadMe file found in the package.", Rules: []string{"readme"}, Priority: model.PriorityMust}},
		Skipped:  []Skip{{Check: "IsFreeOfSecrets", Reason: "Skipped secrets scan of 1 file: file size exceeds maximum (1000 bytes)."}},
	}
	if !reflect.DeepEqual(r.Repository, wantRepo) {
		t.Errorf("repository = %+v", r.Repository)
	}

	if len(r.Metadata) != 2 || r.Metadata[0].Kind != "package" || r.Metadata[0].Name != "pkg-one" ||
		r.Metadata[1].Kind != "resource" || r.Metadata[1].Name != "results.csv" ||
		len(r.Metadata[0].Findings) != 1 || r.Metadata[1].Findings[0].Check != "Equals" || r.Metadata[1].Findings[0].Rules != nil {
		t.Errorf("metadata = %+v", r.Metadata)
	}

	wantChecks := []Count{{"HasReadme", 1}, {"IsFreeOfKeywords", 7}, {"IsFreeOfSecrets", 1}, {"IsValidName", 4}}
	if !slices.Equal(r.Checks, wantChecks) {
		t.Errorf("checks = %+v", r.Checks)
	}
	// keywords-strict comes only from the two-rule finding, which also counts
	// under keywords. Each rule carries its priority and message; secrets has
	// no message.
	info := outputtest.Build().Rules
	msg := func(rule string) string { return info[rule].Message }
	wantRules := []RuleCount{
		{"keywords", "IsFreeOfKeywords", 7, model.PriorityShould, msg("keywords")},
		{"keywords-strict", "IsFreeOfKeywords", 1, model.PriorityMust, msg("keywords-strict")},
		{"names", "IsValidName", 4, model.PriorityRecommended, msg("names")},
		{"readme", "HasReadme", 1, model.PriorityMust, msg("readme")},
		{"secrets", "IsFreeOfSecrets", 1, model.PriorityMust, ""},
	}
	if msg("keywords") == "" || msg("secrets") != "" {
		t.Fatalf("fixture rules = %+v", info)
	}
	if !slices.Equal(r.Rules, wantRules) {
		t.Errorf("rules = %+v", r.Rules)
	}

	wantPDFs := []Ref{{Name: "guide.pdf", Path: "docs/guide.pdf", Archive: "a/data.zip"}, {Name: "manual.pdf", Path: "manual.pdf"}}
	if !slices.Equal(r.PDFFiles, wantPDFs) {
		t.Errorf("pdfs = %+v", r.PDFFiles)
	}

	wantErrors := []Notice{
		{Message: "open /store/resources/abc/def/0123456789: permission denied", Timestamp: "2026-11-26T10:00:00Z", Name: "results.csv", Path: "results.csv"},
		{Message: "Secrets scan could not start the scanner", Timestamp: "2026-11-26T10:00:00Z"},
	}
	if !slices.Equal(r.Errors, wantErrors) {
		t.Errorf("errors = %+v", r.Errors)
	}
	// The two notes.txt warnings name their own files (Q10).
	if len(r.Warnings) != 3 || r.Warnings[0].Path != "a/notes.txt" || r.Warnings[1].Path != "b/notes.txt" || r.Warnings[2].Message != "CKAN answered slowly" {
		t.Errorf("warnings = %+v (info must be dropped, order kept)", r.Warnings)
	}
	if w := r.Warnings[0]; w.Name != "notes.txt" || w.Archive != "" {
		t.Errorf("warning 0 named %+v", w)
	}
}

// TestBuildOrderIndependent: the order of the subjects, of the checks within
// a subject, and the counts do not depend on the order the engine's messages
// and the files arrive in. Within one check the input order is kept by design
// (TestBuildFindingOrder); the fixture has no subject with two findings of
// one check. The metadata messages stay first and in order: metadata is
// listed in first-seen order, and the metadata checks run before the engine.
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

// TestBuildSkipOrder: a subject's skips of one check sort by reason.
func TestBuildSkipOrder(t *testing.T) {
	file := top("f.txt")
	msgs := []model.Message{
		{Source: file, TestName: "C", Content: "z", Skipped: true},
		{Source: file, TestName: "", Content: "b", Skipped: true},
		{Source: file, TestName: "C", Content: "a", Skipped: true},
	}
	r := Build(msgs, nil, []model.File{file}, nil, nil, now)
	want := []Skip{{Check: "C", Reason: "a"}, {Check: "C", Reason: "z"}, {Check: "Unknown", Reason: "b"}}
	if !slices.Equal(r.Files[0].Skipped, want) {
		t.Errorf("skips = %+v, want %+v", r.Files[0].Skipped, want)
	}
}

// TestBuildEmpty: every slice of an empty report is nil, but the count of
// each priority, which is zero.
func TestBuildEmpty(t *testing.T) {
	want := &Report{Timestamp: now, Summary: Summary{ByPriority: []PriorityCount{{model.PriorityMust, 0}, {model.PriorityShould, 0}, {model.PriorityRecommended, 0}}}}
	if r := Build(nil, nil, nil, nil, nil, now); !reflect.DeepEqual(r, want) {
		t.Errorf("empty report = %+v", r)
	}
}

// TestBuildRulesCopy: findings of one rule share one copy of its Rules,
// never the message's (the compiled plan's) slice.
func TestBuildRulesCopy(t *testing.T) {
	rules := []string{"keywords"}
	a, c := top("a.txt"), top("c.txt")
	msgs := []model.Message{
		{Source: a, TestName: "C", Content: "x", Rules: rules},
		{Source: c, TestName: "C", Content: "x", Rules: rules},
	}
	r := Build(msgs, nil, []model.File{a, c}, nil, nil, now)
	first, second := r.Files[0].Findings[0].Rules, r.Files[1].Findings[0].Rules
	if &first[0] == &rules[0] {
		t.Error("Finding.Rules aliases the message's slice")
	}
	if &first[0] != &second[0] || cap(first) != 1 {
		t.Errorf("findings of one rule do not share one clipped copy (cap %d)", cap(first))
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

// BenchmarkBuild: 10,000 subjects, half top-level files (one in five an
// archive), half members, two findings each, a skip on every tenth.
func BenchmarkBuild(b *testing.B) {
	var files []model.File
	var msgs []model.Message
	add := func(f model.File, i int) {
		msgs = append(msgs,
			model.Message{Source: f, TestName: "IsValidName", Content: "bad name", Rules: []string{"names"}},
			model.Message{Source: f, TestName: "IsFreeOfKeywords", Content: "keyword", Rules: []string{"keywords"}})
		if i%10 == 0 {
			msgs = append(msgs, model.Message{Source: f, TestName: "IsFreeOfSecrets", Content: "skipped", Skipped: true})
		}
	}
	for i := range 5000 {
		ext := ".csv"
		if i%5 == 0 {
			ext = ".zip"
		}
		f := top(fmt.Sprintf("dir%03d/File-%05d%s", i%100, i, ext))
		files = append(files, f)
		add(f, i)
		if ext == ".zip" {
			for j := range 5 {
				add(model.NewMember(f, fmt.Sprintf("inner/m%d.txt", j), 1), j)
			}
		}
	}
	rand.New(rand.NewPCG(1, 2)).Shuffle(len(msgs), func(a, c int) { msgs[a], msgs[c] = msgs[c], msgs[a] })
	b.ReportAllocs()
	for b.Loop() {
		Build(msgs, nil, files, nil, nil, now)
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
		{Source: skipped, TestName: "C", Content: "skipped", Skipped: true},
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
		{Name: "passwd", Path: "passwd", Findings: []Finding{{Check: "C", Message: "x", Priority: model.DefaultPriority}}},
		{Name: "secret.txt", Path: "secret.txt", Archive: "passwd", Findings: []Finding{{Check: "C", Message: "x", Priority: model.DefaultPriority}}},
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
// know, the default; a metadata finding checks.MetadataPriority. A rule
// carries its own. Skips have no priority and are not counted.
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
		model.Skip(file, "skipped"),
		model.Skip(model.Repository{}, "skipped"),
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
		{"gone", "E", 1, model.DefaultPriority, ""},
		{"loose", "A", 3, model.PriorityShould, ""},
		{"nice", "C", 1, model.PriorityRecommended, ""},
		{"strict", "A", 2, model.PriorityMust, ""},
	}
	if !slices.Equal(r.Rules, wantRules) {
		t.Errorf("rules = %+v, want %+v", r.Rules, wantRules)
	}
}
