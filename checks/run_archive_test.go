package checks

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/testkit"
)

// planConfig fills in the [general] section every config needs to compile, so a
// test that only cares about its rules can leave it out.
func planConfig(rules []config.RuleSpec) config.Config {
	return config.Config{
		General: &config.GeneralConfig{},
		Rules:   rules,
	}
}

// limitsOf is the archive limits Compile resolves for cfg; a cfg without
// [general] gets the defaults.
func limitsOf(cfg config.Config) config.Limits {
	if cfg.General == nil {
		return newPlan(&config.GeneralConfig{}).limits
	}
	return newPlan(cfg.General).limits
}

// newBatch is the batch Compile gives every entry under general.
func newBatch(general *config.GeneralConfig) *Batch {
	return &Batch{limits: newPlan(general).limits}
}

// withRequiredAnchors is cfg with a bare rule for every anchored check it
// leaves undeclared (testkit.WithAnchors).
func withRequiredAnchors(cfg config.Config) config.Config {
	cfg.Rules = testkit.WithAnchors(cfg.Rules, AnchoredChecks())
	return cfg
}

// compilePlan compiles cfg against the real registry, the way both frontends do
// at startup.
func compilePlan(t *testing.T, cfg config.Config) *Plan {
	t.Helper()
	if cfg.General == nil {
		cfg.General = &config.GeneralConfig{}
	}
	cfg = withRequiredAnchors(cfg)
	plan, err := Compile(&cfg, NewRegistry())
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	return plan
}

// planRule returns the single bound rule of one check in one scope.
func planRule(t *testing.T, plan *Plan, name string, scope Scope) *BoundRule {
	t.Helper()
	for _, entry := range plan.scope(scope) {
		if entry.Def.Name == name {
			if len(entry.Rules) != 1 {
				t.Fatalf("%s@%s: %d rules, want 1", name, scope, len(entry.Rules))
			}
			return entry.Rules[0]
		}
	}
	t.Fatalf("%s has no rule in scope %s", name, scope)
	return nil
}

// TestCompileSynthesizesDefaultRules is the guard against silently deleting
// a check no rule names: the shipped configs leave ReadMeContainsTOC (and,
// in testdata, three name checks) undeclared.
func TestCompileSynthesizesDefaultRules(t *testing.T) {
	dir := t.TempDir()
	readme := filepath.Join(dir, "myreadme.md")
	testkit.WriteFile(t, readme, []byte("only lists itself\n"))
	cfg := planConfig([]config.RuleSpec{
		// No rule for ReadMeContainsTOC, none for HasOnlyASCII.
		{Name: "HasReadme", Check: "HasReadme", Enabled: true, Params: []map[string]interface{}{
			{"readme_names": []string{"myreadme.md"}},
		}},
	})
	plan := compilePlan(t, cfg)

	// The parameterless check is synthesized into both of its scopes and runs.
	naive := model.File{Name: "naïve.csv", RelPath: "naïve.csv"}
	var subjects gateSubjects
	subjects.set(naive)
	for _, scope := range []Scope{ScopeFile, ScopeArchiveFileList} {
		rule := planRule(t, plan, "HasOnlyASCII", scope)
		if !rule.match(&subjects) {
			t.Errorf("a synthesized rule must carry an empty selector that admits everything (%s)", scope)
		}
	}

	// The synthesized TOC rule is bound to the CONFIGURED readme name, not to
	// some default: it must recognise myreadme.md as the readme and report the
	// file missing from it.
	repo := model.Repository{Files: []model.File{
		{Path: readme, Name: "myreadme.md", RelPath: "myreadme.md"},
		{Path: filepath.Join(dir, "data.csv"), Name: "data.csv", RelPath: "data.csv"},
	}}
	msgs := applyChecksFilteredByRepository(context.Background(), &diagSink{}, plan.scope(ScopeRepository), repo.Files)
	toc := 0
	for _, m := range msgs {
		if m.TestName == "ReadMeContainsTOC" {
			toc++
			if !strings.Contains(m.Content, "data.csv") {
				t.Errorf("the TOC rule must report the file missing from the readme: %q", m.Content)
			}
		}
		if m.TestName == "HasReadme" {
			t.Errorf("myreadme.md is the configured readme, so HasReadme must stay silent: %q", m.Content)
		}
	}
	if toc != 1 {
		t.Fatalf("expected exactly one ReadMeContainsTOC message, got %d: %v", toc, msgs)
	}
}

// TestRepositoryRuleNarrowsFileSet pins that a repository rule's selector narrows the
// file set seen by HasReadme and by ReadMeContainsTOC, which share that rule.
func TestRepositoryRuleNarrowsFileSet(t *testing.T) {
	dir := t.TempDir()
	readme := filepath.Join(dir, "readme.md")
	testkit.WriteFile(t, readme, []byte("lists nothing\n"))
	files := []model.File{
		{Path: readme, Name: "readme.md", RelPath: "readme.md"},
		{Path: filepath.Join(dir, "data.csv"), Name: "data.csv", RelPath: "raw/data.csv"},
	}

	// Unnarrowed: the readme is seen, and the excluded file is missing from it.
	wide := compilePlan(t, planConfig([]config.RuleSpec{
		{Name: "HasReadme", Check: "HasReadme", Enabled: true,
			Params: []map[string]interface{}{{"readme_names": []string{"readme.md"}}}},
	}))
	report := func(plan *Plan) map[string]string {
		out := map[string]string{}
		for _, m := range applyChecksFilteredByRepository(context.Background(), &diagSink{}, plan.scope(ScopeRepository), files) {
			out[m.TestName] = m.Content
		}
		return out
	}
	if got := report(wide); got["HasReadme"] != "" || !strings.Contains(got["ReadMeContainsTOC"], "data.csv") {
		t.Fatalf("without a selector both checks must see every file: %v", got)
	}

	// Narrowed to raw/: the readme is no longer in the set, so HasReadme reports
	// it missing and the TOC check has nothing to check.
	narrow := compilePlan(t, planConfig([]config.RuleSpec{
		{
			Name: "HasReadme", Check: "HasReadme", Enabled: true,
			Include: []string{"^raw/"},
			Params:  []map[string]interface{}{{"readme_names": []string{"readme.md"}}},
		},
	}))
	got := report(narrow)
	if got["HasReadme"] == "" {
		t.Error("a selector that excludes the readme must make HasReadme report it missing")
	}
	if _, reported := got["ReadMeContainsTOC"]; reported {
		t.Error("ReadMeContainsTOC shares HasReadme's rule, so it must see the same narrowed set")
	}
}

// TestOversizedFileAcknowledgedOnce: the file pass acknowledges an over-cap plain
// file, the package totals an archive, none twice. A zip, tar or 7z over its total
// is still listed: being no valid container, it draws the corrupt-archive ack.
func TestOversizedFileAcknowledgedOnce(t *testing.T) {
	dir := t.TempDir()
	var files []model.File
	for _, name := range []string{"data.zip", "data.tar", "data.7z", "data.tar.gz", "data.gz", "data.txt"} {
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, []byte("password"))
		files = append(files, model.ToFile(path, name, -1, ""))
	}

	cfg := planConfig([]config.RuleSpec{{
		Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "found"},
		},
	}})
	// One-byte caps put every fixture over its gate.
	g := cfg.General
	g.MaxFileSize, g.MaxSizeZip, g.MaxSize7z, g.MaxSizeTar, g.MaxSizeTarGz = 1, 1, 1, 1, 1
	plan := compilePlan(t, cfg)

	messages, _, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, files, nil)

	// The unreadable archives draw unrelated findings and diagnostics; only the
	// skip acknowledgements are this test's business.
	const corruptListAck = "Member-name checks skipped: the archive is corrupt or not a valid archive."
	acknowledged := map[string][]string{}
	for _, m := range messages {
		if m.Kind != model.Skip {
			continue
		}
		src, ok := m.Source.(model.File)
		if !ok {
			t.Fatalf("skip acknowledgement without a file source: %+v", m)
		}
		if m.Content == corruptListAck && (m.TestName != "" || m.Transient) {
			t.Errorf("%s: a corrupt archive's name-list ack is a cached skip without a check: %+v", src.Name, m)
		}
		acknowledged[src.Name] = append(acknowledged[src.Name], m.Content)
	}
	want := map[string][]string{
		"data.zip": {"Content scan skipped: the zip archives", corruptListAck},
		"data.tar": {"Content scan skipped: the tar archives", corruptListAck},
		"data.7z":  {"Content scan skipped: the 7z archives", corruptListAck},
		// Listing a tar.gz costs a decompression: it loses its name checks too.
		"data.tar.gz": {"Content scan and member-name checks skipped: the tar.gz"},
		// A bare .gz is no format the archive passes take: file scope owns it.
		"data.gz":  {"Content scan skipped:"},
		"data.txt": {"Content scan skipped:"},
	}
	for name, prefixes := range want {
		got := acknowledged[name]
		if len(got) != len(prefixes) {
			t.Errorf("%s: %d skip acknowledgements, want exactly %d: %v", name, len(got), len(prefixes), got)
			continue
		}
		for _, prefix := range prefixes {
			n := 0
			for _, content := range got {
				if strings.HasPrefix(content, prefix) {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%s: acknowledged as %q, want exactly one %q", name, got, prefix)
			}
		}
	}
}

// tarGzMember is the fixture archive's only member: the whitespace in its NAME
// is a file-list finding and the keyword in its BODY a member-pass one, so a
// pass that opens the archive against the refusal leaves a visible trace.
const tarGzMember = "notes file.txt"

// tarGzFixture writes a VALID one-member .tar.gz. Valid on purpose: an archive
// refused on its SIZE has to be one both archive passes could otherwise walk -
// corrupt bytes would stop each of them for the wrong reason and prove nothing.
func tarGzFixture(t *testing.T) model.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data.tar.gz")
	testkit.WriteTarGz(t, path, testkit.Member{tarGzMember, "a password inside"})
	return model.ToFile(path, "data.tar.gz", -1, "")
}

// TestOverCapTarGzRefusedByBothArchivePasses: a .tar.gz over maxSizeTarGz is
// opened by NEITHER archive pass (listing it costs a decompression): no member
// finding, no diagnostic, one note.
func TestOverCapTarGzRefusedByBothArchivePasses(t *testing.T) {
	archive := tarGzFixture(t)
	cfg := planConfig([]config.RuleSpec{{
		Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "found"},
		},
	}})
	cfg.General.MaxSizeTarGz = 1
	plan := compilePlan(t, cfg)

	messages, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil)
	var got, opened []model.Message
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok || src.Path != archive.Path {
			continue
		}
		// A member carries the ARCHIVE's path under its own name, so
		// anything filed under the member name is a walk that happened.
		if src.Name == tarGzMember {
			opened = append(opened, m)
			continue
		}
		got = append(got, m)
	}
	if len(opened) > 0 {
		t.Errorf("neither archive pass may open it, yet its member drew findings: %v", opened)
	}
	for _, d := range diags {
		if strings.Contains(d.Message, archive.Name) {
			t.Errorf("neither archive pass may read it, yet a diagnostic reports on it: %s", d.Message)
		}
	}
	want := []string{": Content scan and member-name checks skipped: the tar.gz archives of this package are larger than maxSizeTarGz (1 byte) in total."}
	var notes []string
	for _, m := range got {
		if m.Kind == model.Finding {
			t.Errorf("the refusal must be a skip acknowledgement carrying its reason: %+v", m)
		}
		notes = append(notes, m.TestName+": "+m.Content)
	}
	if !slices.Equal(notes, want) {
		t.Errorf("acknowledgements are\n %q\nwant %q", notes, want)
	}
}

// TestArchiveTotals pins the package totals: per type, first fit in RelPath
// order, a stat error counting 0; only archives with content work count, a
// tar.gz also with name checks alone.
func TestArchiveTotals(t *testing.T) {
	dir := t.TempDir()
	file := func(name string, size int) model.File {
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, bytes.Repeat([]byte("x"), size))
		return model.ToFile(path, name, -1, "")
	}
	// c.zip is listed first but sorts after a and b; d.zip still fits after it.
	files := []model.File{file("c.zip", 6), file("a.zip", 6), file("b.zip", 3), file("d.zip", 1), file("e.7z", 6),
		file("f.tar.gz", 11), file("g.tar", 4), file("big.txt", 20), model.ToFile(filepath.Join(dir, "gone.zip"), "gone.zip", 0, "")}
	lim := config.Limits{MaxSizeZip: 10, MaxSize7z: 5, MaxSizeTar: 3, MaxSizeTarGz: 10}
	plan := compilePlan(t, fusedWalkConfig())
	list, members := plan.scope(ScopeArchiveFileList), plan.scope(ScopeArchiveMember)
	refusedNotes := func(notes []model.Message, refused map[string]bool) []string {
		var got []string
		for _, n := range notes {
			src := n.Source.(model.File)
			if !refused[src.Path] || n.TestName != "" {
				t.Errorf("note %+v does not match the verdicts %v", n, refused)
			}
			got = append(got, src.Name+": "+n.Content)
		}
		if len(refused) != len(got) {
			t.Errorf("%d verdicts, %d notes", len(refused), len(got))
		}
		return got
	}

	want := []string{"c.zip: Content scan skipped: the zip archives of this package are larger than maxSizeZip (10 bytes) in total.",
		"e.7z: Content scan skipped: the 7z archives of this package are larger than maxSize7z (5 bytes) in total.",
		"f.tar.gz: Content scan and member-name checks skipped: the tar.gz archives of this package are larger than maxSizeTarGz (10 bytes) in total.",
		"g.tar: Content scan skipped: the tar archives of this package are larger than maxSizeTar (3 bytes) in total."}
	if got := refusedNotes(archiveTotals(lim, nil, list, members, files)); !slices.Equal(got, want) {
		t.Errorf("refused %q, want %q", got, want)
	}
	noNames := []string{want[0], want[1], "f.tar.gz: Content scan skipped: the tar.gz archives of this package are larger than maxSizeTarGz (10 bytes) in total.", want[3]}
	if got := refusedNotes(archiveTotals(lim, nil, nil, members, files)); !slices.Equal(got, noNames) {
		t.Errorf("no name checks: refused %q, want %q", got, noNames)
	}
	if got := refusedNotes(archiveTotals(lim, nil, list, nil, files)); !slices.Equal(got, want[2:3]) {
		t.Errorf("name checks alone: refused %q, want %q", got, want[2:3])
	}
	if got := refusedNotes(archiveTotals(lim, nil, nil, nil, files)); got != nil {
		t.Errorf("nothing scheduled: refused %q, want none", got)
	}
	// Equal RelPaths: the Path decides, whatever the input order.
	dup := func(name string) model.File { f := file(name, 6); f.RelPath = "dup.zip"; return f }
	if _, refused := archiveTotals(lim, nil, nil, members, []model.File{dup("y.zip"), dup("x.zip")}); len(refused) != 1 || !refused[filepath.Join(dir, "y.zip")] {
		t.Errorf("equal RelPaths: refused %v, want only y.zip", refused)
	}
}

// fusedWalkConfig is the one-rule config the fused-walk tests run: a keyword the
// fixture members carry, over the check's own scopes (file and archive-member),
// so a member-scope entry admits the container and the content walk happens.
func fusedWalkConfig() config.Config {
	return planConfig([]config.RuleSpec{{
		Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "found"},
		},
	}})
}

// runPipeline runs the whole pipeline over files and reports its messages
// together with the number of tar.gz streams it decompressed.
func runPipeline(t *testing.T, cfg config.Config, files []model.File) ([]model.Message, int64) {
	t.Helper()
	plan := compilePlan(t, cfg)

	before := parsers.TarGzStreamOpens()
	messages, _, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, files, nil)
	opens := parsers.TarGzStreamOpens() - before
	return messages, opens
}

// TestAtCapTarGzWalkedOnce pins that at the cap, not over it, a .tar.gz is walked once
// for both archive scopes and nothing about it is acknowledged as skipped.
func TestAtCapTarGzWalkedOnce(t *testing.T) {
	archive := tarGzFixture(t)
	info, err := os.Stat(archive.Path)
	if err != nil {
		t.Fatalf("stat fixture: %v", err)
	}

	cfg := fusedWalkConfig()
	// At exactly the package total the archive is still walked; maxFileSize
	// binds its member, not the container.
	cfg.General.MaxSizeTarGz, cfg.General.MaxFileSize = info.Size(), int64(len("a password inside"))

	messages, opens := runPipeline(t, cfg, []model.File{archive})

	found := map[string]int{}
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		if m.Kind != model.Finding {
			t.Errorf("an archive under the cap must not be acknowledged as skipped: %q", m.Content)
			continue
		}
		if src.Name == tarGzMember {
			found[m.TestName]++
		}
	}
	// The whitespace in the member name is a file-list finding, the keyword in
	// its body a member-scope one - both off the single walk that produced them.
	if found["HasNoWhiteSpace"] != 1 {
		t.Errorf("expected the member name to be checked once, got %d findings: %v", found["HasNoWhiteSpace"], found)
	}
	if found["IsFreeOfKeywords"] != 1 {
		t.Errorf("expected the member body to be scanned once, got %d findings: %v", found["IsFreeOfKeywords"], found)
	}
	if opens != 1 {
		t.Errorf("the archive's stream was decompressed %d times, want exactly 1", opens)
	}
}

// tarGzTree writes a .tar.gz holding dirs directory entries in front of
// members regular members, each carrying the keyword.
func tarGzTree(t *testing.T, dirs, members int) model.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tree.tar.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create tar.gz: %v", err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for i := range dirs {
		header := &tar.Header{Name: fmt.Sprintf("dir %d/", i), Mode: 0o700, Typeflag: tar.TypeDir}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatalf("write directory header: %v", err)
		}
	}
	body := []byte("a password inside")
	for i := range members {
		header := &tar.Header{Name: fmt.Sprintf("notes %d.txt", i), Mode: 0o600, Size: int64(len(body))}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatalf("write member header: %v", err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatalf("write member: %v", err)
		}
	}
	for _, closer := range []io.Closer{tw, gz, f} {
		if err := closer.Close(); err != nil {
			t.Fatalf("close tar.gz: %v", err)
		}
	}
	return model.ToFile(path, "tree.tar.gz", -1, "")
}

// TestFusedWalkStoppedByUnpackLimitChecksNamesSoFar: a tar.gz walk the
// unpack limit stops part-way has seen the names before that point.
func TestFusedWalkStoppedByUnpackLimitChecksNamesSoFar(t *testing.T) {
	const members = 20
	archive := tarGzTree(t, 0, members)

	cfg := fusedWalkConfig()
	// Each member costs ~1 KiB of tar stream: the 4 KiB limit stops the walk
	// after a few of them.
	cfg.General.MaxUnpackedSize = 4096
	cfg.General.MaxFileSize = 1024

	messages, opens := runPipeline(t, cfg, []model.File{archive})

	names := 0
	var notes []string
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		switch {
		case m.Kind != model.Finding && src.Name == archive.Name:
			notes = append(notes, m.TestName+": "+m.Content)
		case m.TestName == "HasNoWhiteSpace":
			names++
		}
	}
	if names == 0 || names >= members {
		t.Errorf("the names before the stop must be checked and none after it, got %d of %d", names, members)
	}
	want := []string{
		"IsFreeOfKeywords: Content scan incomplete: unpacked data larger than maxUnpackedSize (4 KiB); the remaining members were not scanned.",
		": Member-name checks incomplete: unpacking stopped before the end of the archive; later names were not checked.",
	}
	if !slices.Equal(notes, want) {
		t.Errorf("notes\n %q\nwant %q", notes, want)
	}
	if opens != 1 {
		t.Errorf("the archive's stream was decompressed %d times, want 1", opens)
	}

	// A transient problem in the walk makes the list note transient too: the
	// server must not cache it.
	reg := NewRegistry()
	i := reg.index["IsFreeOfKeywords"]
	run := reg.defs[i].RunFile
	reg.defs[i].RunFile = func(ctx context.Context, f model.File, s Scope, b *Batch, r []*BoundRule) []model.Message {
		return append(run(ctx, f, s, b, r), model.Message{Kind: model.Skip, Transient: true})
	}
	cfg = withRequiredAnchors(cfg)
	plan, err := Compile(&cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	messages, _, _ = applyAllChecks(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil)
	stopped := slices.IndexFunc(messages, func(m model.Message) bool { return m.Content == want[1][2:] })
	if stopped < 0 || !messages[stopped].Transient {
		t.Errorf("want %q, Transient, after a transient walk; got %+v", want[1][2:], messages)
	}
}

// TestFusedWalkTruncatedMemberListChecksTheFirstNames: the fused walk's
// member list is bounded like the file-list pass's: past the bound it keeps
// the first names.
func TestFusedWalkTruncatedMemberListChecksTheFirstNames(t *testing.T) {
	const memberCap = 4
	// Five headers over the cap, two unpack candidates under it.
	archive := tarGzTree(t, 3, 2)

	cfg := fusedWalkConfig()
	cfg.General.MaxArchiveMemberCount = memberCap

	messages, opens := runPipeline(t, cfg, []model.File{archive})

	content, names := 0, 0
	var skips []model.Message
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		switch {
		case m.Kind != model.Finding && src.Name == archive.Name:
			skips = append(skips, m)
		case m.TestName == "IsFreeOfKeywords" && src.ArchiveName != "":
			content++
		case m.TestName == "HasNoWhiteSpace":
			names++
		}
	}
	if content != 2 {
		t.Errorf("the content walk counts unpack candidates, so both members must still be scanned, got %d findings", content)
	}
	// The first four headers: three folders and one member, every name with a
	// space in it.
	if names != memberCap {
		t.Errorf("the first %d names must be checked, got %d findings", memberCap, names)
	}
	if len(skips) != 1 {
		t.Fatalf("a partial member list is acknowledged exactly once, got %d: %v", len(skips), skips)
	}
	want := fmt.Sprintf("Member-name checks incomplete: more members than maxArchiveMemberCount (%d); later names were not checked.", memberCap)
	if skips[0].Content != want {
		t.Errorf("the acknowledgement is\n %q\nwant %q", skips[0].Content, want)
	}
	if opens != 1 {
		t.Errorf("the archive's stream was decompressed %d times, want 1: no second walk to list it", opens)
	}
}

// TestUnreadableArchiveAcknowledgedOncePerPass pins one acknowledgement per pass for an
// unreadable archive, through the zip passes and the fused tar.gz walk alike; a corrupt
// archive is acknowledged the same way, worded as corrupt.
func TestUnreadableArchiveAcknowledgedOncePerPass(t *testing.T) {
	tests := []struct {
		name     string
		corrupt  bool // readable garbage instead of a locked fixture
		wantAcks int
	}{
		{"test.zip", false, 1},
		{"test.tar.gz", false, 1},
		{"test.zip", true, 1},
		{"test.tar.gz", true, 1},
		{"test.7z", true, 1},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s corrupt=%v", tt.name, tt.corrupt), func(t *testing.T) {
			if !tt.corrupt && os.Geteuid() == 0 {
				t.Skip("chmod 0 does not block root")
			}
			path := filepath.Join(t.TempDir(), tt.name)
			data := []byte("not an archive")
			if !tt.corrupt {
				fixture, err := os.ReadFile(filepath.Join("../testdata/archives", tt.name))
				if err != nil {
					t.Fatal(err)
				}
				data = fixture
			}
			testkit.WriteFile(t, path, data)
			if !tt.corrupt {
				if err := os.Chmod(path, 0); err != nil {
					t.Fatal(err)
				}
			}
			archive := model.ToFile(path, tt.name, -1, "")

			cfg := fusedWalkConfig()
			plan := compilePlan(t, cfg)
			messages, _, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil)

			reason := "the archive could not be read."
			if tt.corrupt {
				reason = "the archive is corrupt or not a valid archive."
			}
			wantContent := map[string]string{
				"IsFreeOfKeywords": "Content scan skipped: " + reason,
				"":                 "Member-name checks skipped: " + reason,
			}
			acks := map[string]int{}
			for _, m := range messages {
				if m.Kind == model.Finding {
					continue
				}
				if m.Transient == tt.corrupt {
					t.Errorf("Transient = %v, want %v (only a read failure stays uncached): %+v", m.Transient, !tt.corrupt, m)
				}
				if m.Content != wantContent[m.TestName] {
					t.Errorf("%s ack = %q, want %q", m.TestName, m.Content, wantContent[m.TestName])
				}
				acks[m.TestName]++
			}
			if acks["IsFreeOfKeywords"] != tt.wantAcks || acks[""] != tt.wantAcks || len(acks) > 2 {
				t.Errorf("want %d content and %d name-list ack, got %v", tt.wantAcks, tt.wantAcks, acks)
			}
		})
	}
}

// TestMissingBareGzipAcknowledgedOnce: a .gz the archive pass does not handle is
// acknowledged by the file-scope content scan alone, not once per pass.
func TestMissingBareGzipAcknowledgedOnce(t *testing.T) {
	archive := model.ToFile(filepath.Join(t.TempDir(), "data.csv.gz"), "data.csv.gz", -1, "")

	messages, _ := runPipeline(t, fusedWalkConfig(), []model.File{archive})

	var acks []model.Message
	for _, m := range messages {
		if m.Kind != model.Finding {
			acks = append(acks, m)
		}
	}
	if len(acks) != 1 || !acks[0].Transient || acks[0].Content != "Content scan skipped: the file could not be read." {
		t.Errorf("want one transient file read skip ack, got %+v", acks)
	}
}

// TestBareGzipIsNoArchiveForTheArchivePasses: a readable .gz that is not a
// tar.gz is no format the archive walk opens, so neither archive pass nor the
// secrets scan walks it and no "Unsupported archive type" warning is raised.
func TestBareGzipIsNoArchiveForTheArchivePasses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.csv.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	if _, err := zw.Write([]byte("a,b\n1,2\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := withSecretsRule(t, fusedWalkConfig())
	cfg.Rules = append(cfg.Rules, config.RuleSpec{Name: "member-names", Check: "HasOnlyASCII", Scope: []string{"archive-file-list"}, Enabled: true})
	plan := compilePlan(t, cfg)

	_, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, []model.File{model.ToFile(path, "data.csv.gz", -1, "")}, nil)

	for _, d := range diags {
		if strings.Contains(d.Message, "archive") {
			t.Errorf("unexpected archive diagnostic for a bare .gz: %+v", d)
		}
	}
}

// TestOverCapTarGzJudgesNoFileListRule pins that a member list never walked marks no
// rule alive or dead. The walked control archive keeps a silent rule name distinct
// from a silent scope. The bookkeeping is per scope, so a refused archive can still leave a rule dead.
func TestOverCapTarGzJudgesNoFileListRule(t *testing.T) {
	cfg := planConfig(nil)
	cfg.Rules = []config.RuleSpec{asciiRule("list-dead", []string{"archive-file-list"}, "zzz-no-such-member")}
	cfg.General.MaxSizeTarGz, cfg.General.MaxSizeZip = 1, 1
	plan := compilePlan(t, cfg)

	run := func(file model.File) []model.Diagnostic {
		_, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, []model.File{file}, nil)
		return diags
	}

	// The refused archive leaves the scope unexercised: no verdict on its rules.
	assertRuleDiags(t, run(tarGzFixture(t)), model.DiagWarning, 0, "list-dead")
	// A zip over its total is still listed - and the very same rule is then reported dead.
	zip := model.ToFile(buildNamedZip(t, []string{"alpha.txt"}), "data.zip", -1, "")
	assertRuleDiags(t, run(zip), model.DiagWarning, 1, "list-dead")
}

// TestCheapListArchiveFeedsPDFFilesOnlyForFileListEntries: the cheap listing
// of a zip has one observable outside its own findings, the pdf_files report
// - an archive's PDF members reach it from that walk alone.
func TestCheapListArchiveFeedsPDFFilesOnlyForFileListEntries(t *testing.T) {
	// The PDF list classifies by name, so the member only has to be NAMED like a
	// PDF - buildNamedZip's one-byte bodies are what it holds.
	const member = "inner.pdf"
	archive := model.ToFile(buildNamedZip(t, []string{member}), "bundle.zip", -1, "")

	// The checks that read an archive's member NAMES: switching all of them off
	// is what empties the file-list scope, one of them back on is what fills it.
	fileListChecks := []string{"IsValidName", "HasOnlyASCII", "HasNoWhiteSpace", "HasFileNameSpecialChars", "IsFileNameTooLong"}

	// The loop variable is the one name check left on, empty for none.
	for _, enabled := range []string{"", "HasNoWhiteSpace"} {
		name, wantEntries := "no list entries", 0
		if enabled != "" {
			name, wantEntries = "one list entry", 1
		}
		wantTracked := enabled != ""
		t.Run(name, func(t *testing.T) {
			// The keyword check is declared off, so nothing content-scans the
			// archive either and the listing walk is the only way to its members.
			cfg := planConfig([]config.RuleSpec{{Name: "keywords", Check: "IsFreeOfKeywords", Enabled: false}})
			for _, check := range fileListChecks {
				cfg.Rules = append(cfg.Rules, config.RuleSpec{Name: check, Check: check, Enabled: check == enabled})
			}
			plan := compilePlan(t, cfg)
			if got := len(plan.scope(ScopeArchiveFileList)); got != wantEntries {
				t.Fatalf("the fixture must leave %d file-list entries, got %d", wantEntries, got)
			}

			_, _, tracked := applyAllChecks(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil)

			got := slices.ContainsFunc(tracked, func(f model.File) bool {
				return f.ArchiveName == archive.Name && f.Name == member
			})
			if got != wantTracked {
				t.Errorf("pdf_files holds %s > %s: %v, want %v (report: %+v)", archive.Name, member, got, wantTracked, tracked)
			}
		})
	}
}

// TestArchiveParallelProcessing tests that all archives of the same type
// (with different extensions) are processed and their messages are preserved.
// This test ensures the message truncation bug doesn't regress.
func TestArchiveParallelProcessing(t *testing.T) {
	// Create mock archive files with the same base name but different extensions
	files := []model.File{
		{Path: "test1.7z", Name: "test1.7z", IsArchive: true},
		{Path: "test1.tar", Name: "test1.tar", IsArchive: true},
		{Path: "test1.zip", Name: "test1.zip", IsArchive: true},
		{Path: "test2.7z", Name: "test2.7z", IsArchive: true},
		{Path: "test2.tar", Name: "test2.tar", IsArchive: true},
		{Path: "test2.zip", Name: "test2.zip", IsArchive: true},
		{Path: "regular.txt", Name: "regular.txt", IsArchive: false}, // Non-archive file
	}

	// Mock check that always returns a message for archive files
	mockArchiveCheck := mockEntry("mockArchiveCheck", func(file model.File) []model.Message {
		if !file.IsArchive {
			return []model.Message{}
		}
		return []model.Message{
			{
				Content: "Test issue found in archive " + file.Name,
				Source:  file,
			},
		}
	})

	// Test the function that specifically handles archives
	messages := applyChecksFilteredByFileOnArchive(context.Background(), &diagSink{}, limitsOf(config.Config{}), nil, []PlanEntry{mockArchiveCheck}, files)

	// Verify that all archive files were processed
	expectedArchiveCount := 6 // 6 archive files
	if len(messages) != expectedArchiveCount {
		t.Fatalf("Expected %d messages (one per archive), got %d", expectedArchiveCount, len(messages))
	}

	// Verify each archive file generated a message
	archiveNames := make(map[string]bool)
	for _, msg := range messages {
		archiveNames[msg.Source.(model.File).Name] = true
	}

	expectedArchives := []string{"test1.7z", "test1.tar", "test1.zip", "test2.7z", "test2.tar", "test2.zip"}
	for _, expected := range expectedArchives {
		if !archiveNames[expected] {
			t.Errorf("Missing message for archive: %s", expected)
		}
	}

	// Verify no duplicate processing
	if len(archiveNames) != expectedArchiveCount {
		t.Errorf("Expected %d unique archives, found %d", expectedArchiveCount, len(archiveNames))
	}
}
