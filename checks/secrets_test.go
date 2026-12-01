package checks

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// goScanner is an in-process secretScanner: it records what bind built it
// with and what each run was handed, and reports what report returns for each
// file. The orchestration tests run the secrets check through it, so they need
// neither a scanner binary nor a shell.
type goScanner struct {
	report func(path string) []secretFinding        // nil: no finding
	err    error                                    // returned by every run
	hook   func(ctx context.Context, run int) error // when set, ends each run, numbered from 0, and may fail it
	// perRule has the factory build a goScanner of its own for each rule,
	// in rules by binary, with this one's report and hook.
	perRule bool

	// What bind built it with.
	binary   string
	maxProcs int
	rules    map[string]*goScanner

	// spool, when set, is measured at each run: the bytes of the copies its
	// directory holds, in peaks, and its scan folders, in folders.
	spool    *spool
	peaks    []int64
	folders  []int
	mu       sync.Mutex // guards what the runs record
	runs     int
	dirs     []string          // each run's folder
	paths    []string          // the files the runs read: a symlink's target for a symlink
	contents map[string]string // the files among paths, read during the run
	names    [][]string        // per run: the names of the files read, sorted, a copy's number cut
}

// copyNumber is the sequence number the spool puts before a copy's name.
var copyNumber = regexp.MustCompile(`^[0-9]+_`)

// Scan walks dir as betterleaks does: every regular file, and every symlink
// to one, is read - its target for a symlink - and handed to report by the
// path it is read at. A finding report returns for that path is named, as
// betterleaks names it, by the path in dir the file was found through.
func (s *goScanner) Scan(ctx context.Context, dir string) ([]secretFinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run := s.runs
	s.runs++
	s.dirs = append(s.dirs, dir)
	if s.contents == nil {
		s.contents = map[string]string{}
	}
	if s.spool != nil {
		used, folders := spoolUsage(s.spool.dir)
		s.peaks, s.folders = append(s.peaks, used), append(s.folders, folders)
	}
	var names []string
	var out []secretFinding
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		read := p
		if d.Type()&fs.ModeSymlink != 0 {
			if read, err = filepath.EvalSymlinks(p); err != nil {
				return err
			}
		}
		if fi, err := os.Stat(read); err != nil || !fi.Mode().IsRegular() {
			return nil
		}
		s.paths = append(s.paths, read)
		names = append(names, copyNumber.ReplaceAllString(filepath.Base(p), ""))
		// Read now: a temp copy is gone once the check returns.
		data, err := os.ReadFile(read)
		if err != nil {
			return err
		}
		s.contents[read] = string(data)
		if s.report != nil {
			for _, fd := range s.report(read) {
				if fd.Path == read {
					fd.Path = p
				}
				out = append(out, fd)
			}
		}
		return nil
	})
	slices.Sort(names)
	s.names = append(s.names, names)
	if err != nil {
		return nil, err
	}
	if s.hook != nil {
		if err := s.hook(ctx, run); err != nil {
			return nil, err
		}
	}
	return out, s.err
}

// factory is the scannerFactory bind is handed: it records the binary and the
// cap and returns the fake itself, or with perRule a new one for the rule.
func (s *goScanner) factory(binary string, maxProcs int, _ bool) (secretScanner, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perRule {
		if s.rules == nil {
			s.rules = map[string]*goScanner{}
		}
		r := &goScanner{report: s.report, hook: s.hook, binary: binary, maxProcs: maxProcs}
		s.rules[binary] = r
		return r, nil
	}
	s.binary, s.maxProcs = binary, maxProcs
	return s, nil
}

// handed reports whether some path the scanner was handed satisfies match.
func (s *goScanner) handed(match func(string) bool) bool {
	return slices.ContainsFunc(s.paths, match)
}

// echoFinding reports one finding (rule "fake-rule", line 1) for every regular
// file, so a test can map findings back to sources whose temp paths it cannot
// know in advance.
func echoFinding(p string) []secretFinding {
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	return []secretFinding{{Path: p, Rule: "fake-rule", Line: 1}}
}

// fakeSecretsRegistry is the real registry with the secrets check's scanner
// replaced by fake.
func fakeSecretsRegistry(fake *goScanner) Registry {
	registry := NewRegistry()
	registry.defs[registry.index["IsFreeOfSecrets"]].Bind = func(spec config.RuleSpec, general *config.GeneralConfig) (*BoundRule, error) {
		return bindSecretsWith(spec, general, fake.factory)
	}
	return registry
}

// runSecretsRule runs the secrets check over repository through the registry,
// with its scanner replaced by fake, in a run of its own: Begin before, End
// after, as the engine runs it.
func runSecretsRule(t *testing.T, ctx context.Context, cfg config.Config, repository model.Repository, fake *goScanner) []model.Message {
	t.Helper()
	return runRepoRuleIn(t, ctx, fakeSecretsRegistry(fake), "IsFreeOfSecrets", cfg, repository, nil)
}

// testRun is a run for the tests that drive the secrets staging below the
// registry: its spool is sp and its stage empty. The test's cleanup ends it.
func testRun(t *testing.T, sp *spool) *Session {
	t.Helper()
	s := &Session{spool: sp, stage: testStage()}
	t.Cleanup(s.End)
	return s
}

// testInput is the scanner input of a rule of its own over files, in a
// testRun of sp.
func testInput(t *testing.T, sp *spool, files ...model.File) scanInput {
	t.Helper()
	run := testRun(t, sp)
	return scanInput{run: run, rs: run.addScan(&secretAttrs{}), files: files}
}

// runScan runs the secrets scan of the rule with attrs over repo in in's run,
// with the rule added to the run first, as Begin adds the plan's.
func runScan(ctx context.Context, in *scanInput, repo model.Repository, attrs *secretAttrs, limits config.Limits, memberFilter *config.Selector) []model.Message {
	in.rs = in.run.addScan(attrs)
	return runSecretsScan(ctx, in, repo, limits, memberFilter)
}

// testStage is an empty stage with gates, on a secrets side that wants every
// member.
func testStage(gates ...secretGate) *secretStage {
	return &secretStage{gates: gates, wantsAllMembers: true, files: map[string]*stagedFile{}, archives: map[string]*stagedFile{}}
}

// secretsTestConfig declares one enabled secrets rule with an empty parameter set
// (the default scanner) for the fixtures to amend.
func secretsTestConfig(generalOverride *config.GeneralConfig) config.Config {
	general := &config.GeneralConfig{
		MaxArchiveFileSize:     10 * 1024 * 1024,
		MaxTotalArchiveMemory:  100 * 1024 * 1024,
		MaxContentScanFileSize: 1024 * 1024 * 1024,
	}
	if generalOverride != nil {
		general = generalOverride
	}
	return config.Config{
		General: general,
		Rules: []config.RuleSpec{{
			Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: true,
			Params: []map[string]interface{}{{}},
		}},
	}
}

// secretsRuleSpec returns the secrets scan's rule in cfg, the spec the fixtures amend.
// Looked up by check, and refused where the fixture declares two, so an
// amendment can never land on a rule it was not written for.
func secretsRuleSpec(t *testing.T, cfg *config.Config) *config.RuleSpec {
	t.Helper()
	var found *config.RuleSpec
	for i := range cfg.Rules {
		if cfg.Rules[i].Check != "IsFreeOfSecrets" {
			continue
		}
		if found != nil {
			t.Fatal("the fixture declares several IsFreeOfSecrets rules; which one to amend is ambiguous")
		}
		found = &cfg.Rules[i]
	}
	if found == nil {
		t.Fatal("the fixture declares no IsFreeOfSecrets rule")
	}
	return found
}

// TestIsFreeOfSecretsFindingWordedByCount pins the singular for one finding
// and the plural for two, also when both are one rule's.
func TestIsFreeOfSecretsFindingWordedByCount(t *testing.T) {
	content := tempFile(t, []byte("x\n"))
	defer os.Remove(content)
	for _, tt := range []struct {
		lines []int
		want  string
	}{
		{[]int{1}, "Possible secret detected: generic-api-key (line 1)"},
		{[]int{1, 4}, "Possible secrets detected: generic-api-key (lines 1, 4)"},
	} {
		fake := &goScanner{report: func(p string) []secretFinding {
			var out []secretFinding
			for _, l := range tt.lines {
				out = append(out, secretFinding{Path: p, Rule: "generic-api-key", Line: l})
			}
			return out
		}}
		file := model.File{Path: content, Name: "data.txt", Size: 2}
		msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: []model.File{file}}, fake)
		if len(msgs) != 1 || msgs[0].Content != tt.want {
			t.Errorf("got %v, want one message %q", msgs, tt.want)
		}
	}
}

func TestIsFreeOfSecretsPlainFileFindings(t *testing.T) {
	content := tempFile(t, []byte("stripe_key = \"sk_live_whatever\"\n"))
	defer os.Remove(content)

	fake := &goScanner{report: func(p string) []secretFinding {
		if p != content {
			return nil
		}
		return []secretFinding{
			{Path: p, Rule: "stripe-access-token", Line: 1},
			{Path: p, Rule: "stripe-access-token", Line: 7},
			{Path: p, Rule: "generic-api-key", Line: 3},
		}
	}}
	file := model.File{Path: content, Name: "data.txt", Size: 10}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: []model.File{file}}, fake)

	if len(msgs) != 1 {
		t.Fatalf("expected 1 condensed message, got %d: %v", len(msgs), msgs)
	}
	want := "Possible secrets detected: generic-api-key (line 3); stripe-access-token (lines 1, 7)"
	if msgs[0].Content != want {
		t.Errorf("content mismatch:\n got: %s\nwant: %s", msgs[0].Content, want)
	}
	if src, ok := msgs[0].Source.(model.File); !ok || src.Name != "data.txt" {
		t.Errorf("finding not mapped back to source file: %v", msgs[0].Source)
	}
	if fake.runs != 1 || !slices.Equal(fake.paths, []string{content}) {
		t.Errorf("want one run over the file where it is, got %d run(s) over %v", fake.runs, fake.paths)
	}
}

// TestIsFreeOfSecretsSizeGate pins the two whole-file size caps and their
// COMPOSITION: the [general] gate, the rule's own maxFileSize, and - where both
// are set - the lower of the two, named in the acknowledgement so an operator
// reads which one dropped the file.
func TestIsFreeOfSecretsSizeGate(t *testing.T) {
	small := tempFile(t, []byte("small"))
	big := tempFile(t, []byte(strings.Repeat("x", 2048)))
	defer os.Remove(small)
	defer os.Remove(big)

	tests := []struct {
		name           string
		maxContentScan int64
		maxFileSize    int64 // 0 = the rule declares no cap of its own
		wantLimit      string
	}{
		{"the global gate binds with no rule cap", 1024, 0, "exceeds maximum (1024 bytes)"},
		{"the rule's cap binds below the global gate", 1024 * 1024, 1024, "exceeds the rule's maxFileSize (1024 bytes)"},
		{"the global gate still binds under a laxer rule cap", 1024, 1024 * 1024, "exceeds maximum (1024 bytes)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := secretsTestConfig(&config.GeneralConfig{
				MaxArchiveFileSize:     10 * 1024 * 1024,
				MaxTotalArchiveMemory:  100 * 1024 * 1024,
				MaxContentScanFileSize: tt.maxContentScan,
			})
			if tt.maxFileSize > 0 {
				secretsRuleSpec(t, &cfg).Params[0]["maxFileSize"] = tt.maxFileSize
			}

			files := []model.File{
				{Path: small, Name: "small.txt", Size: 5},
				{Path: big, Name: "big.txt", Size: 2048},
			}
			fake := &goScanner{}
			msgs := runSecretsRule(t, context.Background(), cfg, model.Repository{Files: files}, fake)

			if len(msgs) != 1 || !msgs[0].Skipped {
				t.Fatalf("expected exactly one aggregate skip message, got %v", msgs)
			}
			if !strings.Contains(msgs[0].Content, "of 1 file:") || !strings.Contains(msgs[0].Content, tt.wantLimit) {
				t.Errorf("skip message should count 1 oversized file against %q: %s", tt.wantLimit, msgs[0].Content)
			}
			if !slices.Equal(fake.paths, []string{small}) {
				t.Errorf("only the small file may reach the scanner, got %v", fake.paths)
			}
		})
	}
}

// TestIsFreeOfSecretsSizeGateReadsTheDisk: the gate measures the file on
// disk, not the size the collector recorded - for CKAN, resource metadata that
// may understate the FileStore file.
func TestIsFreeOfSecretsSizeGateReadsTheDisk(t *testing.T) {
	big := filepath.Join(t.TempDir(), "big.txt")
	testkit.WriteFile(t, big, []byte(strings.Repeat("x", 2048)))
	cfg := secretsTestConfig(&config.GeneralConfig{
		MaxArchiveFileSize:     10 * 1024 * 1024,
		MaxTotalArchiveMemory:  100 * 1024 * 1024,
		MaxContentScanFileSize: 1024,
	})
	files := []model.File{{Path: big, Name: "big.txt", Size: 5}} // the record understates it
	fake := &goScanner{}
	msgs := runSecretsRule(t, context.Background(), cfg, model.Repository{Files: files}, fake)

	if len(msgs) != 1 || !msgs[0].Skipped || !strings.Contains(msgs[0].Content, "of 1 file:") {
		t.Fatalf("expected one aggregate skip for the oversized file, got %v", msgs)
	}
	if len(fake.paths) != 0 {
		t.Errorf("an oversized file reached the scanner: %v", fake.paths)
	}
}

// TestIsFreeOfSecretsRuleSizeGateArchive pins WHERE the rule's cap is measured
// on an archive: on the container, before extraction - so an archive over the
// cap contributes no member to the scan, however small the member is.
func TestIsFreeOfSecretsRuleSizeGateArchive(t *testing.T) {
	dir := t.TempDir()
	zipPath := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{{"inner/secret.txt", "token = abc\n"}}...)
	plain := filepath.Join(dir, "notes.txt")
	testkit.WriteFile(t, plain, []byte("token = abc\n"))

	cfg := secretsTestConfig(nil)
	zipSize := model.FileSize(zipPath)
	// One byte under the container's size: the member would pass every member
	// limit, so only a gate on the container itself can keep it out.
	secretsRuleSpec(t, &cfg).Params[0]["maxFileSize"] = zipSize - 1

	files := []model.File{
		{Path: plain, Name: "notes.txt", Size: model.FileSize(plain)},
		{Path: zipPath, Name: "data.zip", Size: zipSize, IsArchive: true},
	}
	fake := &goScanner{}
	msgs := runSecretsRule(t, context.Background(), cfg, model.Repository{Files: files}, fake)

	if len(msgs) != 1 || !msgs[0].Skipped || !strings.Contains(msgs[0].Content, "of 1 file:") {
		t.Fatalf("expected exactly one aggregate skip message counting the archive, got %v", msgs)
	}
	if !slices.Equal(fake.paths, []string{plain}) {
		t.Errorf("only the file within the rule's cap may reach the scanner, got %v", fake.paths)
	}
}

func TestIsFreeOfSecretsArchiveExtraction(t *testing.T) {
	dir := t.TempDir()
	zipPath := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{
		{"inner/secret.txt", "token = abc\n"},
		{"inner/too-big.txt", strings.Repeat("y", 4096)},
	}...)

	general := &config.GeneralConfig{
		MaxArchiveFileSize:     1024, // big member exceeds this
		MaxTotalArchiveMemory:  100 * 1024 * 1024,
		MaxContentScanFileSize: 1024 * 1024,
	}
	archive := model.File{Path: zipPath, Name: "data.zip", Size: model.FileSize(zipPath), IsArchive: true}
	fake := &goScanner{report: echoFinding}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(general), model.Repository{Files: []model.File{archive}}, fake)

	if len(fake.paths) != 1 || !strings.HasSuffix(fake.paths[0], "_secret.txt") || fake.contents[fake.paths[0]] != "token = abc\n" {
		t.Fatalf("want the small member, and only it, extracted and scanned, got %v %v", fake.paths, fake.contents)
	}
	// The finding in the temp copy is reported against the member, and the
	// iterator's skip of the oversized member is handed on.
	foundFinding, foundSkip := false, false
	for _, m := range msgs {
		src, isFile := m.Source.(model.File)
		if !isFile {
			continue
		}
		if !m.Skipped && src.Name == "inner/secret.txt" && src.ArchiveName == "data.zip" && src.Path == zipPath {
			foundFinding = true
		}
		if m.Skipped && strings.Contains(src.Name, "too-big") {
			foundSkip = true
		}
	}
	if !foundFinding {
		t.Errorf("expected the finding on the member inner/secret.txt of data.zip, got %v", msgs)
	}
	if !foundSkip {
		t.Errorf("expected a skip acknowledgement for the oversized member, got %v", msgs)
	}
	// Temp extraction dir must be gone afterwards.
	if dir := filepath.Dir(fake.paths[0]); dirExists(dir) {
		t.Errorf("temp extraction dir left behind: %s", dir)
	}
}

// dirExists reports whether p is an existing directory.
func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// TestExtractArchivesWriteFailureKeepsAcks pins a member whose temp copy cannot
// be written: it is left out and counted as lost, and the acknowledgements
// about other members are kept.
func TestExtractArchivesWriteFailureKeepsAcks(t *testing.T) {
	dir := t.TempDir()
	// Oversized member FIRST so its skip ack is recorded while the iterator
	// buffers the first scannable member (i.e. before the write failure).
	zipPath := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{
		{"big.txt", strings.Repeat("y", 4096)},
		{"small.txt", "token = abc\n"},
	}...)

	cfg := secretsTestConfig(&config.GeneralConfig{
		MaxArchiveFileSize:     1024, // big.txt exceeds this -> ack recorded
		MaxTotalArchiveMemory:  100 * 1024 * 1024,
		MaxContentScanFileSize: 1024 * 1024,
	})
	archive := model.File{Path: zipPath, Name: "data.zip", Size: model.FileSize(zipPath), IsArchive: true}

	// A temp dir that does not exist makes every write of a member fail.
	in := testInput(t, &spool{dir: filepath.Join(dir, "missing")}, archive)
	// No lists in this config, so the scan's selector filters nothing.
	messages := walkArchive(context.Background(), &in, 0, cfg.General.Limits(), nil)

	if len(in.inputs) != 0 || len(in.lost) != 1 {
		t.Errorf("the member whose write fails must be left out and counted: inputs %v, lost %d", in.inputs, len(in.lost))
	}
	foundAck := false
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if m.Skipped && ok && strings.Contains(src.Name, "big.txt") {
			foundAck = true
		}
	}
	if !foundAck {
		t.Errorf("a write failure must not drop already-recorded skip acknowledgements, got %v", messages)
	}
}

// docxXML is a minimal word/document.xml with one paragraph per text.
func docxXML(paragraphs ...string) string {
	var body strings.Builder
	for _, p := range paragraphs {
		body.WriteString("<w:p><w:r><w:t>" + p + "</w:t></w:r></w:p>")
	}
	return `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` + body.String() + `</w:body></w:document>`
}

// TestIsFreeOfSecretsTopLevelContainers pins A10: a top-level pdf, xlsx or docx
// reaches the scanner as the text pc extracts from it, in a .txt temp file, and
// a finding in it is reported against the original file. The scanner cannot
// read those formats itself, so passing them raw scanned nothing.
func TestIsFreeOfSecretsTopLevelContainers(t *testing.T) {
	dir := t.TempDir()
	docx := testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), []testkit.Member{{"word/document.xml", docxXML("first", "token in docx")}}...)
	pdf := writePDFFixture(t, testkit.PDF("clean page", "token in pdf"))
	tests := []struct {
		file model.File
		text string // a piece of the text the scanner must see
	}{
		{model.File{Path: docx, Name: "notes.docx"}, "token in docx"},
		{model.File{Path: "../testdata/test.xlsx", Name: "test.xlsx"}, "column2"},
		{pdf, "token in pdf"},
	}
	for _, tt := range tests {
		t.Run(tt.file.Name, func(t *testing.T) {
			tt.file.Size = model.FileSize(tt.file.Path)
			fake := &goScanner{report: echoFinding}
			msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: []model.File{tt.file}}, fake)

			if len(fake.contents) != 1 || len(fake.paths) != 1 {
				t.Fatalf("want exactly the extracted text scanned, got %v", fake.paths)
			}
			for p, content := range fake.contents {
				if p == tt.file.Path || !strings.HasSuffix(p, "_"+tt.file.Name+".txt") {
					t.Errorf("the scanner must get a .txt copy of the extracted text, got %q", p)
				}
				if !strings.Contains(content, tt.text) {
					t.Errorf("the scanned copy lacks %q: %q", tt.text, content)
				}
			}
			if len(msgs) != 1 || msgs[0].Skipped {
				t.Fatalf("want one finding, got %v", msgs)
			}
			if src, ok := msgs[0].Source.(model.File); !ok || src.Name != tt.file.Name || src.Path != tt.file.Path {
				t.Errorf("finding not mapped back to %s: %+v", tt.file.Name, msgs[0].Source)
			}
		})
	}
}

// TestIsFreeOfSecretsTopLevelNonContainers pins the fall-through: a file named
// like a container that is not one (no zip, no %PDF magic) reaches the scanner
// as itself, with no acknowledgement.
func TestIsFreeOfSecretsTopLevelNonContainers(t *testing.T) {
	dir := t.TempDir()
	fakeDOCX := filepath.Join(dir, "fake.docx")
	fakePDF := filepath.Join(dir, "fake.pdf")
	for _, p := range []string{fakeDOCX, fakePDF} {
		testkit.WriteFile(t, p, []byte("token = abc\n"))
	}
	files := []model.File{
		{Path: fakeDOCX, Name: "fake.docx", Size: 12},
		{Path: fakePDF, Name: "fake.pdf", Size: 12},
	}
	fake := &goScanner{}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: files}, fake)
	if len(msgs) != 0 {
		t.Errorf("want no message, got %v", msgs)
	}
	if want := []string{fakeDOCX, fakePDF}; !slices.Equal(fake.paths, want) {
		t.Errorf("each must reach the scanner as itself: got %v, want %v", fake.paths, want)
	}
}

// TestIsFreeOfSecretsHandsOnlyRegularFiles pins what never reaches the
// scanner: a directory - listed as one, or only found to be one - which it
// would scan recursively past pc's gates, a FIFO, which would block it, and a
// path that cannot be stat'ed, which betterleaks reports as clean. Only the
// last is acknowledged: Transient where a retry may clear the error.
func TestIsFreeOfSecretsHandsOnlyRegularFiles(t *testing.T) {
	dir := t.TempDir()
	// A folder named like an archive is listed as one too (IsArchive by name);
	// only IsDir keeps it from the archive walk.
	listedDir := filepath.Join(dir, "old.zip")
	foundDir := filepath.Join(dir, "folder.pdf")
	for _, d := range []string{listedDir, foundDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	plain := filepath.Join(dir, "plain.txt")
	testkit.WriteFile(t, plain, []byte("token = abc\n"))
	files := []model.File{
		{Path: listedDir, Name: "old.zip", IsDir: true, IsArchive: true},
		{Path: foundDir, Name: "folder.pdf", Size: 1},
		{Path: plain, Name: "plain.txt", Size: 12},
	}
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err == nil {
		files = append(files, model.File{Path: fifo, Name: "pipe", Size: 1})
	} else {
		t.Logf("no FIFO on this system: %v", err)
	}
	missing := model.File{Path: filepath.Join(dir, "gone.txt"), Name: "gone.txt", Size: 12}
	notDir := model.File{Path: filepath.Join(plain, "inner.txt"), Name: "inner.txt", Size: 12}
	files = append(files, missing, notDir)

	fake := &goScanner{}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: files}, fake)
	if !slices.Equal(fake.paths, []string{plain}) {
		t.Errorf("only the regular file may reach the scanner, got %v", fake.paths)
	}
	if len(msgs) != 2 {
		t.Fatalf("want one acknowledgement per path that could not be stat'ed, got %v", msgs)
	}
	for i, want := range []struct {
		file      model.File
		transient bool
	}{{missing, true}, {notDir, false}} {
		m := msgs[i]
		if !m.Skipped || m.Content != fileStatFailedReason || m.Transient != want.transient || m.Source != model.Source(want.file) {
			t.Errorf("acknowledgement %d = %+v, want %q on %s, Transient %v", i, m, fileStatFailedReason, want.file.Name, want.transient)
		}
	}
}

// cancelWhen is a context that reports itself cancelled once done holds, so a
// test can cancel a run at a chosen point of its staging.
type cancelWhen struct {
	context.Context
	done func() bool
}

func (c cancelWhen) Err() error {
	if c.done() {
		return context.Canceled
	}
	return nil
}

// TestIsFreeOfSecretsCancelledStaging pins that a cancelled caller stops the
// staging - before each top-level file, each archive and each member - and
// that the scanner is not started.
func TestIsFreeOfSecretsCancelledStaging(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	zipPath := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{
		{"a.txt", "token = abc\n"},
		{"b.txt", "token = abc\n"},
		{"c.txt", "token = abc\n"},
	}...)

	archive := model.File{Path: zipPath, Name: "data.zip", Size: model.FileSize(zipPath), IsArchive: true}
	missing := model.File{Path: filepath.Join(dir, "gone.txt"), Name: "gone.txt", Size: 5}
	broken := filepath.Join(dir, "broken.zip")
	testkit.WriteFile(t, broken, []byte("not a zip"))
	brokenArchive := model.File{Path: broken, Name: "broken.zip", Size: 9, IsArchive: true}
	general := &config.GeneralConfig{MaxArchiveFileSize: 1024, MaxTotalArchiveMemory: 1 << 20, MaxContentScanFileSize: 1 << 20}

	// Cancelled up front: the missing file is not stat'ed and the broken
	// archive not opened, so neither is acknowledged, and nothing is scanned.
	// The archive goes alone: the files are staged first, and a stop there
	// ends the run.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, f := range []model.File{missing, brokenArchive} {
		fake := &goScanner{}
		if msgs := runSecretsRule(t, ctx, secretsTestConfig(general), model.Repository{Files: []model.File{f}}, fake); len(msgs) != 0 || fake.runs != 0 {
			t.Errorf("a cancelled run over %s staged or scanned: %d run(s), messages %v", f.Name, fake.runs, msgs)
		}
	}

	// Cancelled once a member is staged: the walk stops there.
	t.Run("mid-walk", func(t *testing.T) {
		in := testInput(t, newSpool(0, nil), archive)
		copied := func() bool {
			in.run.spool.mu.Lock()
			defer in.run.spool.mu.Unlock()
			return in.run.spool.seq > 0
		}
		ctx := cancelWhen{context.Background(), copied}
		walkArchive(ctx, &in, 0, general.Limits(), nil)
		if len(in.inputs) != 1 {
			t.Errorf("want the walk stopped after one member, got %v", in.inputs)
		}
	})

	// Cancelled once the last copy is written: the scanner is not started.
	t.Run("before the scanner", func(t *testing.T) {
		docx := testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), []testkit.Member{{"word/document.xml", docxXML("token")}}...)
		file := model.File{Path: docx, Name: "notes.docx", Size: model.FileSize(docx)}
		copied := func() bool {
			copies, _ := filepath.Glob(filepath.Join(os.Getenv("TMPDIR"), "pc-secrets-*", "*"))
			return len(copies) > 0
		}
		fake := &goScanner{}
		runSecretsRule(t, cancelWhen{context.Background(), copied}, secretsTestConfig(general), model.Repository{Files: []model.File{file}}, fake)
		if fake.runs != 0 {
			t.Errorf("the scanner ran for a cancelled caller")
		}
	})
}

// TestIsFreeOfSecretsDamagedContainer pins the acknowledgement: a docx pc cannot
// parse gives the keyword check's skip reason and is not passed raw, where the
// scanner would read nothing of it and say nothing.
func TestIsFreeOfSecretsDamagedContainer(t *testing.T) {
	dir := t.TempDir()
	// Two word/document.xml parts: refused as unparsable.
	damaged := testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), []testkit.Member{
		{"word/document.xml", docxXML("token")},
		{"word/document.xml", docxXML("token")},
	}...)

	plain := filepath.Join(dir, "plain.txt")
	testkit.WriteFile(t, plain, []byte("nothing\n"))
	files := []model.File{
		{Path: damaged, Name: "notes.docx", Size: model.FileSize(damaged)},
		{Path: plain, Name: "plain.txt", Size: 8},
	}
	fake := &goScanner{}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: files}, fake)

	const parseAck = "Skipped secrets scan of file: container could not be parsed."
	if len(msgs) != 1 || !msgs[0].Skipped || msgs[0].Content != parseAck {
		t.Fatalf("want the parse acknowledgement only, got %v", msgs)
	}
	if src, ok := msgs[0].Source.(model.File); !ok || src.Name != "notes.docx" {
		t.Errorf("acknowledgement not on the docx: %+v", msgs[0].Source)
	}
	if !slices.Equal(fake.paths, []string{plain}) {
		t.Errorf("a damaged docx must not reach the scanner, got %v", fake.paths)
	}
}

// TestIsFreeOfSecretsTempDirUnavailable pins the one acknowledgement for a temp
// dir that cannot be created: it counts every file left unscanned for it - the
// archive and the docx whose text needed a copy, and the file scanned where it
// is, which the run's folder in the temp dir links - and the scanner does not
// run. It is Transient, so a retry is not served the incomplete result from
// cache.
func TestIsFreeOfSecretsTempDirUnavailable(t *testing.T) {
	dir := t.TempDir()
	docx := testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), []testkit.Member{{"word/document.xml", docxXML("token")}}...)
	zipPath := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{{"inner.txt", "token = abc\n"}}...)
	plain := filepath.Join(dir, "plain.txt")
	testkit.WriteFile(t, plain, []byte("nothing\n"))
	// A temp root that does not exist makes the temp dir's creation fail.
	t.Setenv("TMPDIR", filepath.Join(dir, "missing"))

	files := []model.File{
		{Path: docx, Name: "notes.docx", Size: model.FileSize(docx)},
		{Path: zipPath, Name: "data.zip", Size: model.FileSize(zipPath), IsArchive: true},
		{Path: plain, Name: "plain.txt", Size: 8},
	}
	fake := &goScanner{}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: files}, fake)
	const want = "Secrets scan incomplete: no temporary directory could be created; 3 files were not scanned."
	if len(msgs) != 1 || !msgs[0].Skipped || msgs[0].Content != want || !msgs[0].Transient {
		t.Fatalf("want %q only, got %v", want, msgs)
	}
	if _, ok := msgs[0].Source.(model.Repository); !ok {
		t.Errorf("acknowledgement not on the repository: %+v", msgs[0].Source)
	}
	if fake.runs != 0 {
		t.Errorf("the scanner ran without its folder: %v", fake.dirs)
	}
}

// TestIsFreeOfSecretsScannerFailureText pins that the scanner's error - which
// can carry its stderr and name server paths - goes to the log; the fixed
// acknowledgement text is pinned in acks.golden.
func TestIsFreeOfSecretsScannerFailureText(t *testing.T) {
	const serverPath = "/var/lib/ckan/resources/abc/def/0123456789"
	content := tempFile(t, []byte("nothing\n"))
	defer os.Remove(content)
	file := model.File{Path: content, Name: "data.txt", Size: 8}
	fake := &goScanner{err: fmt.Errorf("betterleaks: exit status 2 (stderr: open %s: permission denied)", serverPath)}
	var logger model.Logger
	runRepoRuleIn(t, context.Background(), fakeSecretsRegistry(fake), "IsFreeOfSecrets", secretsTestConfig(nil), model.Repository{Files: []model.File{file}}, &logger)

	logged := false
	for _, d := range logger.Drain() {
		logged = logged || strings.Contains(d.Message, serverPath)
	}
	if !logged {
		t.Error("the scanner's error is not in the log")
	}
}

// TestStageFileTempCopyFailure pins that extracted text the scan could not
// write is counted as lost, and that its extraction notes are dropped: they
// would speak of text that was never scanned.
func TestStageFileTempCopyFailure(t *testing.T) {
	dir := t.TempDir()
	// Each part fits the member limit; their text together does not, so the
	// extraction notes a truncation.
	text := docxXML(strings.Repeat("words ", 100))
	docx := testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), []testkit.Member{{"word/document.xml", text}, {"word/header1.xml", text}, {"word/footer1.xml", text}}...)
	file := model.File{Path: docx, Name: "notes.docx", Size: model.FileSize(docx)}
	limits := secretsTestConfig(nil).General.Limits()
	limits.MaxArchiveFileSize = 1000

	written := testInput(t, newSpool(0, nil), file)
	if msgs := stageFile(context.Background(), &written, 0, limits); len(msgs) != 1 || !strings.HasPrefix(msgs[0].Content, "Stopped secrets scan of file:") {
		t.Fatalf("the fixture must note the truncation when the copy is written, got %v", msgs)
	}

	// A temp dir that does not exist makes the write of the copy fail.
	in := testInput(t, &spool{dir: filepath.Join(dir, "missing")}, file)
	if msgs := stageFile(context.Background(), &in, 0, limits); len(msgs) != 0 {
		t.Errorf("no note may speak of text never scanned, got %v", msgs)
	}
	if len(in.inputs) != 0 || len(in.lost) != 1 {
		t.Errorf("the file must be left out and counted: inputs %v, lost %d", in.inputs, len(in.lost))
	}
}

// TestSecretSelectorAdmission pins what a secrets [[rule]]'s include/exclude lists
// mean now that one compiled selector serves both secrets-scan gates. Rows marked
// "preserved" admit the subject the old per-check filter admitted; rows that
// moved name their declared change.
func TestSecretSelectorAdmission(t *testing.T) {
	tests := []struct {
		name    string
		include []string
		exclude []string
		subject string
		admit   bool
	}{
		{"no list admits everything (preserved)", nil, nil, "anything.txt", true},
		{"include regex admits a match (preserved)", []string{`.*\.txt$`}, nil, "notes.txt", true},
		{"include regex rejects a non-match (preserved)", []string{`.*\.txt$`}, nil, "notes.log", false},
		{"include matches case-sensitively (preserved)", []string{`^secret`}, nil, "SECRET.txt", false},
		{"exclude regex rejects a match (preserved)", nil, []string{`.*\.log$`}, "notes.log", false},
		{"exclude regex admits a non-match (preserved)", nil, []string{`.*\.log$`}, "notes.txt", true},
		{"exclude matches case-sensitively (preserved)", nil, []string{`\.LOG$`}, "notes.log", true},
		// Change (d): the member gate reads the same regexes as the file gate,
		// so a metachar pattern filters a member path it could not touch before.
		{"member path filtered by regex, not by literal (change (d))", nil, []string{`.*\.log$`}, "inner/deep/run.log", false},
		// Change (a): the join leaked a leading (?i) into every later entry.
		{"inline flag applies to its own entry (change (a))", []string{`(?i)readme`, `data`}, nil, "README.md", true},
		{"inline flag no longer leaks into later entries (change (a))", []string{`(?i)readme`, `data`}, nil, "DATA.csv", false},
		// Change (f): the file gate matches RelPath, the declared subject, so a
		// path pattern reaches nested files as it reaches archive members.
		{"nested file excluded by a path pattern (change (f))", nil, []string{`^sub/`}, "sub/creds.txt", false},
		{"top-level file unaffected by a path pattern (change (f))", nil, []string{`^sub/`}, "creds.txt", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := config.RuleSpec{
				Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: true,
				Include: tt.include, Exclude: tt.exclude,
			}
			selectors, err := compileRuleSelectors(spec, []Scope{ScopeRepository})
			if err != nil {
				t.Fatalf("compile selectors: %v", err)
			}
			gate := selectors[0].Gate
			if got := admits(&gate, tt.subject); got != tt.admit {
				t.Errorf("admits(%q) = %v, want %v", tt.subject, got, tt.admit)
			}
		})
	}
}

// TestSecretSelectorRejectedAtLoad pins change (c) in its new home: the lists that
// cannot be honoured are refused at LOAD instead of skipping an already-started
// scan. The scan itself no longer compiles anything, so there is no runtime
// fail-closed branch left to test.
//
// The gate is Compile, which validates DISABLED rules too - the secrets rule
// ships disabled, and its lists are compiled through exactly the constructor
// exercised here (ruleSpecs + compileRuleSelectors). That Compile validates a
// disabled rule at all is pinned by TestCompileValidatesDisabledRules.
func TestSecretSelectorRejectedAtLoad(t *testing.T) {
	tests := []struct {
		name    string
		include []string
		exclude []string
	}{
		{"uncompilable include pattern", []string{"["}, nil},
		{"uncompilable exclude pattern", nil, []string{"(unclosed"}},
		{"empty include entry", []string{""}, nil},
		{"empty exclude entry", nil, []string{""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Through the same assembly + selector compilation the boot gate
			// runs, with the scan DISABLED - the shipped state - so the refusal
			// is the one an operator would hit.
			cfg := &config.Config{Rules: testkit.WithAnchors([]config.RuleSpec{{
				Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: false,
				Include: tt.include, Exclude: tt.exclude,
			}}, AnchoredChecks())}
			assertSecretListsRefused(t, cfg)
		})
	}
}

// assertSecretListsRefused compiles the secrets rule cfg declares and demands that
// its lists are refused, with the scan DISABLED - the shipped state, which
// Compile validates like any other rule.
func assertSecretListsRefused(t *testing.T, cfg *config.Config) {
	t.Helper()
	specs, err := ruleSpecs(cfg, NewRegistry())
	if err != nil {
		t.Fatalf("assemble rule specs: %v", err)
	}
	for _, spec := range specs {
		if spec.Check != "IsFreeOfSecrets" {
			continue
		}
		if spec.Enabled {
			t.Fatal("the fixture ships the scan disabled")
		}
		_, serr := compileRuleSelectors(spec, []Scope{ScopeRepository})
		if serr == nil {
			t.Fatal("expected the selector compile to refuse the lists")
		}
		if !strings.Contains(serr.Error(), "IsFreeOfSecrets") {
			t.Errorf("the error must name the rule: %v", serr)
		}
		return
	}
	t.Fatal("no IsFreeOfSecrets spec assembled")
}

// TestSecretFilterGatesFilesAndMembers is the wiring test: ONE compiled selector
// filters top-level files and archive members within a single scan, so a
// pattern like `secret.*\.txt$` drops both. The uppercase member pins the
// case-SENSITIVE member matching, and the nested file pins the RelPath subject
// - `^sub/` reaches a nested file exactly as it would reach a nested member.
func TestSecretFilterGatesFilesAndMembers(t *testing.T) {
	dir := t.TempDir()
	dropped := filepath.Join(dir, "secret-notes.txt")
	kept := filepath.Join(dir, "public.txt")
	nested := filepath.Join(dir, "creds.txt") // collected as sub/creds.txt
	for _, p := range []string{dropped, kept, nested} {
		testkit.WriteFile(t, p, []byte("token = abc\n"))
	}
	zipPath := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{
		{"inner/secret.txt", "token = abc\n"},
		{"inner/other.txt", "token = abc\n"},
		{"inner/SECRET.txt", "token = abc\n"},
	}...)

	cfg := secretsTestConfig(nil)
	secretsRuleSpec(t, &cfg).Exclude = []string{`secret.*\.txt$`, `^sub/`}

	// RelPath is what the file gate matches; the collectors set it (here by
	// hand, since the repository is built without one).
	files := []model.File{
		{Path: dropped, Name: "secret-notes.txt", RelPath: "secret-notes.txt", Size: model.FileSize(dropped)},
		{Path: kept, Name: "public.txt", RelPath: "public.txt", Size: model.FileSize(kept)},
		{Path: nested, Name: "creds.txt", RelPath: "sub/creds.txt", Size: model.FileSize(nested)},
		{Path: zipPath, Name: "data.zip", RelPath: "data.zip", Size: model.FileSize(zipPath), IsArchive: true},
	}
	fake := &goScanner{}
	runSecretsRule(t, context.Background(), cfg, model.Repository{Files: files}, fake)

	if fake.runs != 1 {
		t.Fatalf("want one scanner run, got %d", fake.runs)
	}
	// Extracted members are written as "<idx>_<base>", so "_x.txt" identifies a
	// member and the bare path identifies a top-level file.
	suffix := func(s string) func(string) bool { return func(p string) bool { return strings.HasSuffix(p, s) } }
	for _, want := range []string{"/public.txt", "_other.txt", "_SECRET.txt"} {
		if !fake.handed(suffix(want)) {
			t.Errorf("admitted subject %q missing from the scanner's paths: %v", want, fake.paths)
		}
	}
	for _, unwanted := range []string{"secret-notes.txt", "_secret.txt", "creds.txt"} {
		if fake.handed(suffix(unwanted)) {
			t.Errorf("filtered subject %q reached the scanner: %v", unwanted, fake.paths)
		}
	}
}

func TestCondenseSecretFindingsMemberMapping(t *testing.T) {
	archive := model.ToFile("/data/data.zip", "", 100, "")
	in := scanInput{files: []model.File{archive}}
	in.add(stagedItem{path: "/tmp/pc-secrets-x/00000_secret.txt", member: "inner/secret.txt", size: 12})
	// A finding names the copy's link in the run's folder.
	in.links = map[string]int{"/tmp/pc-secrets-x/scan-1/00000_secret.txt": 0}
	findings := []secretFinding{{Rule: "generic-api-key", Line: 2, Path: "/tmp/pc-secrets-x/scan-1/00000_secret.txt"}}

	msgs := condenseSecretFindings(findings, &in)
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	src, ok := msgs[0].Source.(model.File)
	if !ok || src.ArchiveName != "data.zip" || src.Name != "inner/secret.txt" {
		t.Errorf("member finding should map to archive member source, got %+v", msgs[0].Source)
	}
}

func TestFormatSecretLinesCap(t *testing.T) {
	got := formatSecretLines([]int{9, 1, 5, 3, 7, 11, 13})
	want := "lines 1, 3, 5, 7, 9 +2 more"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if got := formatSecretLines([]int{4}); got != "line 4" {
		t.Errorf("single line format wrong: %q", got)
	}
}

func TestSecretAttrsDefaults(t *testing.T) {
	a := secretAttrsFrom(nil, &config.GeneralConfig{MaxCores: 64})
	if a.binary != "" || a.timeoutSeconds != 120 || a.maxProcs != 4 || a.maxFileSize != 0 {
		t.Errorf("unexpected defaults: %+v", a)
	}
	a = secretAttrsFrom(map[string]interface{}{
		"binary": "/opt/bl", "timeoutSeconds": int64(30), "maxProcs": int64(1), "maxFileSize": int64(4096),
	}, &config.GeneralConfig{MaxCores: 64})
	if a.binary != "/opt/bl" || a.timeoutSeconds != 30 || a.maxProcs != 1 || a.maxFileSize != 4096 {
		t.Errorf("unexpected parsed attrs: %+v", a)
	}
}

// TestNewSecretScannerDefaultBinary pins that a rule naming no binary runs
// betterleaks, and that the binary and the cap reach the scanner unchanged.
func TestNewSecretScannerDefaultBinary(t *testing.T) {
	s, err := newSecretScanner("", 3, false)
	if err != nil || s != (betterleaks{binary: "betterleaks", maxProcs: 3}) {
		t.Errorf("default scanner = %#v, %v", s, err)
	}
	s, err = newSecretScanner("/opt/bl", 1, false)
	if err != nil || s != (betterleaks{binary: "/opt/bl", maxProcs: 1}) {
		t.Errorf("named scanner = %#v, %v", s, err)
	}
}

// TestSecretAttrsInheritMaxCores pins that the CHILD scanner obeys the CONFIGURED
// CPU cap: it is a separate process, so it inherits nothing from this one's
// GOMAXPROCS and would otherwise be the single place that ignores the cap.
func TestSecretAttrsInheritMaxCores(t *testing.T) {
	capped := secretAttrsFrom(map[string]interface{}{"maxProcs": int64(8)}, &config.GeneralConfig{MaxCores: 2})
	if capped.maxProcs != 2 {
		t.Errorf("maxProcs %d: the rule asked for 8 on a 2-core budget, want the budget", capped.maxProcs)
	}
	// Below the budget the rule's own, smaller number stands.
	under := secretAttrsFrom(map[string]interface{}{"maxProcs": int64(1)}, &config.GeneralConfig{MaxCores: 8})
	if under.maxProcs != 1 {
		t.Errorf("maxProcs %d: the budget must not RAISE the rule's own limit", under.maxProcs)
	}
	// The rule setting nothing still takes the budget, not its own default.
	silent := secretAttrsFrom(nil, &config.GeneralConfig{MaxCores: 1})
	if silent.maxProcs != 1 {
		t.Errorf("maxProcs %d with no rule param on a 1-core budget, want 1", silent.maxProcs)
	}
}

// TestSecretScanChildInheritsMaxCores pins the wiring, not the clamp: the bind
// must take the cap from the config it is handed, so the child scanner honours
// [general] maxCores however the rule was written. That the cap reaches the
// child process is TestBetterleaksScanArgsAndCap's.
func TestSecretScanChildInheritsMaxCores(t *testing.T) {
	content := tempFile(t, []byte("nothing to find\n"))
	defer os.Remove(content)

	cfg := secretsTestConfig(&config.GeneralConfig{
		MaxArchiveFileSize:     10 * 1024 * 1024,
		MaxTotalArchiveMemory:  100 * 1024 * 1024,
		MaxContentScanFileSize: 1024 * 1024 * 1024,
		MaxCores:               2,
	})
	rule := secretsRuleSpec(t, &cfg)
	if len(rule.Params) != 1 {
		t.Fatalf("the secrets rule carries %d parameter sets, want the fixture's one", len(rule.Params))
	}
	rule.Params[0]["maxProcs"] = int64(8)

	file := model.File{Path: content, Name: "data.txt", Size: 10}
	fake := &goScanner{}
	runSecretsRule(t, context.Background(), cfg, model.Repository{Files: []model.File{file}}, fake)

	if fake.maxProcs != 2 {
		t.Errorf("scanner built with maxProcs %d (rule asked for 8 on a 2-core budget), want 2", fake.maxProcs)
	}
}

// TestSecretParamsRefuseEnabled pins that "enabled" stays the RULE's own key:
// a parameter set carrying it is a load error, not a second switch over the
// scan that the rule's own one would silently disagree with.
func TestSecretParamsRefuseEnabled(t *testing.T) {
	cfg := secretsTestConfig(nil)
	spec := secretsRuleSpec(t, &cfg)
	if len(spec.Params) != 1 {
		t.Fatalf("the secrets rule carries %d parameter sets, want the fixture's one", len(spec.Params))
	}
	spec.Params[0]["enabled"] = true

	def, known := NewRegistry().lookup("IsFreeOfSecrets")
	if !known {
		t.Fatal("check \"IsFreeOfSecrets\" is not registered")
	}
	_, err := def.Bind(*spec, cfg.General)
	if err == nil || !strings.Contains(err.Error(), "enabled") {
		t.Errorf("a parameter set carrying enabled must be refused by name: %v", err)
	}
}

// TestSecretScannerProbedAtLoad pins that an enabled scan whose scanner is
// missing fails at load, while a disabled one still loads.
func TestSecretScannerProbedAtLoad(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-betterleaks")
	tests := []struct {
		name    string
		enabled bool
		binary  string // "" = the default name, searched on PATH
		onPath  bool   // PATH holds a default-named scanner
		wantErr string // "" = the rule loads
	}{
		{"an enabled scan is refused without its scanner", true, missing, false, missing},
		{"a disabled scan loads without its scanner", false, missing, false, ""},
		{"an enabled scan is refused when PATH lacks the default scanner", true, "", false, "betterleaks"},
		{"an enabled scan finds the default scanner on PATH", true, "", true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := config.RuleSpec{Name: "secret-scan", Check: "IsFreeOfSecrets", Enabled: tt.enabled}
			if tt.binary != "" {
				spec.Params = []map[string]interface{}{{"binary": tt.binary}}
			} else {
				dir := t.TempDir()
				if tt.onPath {
					if err := os.WriteFile(filepath.Join(dir, "betterleaks"), []byte("#!/bin/sh\n"), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				t.Setenv("PATH", dir)
			}
			cfg := anchoredConfig([]config.RuleSpec{spec})
			_, err := Compile(&cfg, NewRegistry())
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("want the rule to load, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("want an error naming %q, got %v", tt.wantErr, err)
			}
		})
	}
}

// TestBetterleaksScanArgsAndCap pins how the adapter runs the child: the fixed
// safety flags, the one folder after them, and the CPU cap, which arrives as
// an environment variable rather than an argument.
func TestBetterleaksScanArgsAndCap(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "fake-betterleaks")
	argsFile := filepath.Join(dir, "args.txt")
	// The redirect target MUST stay quoted: t.TempDir() puts the test name into
	// the path, and an unquoted parenthesis or space kills the script silently.
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"" + argsFile + "\"\nprintf 'GOMAXPROCS=%s\\n' \"$GOMAXPROCS\" >> \"" + argsFile + "\"\necho '[]'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "scan-1")
	if _, err := (betterleaks{binary: bin, maxProcs: 2}).Scan(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("scanner did not run: %v", err)
	}
	args := string(raw)
	for _, want := range []string{"dir\n", "--redact=100\n", "--max-archive-depth\n0\n", "--exit-code\n0\n", "--follow-symlinks\n", "\n" + target + "\nGOMAXPROCS=2\n"} {
		if !strings.Contains(args, want) {
			t.Errorf("scanner run lacks %q: %s", want, args)
		}
	}
}

// TestBetterleaksReportCap pins the cap on the report: a report over it
// aborts the scan, and one that fills it exactly is read.
func TestBetterleaksReportCap(t *testing.T) {
	const prefix, suffix = `[{"RuleID":"r","StartLine":1,"File":"f","Pad":"`, `"}]`
	want := fmt.Sprintf("report exceeded %d bytes", betterleaksMaxReportBytes)
	for _, tt := range []struct {
		name    string
		pad     int
		wantErr bool
	}{
		{"over the cap", betterleaksMaxReportBytes, true},
		{"filling the cap", betterleaksMaxReportBytes - len(prefix) - len(suffix), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "fake-betterleaks")
			script := "#!/bin/sh\n" +
				"printf '%s' '" + prefix + "'\n" +
				"head -c " + fmt.Sprint(tt.pad) + " /dev/zero | tr '\\0' a\n" +
				"printf '%s' '" + suffix + "'\n"
			if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			found, err := betterleaks{binary: bin}.Scan(context.Background(), dir)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, want %q", err, want)
				}
			} else if err != nil || len(found) != 1 {
				t.Errorf("got %d findings, err %v; want 1, nil", len(found), err)
			}
		})
	}
}

func TestBetterleaksScanEdgeCases(t *testing.T) {
	scan := func(binary string, dir string) ([]secretFinding, error) {
		return betterleaks{binary: binary, maxProcs: 1}.Scan(context.Background(), dir)
	}
	// A relative path is refused.
	if _, err := scan("true", "relative"); err == nil {
		t.Error("expected error for relative path")
	}
	// A failing binary surfaces stderr.
	dir := t.TempDir()
	failing := filepath.Join(dir, "failing")
	if err := os.WriteFile(failing, []byte("#!/bin/sh\necho boom >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := scan(failing, dir); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("expected stderr in error, got %v", err)
	}
	// Junk stdout is a parse error, valid JSON parses.
	junk := filepath.Join(dir, "junk")
	if err := os.WriteFile(junk, []byte("#!/bin/sh\necho 'not json'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := scan(junk, dir); err == nil {
		t.Error("expected parse error for junk output")
	}
	good := filepath.Join(dir, "good")
	// A file found through a symlink is named by the link, not its target.
	report := `[{"RuleID": "r", "StartLine": 1, "File": "/f"}, {"RuleID": "s", "StartLine": 2, "File": "/target", "SymlinkFile": "/dir/files/link"}]`
	if err := os.WriteFile(good, []byte("#!/bin/sh\ncat <<'EOF'\n"+report+"\nEOF\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fs, err := scan(good, dir)
	want := []secretFinding{{Path: "/f", Rule: "r", Line: 1}, {Path: "/dir/files/link", Rule: "s", Line: 2}}
	if err != nil || !slices.Equal(fs, want) {
		t.Errorf("got %v, %v; want %v", fs, err, want)
	}
	// JSON `null` means no findings.
	null := filepath.Join(dir, "null")
	if err := os.WriteFile(null, []byte("#!/bin/sh\necho null\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if fs, err := scan(null, dir); err != nil || fs != nil {
		t.Errorf("null report should be no findings, got %v, %v", fs, err)
	}
	// JSON `[]` (betterleaks v1.9.0+) also means no findings.
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("#!/bin/sh\necho '[]'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if fs, err := scan(empty, dir); err != nil || len(fs) != 0 {
		t.Errorf("[] report should be no findings, got %v, %v", fs, err)
	}
}

// TestIsFreeOfSecretsRealBinary exercises the full path against a real
// betterleaks binary on PATH (see testkit.Tool). A planted
// GitHub token must be found by its own rule - in a text file and, through the extracted text,
// in a top-level docx - and its value must never reach a message.
func TestIsFreeOfSecretsRealBinary(t *testing.T) {
	testkit.Tool(t, "betterleaks")
	// Built at run time, so the token literal never appears in the source.
	tail := "8vK2mQ7xLpZ4wT9nB6cJ3hF5dS1gY0aE7uWq"
	token := "gh" + "p_" + tail
	dir := t.TempDir()
	text := filepath.Join(dir, "config.txt")
	testkit.WriteFile(t, text, []byte("github_token = \""+token+"\"\n"))
	docx := testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), []testkit.Member{{"word/document.xml", docxXML("intro", "github_token = "+token)}}...)
	// The finding is in a member: reported on the member's File.
	archive := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{{"conf/Zugang ö.txt", "github_token = \"" + token + "\"\n"}}...)

	for _, path := range []string{text, docx, archive} {
		name := filepath.Base(path)
		if path == archive {
			name = "conf/Zugang ö.txt"
		}
		t.Run(name, func(t *testing.T) {
			cfg := secretsTestConfig(nil)
			file := model.ToFile(path, "", -1, "")
			msgs := runRepoRule(t, "IsFreeOfSecrets", cfg, model.Repository{Files: []model.File{file}})
			found := false
			for _, m := range msgs {
				if strings.Contains(m.Content, tail) {
					t.Errorf("secret value leaked into message: %s", m.Content)
				}
				if m.Skipped {
					t.Errorf("unexpected skip message with real binary: %s", m.Content)
					continue
				}
				// The token rule itself, not a generic key rule that the
				// assignment alone could trip.
				if src, ok := m.Source.(model.File); ok && src.Name == name && strings.Contains(m.Content, "github-pat") {
					found = true
				}
			}
			if !found {
				t.Errorf("the planted token was not found in %s: %v", name, msgs)
			}
		})
	}
}

// TestIsFreeOfSecretsRealBinaryLinkedFiles pins the files scanned where they
// are, with the real scanner, through each way the run's folder links them:
// a symlink, and on Windows a hard link or a copy. A finding maps back to its
// own File - names with spaces and non-ASCII letters, in subfolders,
// included. The scanner's path filters see the file's own path: a file below
// node_modules/ or named like an image is passed over, as it would be if
// handed on as itself, and one below a .git folder - or a .git_ folder next
// to it - is read, as it would be.
func TestIsFreeOfSecretsRealBinaryLinkedFiles(t *testing.T) {
	testkit.Tool(t, "betterleaks")
	tail := "8vK2mQ7xLpZ4wT9nB6cJ3hF5dS1gY0aE7uWq"
	content := []byte("github_token = \"gh" + "p_" + tail + "\"\n")
	pkg := t.TempDir()
	var files []model.File
	for _, rel := range []string{"a b/Zugangsdaten ö.txt", "plain.txt", ".git/config", ".git_/config", "node_modules/x/conf.js", "logo.png", "deep/er/ä/.env"} {
		p := filepath.Join(pkg, rel)
		testkit.WriteFile(t, p, content)
		f := model.ToFile(p, "", -1, "")
		f.RelPath = rel
		files = append(files, f)
	}
	for _, tt := range []struct {
		name          string
		inPlace, hard func(target, link string) error
	}{
		{"symlink", os.Symlink, os.Link},
		{"hard link", hardLinkOrCopy, os.Link},
		{"copy", hardLinkOrCopy, failLink},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setLinkers(t, tt.inPlace, tt.hard)
			t.Setenv("TMPDIR", t.TempDir())
			msgs := runRepoRule(t, "IsFreeOfSecrets", secretsTestConfig(nil), model.Repository{Files: files})

			var got []string
			for _, m := range msgs {
				if strings.Contains(m.Content, tail) {
					t.Errorf("secret value leaked into message: %s", m.Content)
				}
				src, ok := m.Source.(model.File)
				if !ok || m.Skipped || !strings.Contains(m.Content, "github-pat") {
					t.Errorf("unexpected message %+v", m)
					continue
				}
				got = append(got, src.RelPath)
			}
			want := []string{"a b/Zugangsdaten ö.txt", "plain.txt", ".git/config", ".git_/config", "deep/er/ä/.env"}
			if !slices.Equal(got, want) {
				t.Errorf("findings on %q, want %q", got, want)
			}
		})
	}
}

// setLinkers makes the run's folder link the files scanned where they are by
// inPlace and the copies by hard, until the test ends.
func setLinkers(t *testing.T, inPlace, hard func(target, link string) error) {
	t.Helper()
	oldInPlace, oldHard := linkInPlace, hardLink
	linkInPlace, hardLink = inPlace, hard
	t.Cleanup(func() { linkInPlace, hardLink = oldInPlace, oldHard })
}

// failLink is a hardLink that cannot link: a file system without hard links,
// or another volume.
func failLink(target, link string) error {
	return &os.LinkError{Op: "link", Old: target, New: link, Err: syscall.EXDEV}
}

// TestIsFreeOfSecretsLinkFallbacks pins the other ways the run's folder links
// its inputs, on a file system that takes no hard link: a copy by a symlink,
// and on Windows, a file scanned where it is by a copy of it in the folder.
// Each finding maps back to its File, and the folder holds the file itself,
// not a link to it, where it is a copy.
func TestIsFreeOfSecretsLinkFallbacks(t *testing.T) {
	setLinkers(t, hardLinkOrCopy, failLink)
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.txt")
	testkit.WriteFile(t, plain, []byte("token = abc\n"))
	archive := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{{"inner.txt", "token = a\n"}}...)
	files := []model.File{model.ToFile(archive, "", -1, ""), model.ToFile(plain, "", -1, "")}
	fake := &goScanner{report: echoFinding}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: files}, fake)

	var sources []string
	for _, m := range msgs {
		src, ok := m.Source.(model.File)
		if !ok {
			t.Errorf("finding not mapped back to a file: %+v", m)
			continue
		}
		sources = append(sources, src.ArchiveName+">"+src.Name)
	}
	if want := []string{"data.zip>inner.txt", ">plain.txt"}; !slices.Equal(sources, want) {
		t.Errorf("findings reported on %v, want %v", sources, want)
	}
	// The copy of plain.txt is read where it is in the folder; the member's
	// copy through its symlink, at the copy in the temp dir.
	if len(fake.paths) != 2 || !strings.HasPrefix(fake.paths[1], fake.dirs[0]+string(filepath.Separator)) || fake.contents[fake.paths[1]] != "token = abc\n" {
		t.Errorf("want plain.txt copied into the folder, got %v %v", fake.paths, fake.contents)
	}
}

// TestIsFreeOfSecretsLinkFailure pins an input the run's folder cannot link -
// a name clash, a path too long: its file alone is counted in the
// acknowledgement of what was not scanned, the rest is still scanned, and
// the spool goes on taking writes.
func TestIsFreeOfSecretsLinkFailure(t *testing.T) {
	dir := t.TempDir()
	var files []model.File
	for _, name := range []string{"a.txt", "bad.txt", "c.txt"} {
		p := filepath.Join(dir, name)
		testkit.WriteFile(t, p, []byte("token = abc\n"))
		files = append(files, model.ToFile(p, "", -1, ""))
	}
	setLinkers(t, func(target, link string) error {
		if filepath.Base(target) == "bad.txt" {
			return &os.LinkError{Op: "symlink", Old: target, New: link, Err: syscall.ENAMETOOLONG}
		}
		return os.Symlink(target, link)
	}, os.Link)
	t.Setenv("TMPDIR", t.TempDir())
	sp := newSpool(0, nil)
	var logger model.Logger
	in := scanInput{run: testRun(t, sp), logger: &logger}
	fake := &goScanner{report: echoFinding}
	msgs := runScan(context.Background(), &in, model.Repository{Files: files}, &secretAttrs{timeoutSeconds: 5, scanner: fake}, ackLimits, nil)

	want := "Secrets scan incomplete: a temporary link could not be made; 1 file was not scanned."
	var got []string
	for _, m := range msgs {
		switch {
		case m.Content == want:
			got = append(got, "lost")
			if !m.Transient {
				t.Errorf("want a Transient acknowledgement, got %+v", m)
			}
		case strings.HasPrefix(m.Content, "Possible secret"):
			got = append(got, m.Source.(model.File).Name)
		default:
			t.Errorf("unexpected message %+v", m)
		}
	}
	if w := []string{"lost", "a.txt", "c.txt"}; !slices.Equal(got, w) {
		t.Errorf("got %v, want %v", got, w)
	}
	if sp.failed() {
		t.Errorf("a failed link must not stop the spool: %v", sp.writeErr())
	}
	logged := false
	for _, d := range logger.Drain() {
		logged = logged || strings.Contains(d.Message, "file name too long")
	}
	if !logged {
		t.Error("the link's error is not in the log")
	}
}

// TestIsFreeOfSecretsRemovedWhileLinking pins RemoveScanTempDirs while the
// run's folder is being made: the run ends without the acknowledgement of
// what was not scanned, as nothing is reported once the process is on its
// way out.
func TestIsFreeOfSecretsRemovedWhileLinking(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	plain := filepath.Join(t.TempDir(), "plain.txt")
	testkit.WriteFile(t, plain, []byte("token = abc\n"))
	sp := newSpool(0, nil)
	removed := make(chan struct{})
	setLinkers(t, func(target, link string) error {
		// remove waits for the folder: it runs alongside, and the link fails
		// once it has begun.
		go func() { sp.remove(); close(removed) }()
		for !sp.removed() {
			runtime.Gosched()
		}
		return errSpoolRemoved
	}, os.Link)
	var logger model.Logger
	in := scanInput{run: testRun(t, sp), logger: &logger}
	fake := &goScanner{report: echoFinding}
	msgs := runScan(context.Background(), &in, model.Repository{Files: []model.File{model.ToFile(plain, "", -1, "")}}, &secretAttrs{timeoutSeconds: 5, scanner: fake}, ackLimits, nil)
	<-removed
	if len(msgs) != 0 || fake.runs != 0 {
		t.Errorf("want no message and no scanner run, got %v over %v", msgs, fake.dirs)
	}
}

// TestLinkPath pins where the run's folder links a file scanned where it is:
// at its own path below files/, with a .git folder renamed, as the scanner
// does not walk into one, and .git_, .git__, ... renamed one further, so no
// two paths share a link; a file named .git keeps its name.
func TestLinkPath(t *testing.T) {
	for _, tt := range []struct{ p, want string }{
		{"/data/pkg/a b/ö.txt", "/run/scan-1/files/data/pkg/a b/ö.txt"},
		{"/data/pkg/.git/config", "/run/scan-1/files/data/pkg/.git_/config"},
		{"/data/pkg/.git_/config", "/run/scan-1/files/data/pkg/.git__/config"},
		{"/data/.git/x/.git__/y", "/run/scan-1/files/data/.git_/x/.git___/y"},
		{"/data/pkg/.git", "/run/scan-1/files/data/pkg/.git"},
		{"/data/pkg/.git_", "/run/scan-1/files/data/pkg/.git__"},
		{"/data/pkg/.github/x", "/run/scan-1/files/data/pkg/.github/x"},
		{"/data/pkg/x.git_/y", "/run/scan-1/files/data/pkg/x.git_/y"},
	} {
		if got := linkPath("/run/scan-1", tt.p); got != tt.want {
			t.Errorf("linkPath(%q) = %q, want %q", tt.p, got, tt.want)
		}
	}
}

// TestIsFreeOfSecretsRelativePaths pins a repository listed by relative
// paths, as a relative CLI -location gives: the scanner is handed only
// absolute paths - betterleaks refuses any other - and a finding in a file
// scanned in place, and in an archive member's copy, maps back to its File.
func TestIsFreeOfSecretsRelativePaths(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	t.Chdir(t.TempDir())
	testkit.WriteFile(t, "plain.txt", []byte("token = abc\n"))
	testkit.WriteZip(t, filepath.Join(".", "data.zip"), []testkit.Member{{"inner.txt", "token = abc\n"}}...)
	files := []model.File{
		{Path: "plain.txt", Name: "plain.txt", Size: 12},
		{Path: filepath.Join(".", "data.zip"), Name: "data.zip", Size: model.FileSize("data.zip"), IsArchive: true},
	}
	fake := &goScanner{report: echoFinding}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: files}, fake)

	if len(fake.paths) != 2 {
		t.Fatalf("want the file and the member handed on, got %v", fake.paths)
	}
	for _, p := range fake.paths {
		if !filepath.IsAbs(p) {
			t.Errorf("relative path handed to the scanner: %q", p)
		}
	}
	var sources []string
	for _, m := range msgs {
		src, ok := m.Source.(model.File)
		if !ok {
			t.Errorf("finding not mapped back to a file: %+v", m)
			continue
		}
		sources = append(sources, src.Name)
	}
	slices.Sort(sources)
	if want := []string{"inner.txt", "plain.txt"}; !slices.Equal(sources, want) {
		t.Errorf("findings reported on %v, want %v", sources, want)
	}
}

// TestIsFreeOfSecretsCopiesInOneFolder pins the hand-over of the copies: one
// scanner run gets the copies as ONE folder of its own, which holds exactly
// those copies, and a finding named by its path in that folder maps back to
// the member or file the copy came from.
func TestIsFreeOfSecretsCopiesInOneFolder(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	archive := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{
		{"a.txt", "token = a\n"}, {"sub/b.txt", "token = b\n"}, {"c d ü.txt", "token = c\n"},
	}...)
	docx := testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), []testkit.Member{{"word/document.xml", docxXML("token = d")}}...)
	files := []model.File{model.ToFile(archive, "", -1, ""), model.ToFile(docx, "", -1, "")}
	fake := &goScanner{report: echoFinding}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: files}, fake)

	if fake.runs != 1 {
		t.Fatalf("want one run, got %v", fake.dirs)
	}
	folder := fake.dirs[0]
	if !filepath.IsAbs(folder) {
		t.Errorf("relative folder handed on: %q", folder)
	}
	if len(fake.paths) != 4 {
		t.Errorf("want the folder to hold the 4 copies, got %v", fake.paths)
	}
	for _, p := range fake.paths {
		if filepath.Dir(p) != folder {
			t.Errorf("%s is not in the run's folder %s", p, folder)
		}
	}
	var sources []string
	for _, m := range msgs {
		src, ok := m.Source.(model.File)
		if !ok {
			t.Errorf("finding not mapped back to a file: %+v", m)
			continue
		}
		sources = append(sources, src.ArchiveName+">"+src.Name)
	}
	if want := []string{"data.zip>a.txt", "data.zip>sub/b.txt", "data.zip>c d ü.txt", ">notes.docx"}; !slices.Equal(sources, want) {
		t.Errorf("findings reported on %v, want %v", sources, want)
	}
}

// TestIsFreeOfSecretsRealBinaryRelativePath is the relative-path case with
// the real scanner: it runs, and finds the token in the file named relatively.
func TestIsFreeOfSecretsRealBinaryRelativePath(t *testing.T) {
	testkit.Tool(t, "betterleaks")
	tail := "8vK2mQ7xLpZ4wT9nB6cJ3hF5dS1gY0aE7uWq"
	token := "gh" + "p_" + tail
	t.Chdir(t.TempDir())
	testkit.WriteFile(t, "config.txt", []byte("github_token = \""+token+"\"\n"))
	file := model.File{Path: "config.txt", Name: "config.txt", Size: model.FileSize("config.txt")}
	msgs := runRepoRule(t, "IsFreeOfSecrets", secretsTestConfig(nil), model.Repository{Files: []model.File{file}})
	found := false
	for _, m := range msgs {
		if m.Skipped {
			t.Errorf("unexpected skip message with real binary: %s", m.Content)
			continue
		}
		if src, ok := m.Source.(model.File); ok && src.Name == "config.txt" && strings.Contains(m.Content, "github-pat") {
			found = true
		}
	}
	if !found {
		t.Errorf("the planted token was not found: %v", msgs)
	}
}

// TestIsFreeOfSecretsSymlinks pins a file listed by a symlink: the scanner,
// which skips a symlink, is handed the target, and a finding there maps back
// to the link's File. Two links to one target are handed on once, and the
// first one listed gets the finding.
func TestIsFreeOfSecretsSymlinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "target.txt")
	testkit.WriteFile(t, outside, []byte("token = abc\n"))
	pkg := t.TempDir()
	var files []model.File
	for _, name := range []string{"first.txt", "second.txt"} {
		link := filepath.Join(pkg, name)
		if err := os.Symlink(outside, link); err != nil {
			t.Fatal(err)
		}
		files = append(files, model.File{Path: link, Name: name, Size: 12})
	}
	target, err := filepath.EvalSymlinks(outside)
	if err != nil {
		t.Fatal(err)
	}
	fake := &goScanner{report: echoFinding}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: files}, fake)

	if !slices.Equal(fake.paths, []string{target}) {
		t.Errorf("want the target handed on once, got %v", fake.paths)
	}
	if len(msgs) != 1 || msgs[0].Source != model.Source(files[0]) {
		t.Errorf("want one finding on the first link's File, got %+v", msgs)
	}
}

// TestIsFreeOfSecretsRealBinarySymlink is the symlink case with the real
// scanner: the token sits only in the target, outside the package, and the
// finding is reported on the link's File.
func TestIsFreeOfSecretsRealBinarySymlink(t *testing.T) {
	testkit.Tool(t, "betterleaks")
	tail := "8vK2mQ7xLpZ4wT9nB6cJ3hF5dS1gY0aE7uWq"
	token := "gh" + "p_" + tail
	outside := filepath.Join(t.TempDir(), "real-config.txt")
	testkit.WriteFile(t, outside, []byte("github_token = \""+token+"\"\n"))
	link := filepath.Join(t.TempDir(), "config.txt")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	file := model.File{Path: link, Name: "config.txt", Size: model.FileSize(link)}
	msgs := runRepoRule(t, "IsFreeOfSecrets", secretsTestConfig(nil), model.Repository{Files: []model.File{file}})
	found := false
	for _, m := range msgs {
		if m.Skipped {
			t.Errorf("unexpected skip message with real binary: %s", m.Content)
			continue
		}
		if m.Source == model.Source(file) && strings.Contains(m.Content, "github-pat") {
			found = true
		}
	}
	if !found {
		t.Errorf("the token behind the link was not reported on it: %v", msgs)
	}
}

// TestCheckSecretAttrsUnknownKeyLists pins the unknown-key error's allowed-key
// list: it names every knob a parameter set may carry, so a typo tells the
// operator what to write instead - and never "enabled", which is the rule's
// own key rather than a knob.
func TestCheckSecretAttrsUnknownKeyLists(t *testing.T) {
	ruleErr := checkSecretAttrs(map[string]interface{}{"nonsense": true})
	if ruleErr == nil {
		t.Fatal("an unknown parameter key must be a load error")
	}
	for _, knob := range []string{"binary", "timeoutSeconds", "maxProcs", "maxFileSize"} {
		if !strings.Contains(ruleErr.Error(), knob) {
			t.Errorf("the allowed-key list must name %q: %v", knob, ruleErr)
		}
	}
	if strings.Contains(ruleErr.Error(), "enabled") {
		t.Errorf("the rule allowed-key list must not name enabled: %v", ruleErr)
	}
}

// TestCheckSecretAttrsRefusesZeroTimeout pins that zero is an invalid VALUE,
// not an omission: a rule declaring it gets no default, so a scan with no time
// to run at all is refused here, where the knobs are type-checked.
func TestCheckSecretAttrsRefusesZeroTimeout(t *testing.T) {
	err := checkSecretAttrs(map[string]interface{}{"timeoutSeconds": int64(0)})
	if err == nil || !strings.Contains(err.Error(), "timeoutSeconds") {
		t.Errorf("a zero timeout must be refused by name: %v", err)
	}
}

// TestCheckSecretAttrsMaxFileSizeValues pins the size cap's two edges: zero is
// the OMISSION - the rule caps nothing of its own, the [general] limits alone
// stand - while a negative size is a value no gate can honour and so a load
// error, like every other invalid knob.
func TestCheckSecretAttrsMaxFileSizeValues(t *testing.T) {
	if err := checkSecretAttrs(map[string]interface{}{"maxFileSize": int64(0)}); err != nil {
		t.Errorf("a zero size cap means no cap of the rule's own and must load: %v", err)
	}
	err := checkSecretAttrs(map[string]interface{}{"maxFileSize": int64(-1)})
	if err == nil || !strings.Contains(err.Error(), "maxFileSize") {
		t.Errorf("a negative size cap must be refused by name: %v", err)
	}
}

// TestScanFileName pins the one temp-file name: the sanitised base, ".txt"
// after extracted text, and a cap that keeps the tail so that any sequence
// prefix plus the name stays within NAME_MAX.
func TestScanFileName(t *testing.T) {
	long := strings.Repeat("a", 300) + ".env"
	tests := []struct {
		name      string
		extracted bool
		want      string
	}{
		{"dir/notes.docx", true, "notes.docx.txt"},
		{"inner/run.log", false, "run.log"},
		{"naïve data.csv", false, "na_ve_data.csv"},
		{long, false, long[len(long)-(nameMax-scanSeqMax):]},
		{long, true, (long + ".txt")[len(long)+4-(nameMax-scanSeqMax):]},
	}
	for _, tt := range tests {
		got := scanFileName(tt.name, tt.extracted)
		if got != tt.want {
			t.Errorf("scanFileName(%.20q…, %v) = %.40q…, want %.40q…", tt.name, tt.extracted, got, tt.want)
		}
		if len(got)+scanSeqMax > nameMax {
			t.Errorf("scanFileName(%.20q…) is %d bytes: no room for the prefix", tt.name, len(got))
		}
	}
}

// TestSpoolWrite pins the one writer: parts separated by "\n" and nothing
// after the last, the same bytes a join would give, at a name of the longest
// length scanFileName returns; a second file gets its own bytes only, though
// the buffer is shared; the directory goes with remove.
func TestSpoolWrite(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	s := newSpool(0, nil)
	defer s.remove()
	parts := [][]byte{[]byte("first"), nil, []byte(strings.Repeat("x", 100<<10)), []byte("last")}
	p, err := s.write(context.Background(), scanFileName(strings.Repeat("n", 400), true), parts, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Join([]string{"first", "", strings.Repeat("x", 100<<10), "last"}, "\n"); string(got) != want {
		t.Errorf("written %d bytes, want the %d of the joined parts", len(got), len(want))
	}
	q, err := s.write(context.Background(), "same", [][]byte{[]byte("second")}, nil)
	if err != nil || q == p {
		t.Fatalf("a second write must get its own file: %q, %v", q, err)
	}
	if got, err := os.ReadFile(q); err != nil || string(got) != "second" {
		t.Errorf("the second file holds %q, %v; want its own part only", got, err)
	}
	s.remove()
	if dirExists(s.dir) {
		t.Errorf("remove left %s", s.dir)
	}
}

// TestSpoolConcurrentWriters pins write under many workers at once: every
// write gets its own file holding its own bytes, and a remove that comes
// while writes are in flight leaves no file behind - the writes it waited for
// are removed with the directory, and those after it are refused.
func TestSpoolConcurrentWriters(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	s := newSpool(0, nil)
	if s.err != nil {
		t.Fatal(s.err)
	}
	const workers, each = 8, 50
	var wg sync.WaitGroup
	paths := make([][]string, workers)
	for w := range workers {
		wg.Go(func() {
			for i := range each {
				body := fmt.Sprintf("worker %d write %d", w, i)
				p, err := s.write(context.Background(), "same.txt", [][]byte{[]byte(body), []byte("end")}, nil)
				if err != nil {
					t.Errorf("write: %v", err)
					return
				}
				if got, err := os.ReadFile(p); err != nil || string(got) != body+"\nend" {
					t.Errorf("%s holds %q, %v; want its own bytes", p, got, err)
				}
				paths[w] = append(paths[w], p)
			}
		})
	}
	wg.Wait()
	seen := map[string]bool{}
	for _, ps := range paths {
		for _, p := range ps {
			if seen[p] {
				t.Errorf("two writes got %s", p)
			}
			seen[p] = true
		}
	}
	if len(seen) != workers*each {
		t.Errorf("want %d files, got %d", workers*each, len(seen))
	}

	// A remove in the middle of the writes.
	start := make(chan struct{})
	for range workers {
		wg.Go(func() {
			<-start
			for {
				if _, err := s.write(context.Background(), "late.txt", [][]byte{[]byte("x")}, nil); err != nil {
					if err != errSpoolRemoved {
						t.Errorf("want errSpoolRemoved after remove, got %v", err)
					}
					return
				}
			}
		})
	}
	close(start)
	s.remove()
	wg.Wait()
	if dirExists(s.dir) {
		t.Errorf("remove left %s", s.dir)
	}
}

// TestIsFreeOfSecretsExtractedMemberNames pins which member copies end in
// .txt: the text extracted from a PDF - one found by its content under
// another name included, which a scanner skipping images by extension would
// otherwise skip - but not a text member that is only named .pdf.
func TestIsFreeOfSecretsExtractedMemberNames(t *testing.T) {
	dir := t.TempDir()
	pdf := string(testkit.PDF("token in a renamed pdf"))
	zipPath := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{
		{"scan.png", pdf},
		{"notes.pdf", "plain text misnamed pdf\n"},
	}...)

	archive := model.File{Path: zipPath, Name: "data.zip", Size: model.FileSize(zipPath), IsArchive: true}
	fake := &goScanner{}
	runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: []model.File{archive}}, fake)

	if len(fake.paths) != 2 {
		t.Fatalf("want both members scanned, got %v", fake.paths)
	}
	for _, p := range fake.paths {
		switch {
		case strings.HasSuffix(p, "_scan.png.txt"):
			if !strings.Contains(fake.contents[p], "token in a renamed pdf") {
				t.Errorf("the copy of scan.png lacks its text: %q", fake.contents[p])
			}
		case strings.HasSuffix(p, "_notes.pdf"):
		default:
			t.Errorf("unexpected copy name %q", p)
		}
	}
}

// TestIsFreeOfSecretsFolderFailure pins a run whose own folder cannot be
// made: every file it was to hold - the archive whose members' copies it was
// to link, and the file scanned where it is - is counted in the one
// acknowledgement of what was left unscanned, worded for a link, as nothing
// failed to be copied; the log names the cause, the spool goes on taking
// writes, and the scanner does not run.
func TestIsFreeOfSecretsFolderFailure(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.txt")
	testkit.WriteFile(t, plain, []byte("token = abc\n"))
	archive := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{{"a.txt", "token = a\n"}, {"b.txt", "token = b\n"}}...)
	files := []model.File{model.ToFile(archive, "", -1, ""), model.ToFile(plain, "", -1, "")}

	sp := newSpool(0, nil)
	// The two copies take numbers 0 and 1: the folder would be scan-2.
	testkit.WriteFile(t, filepath.Join(sp.dir, "scan-2"), nil)
	var logger model.Logger
	in := scanInput{run: testRun(t, sp), logger: &logger}
	fake := &goScanner{report: echoFinding}
	msgs := runScan(context.Background(), &in, model.Repository{Files: files}, &secretAttrs{timeoutSeconds: 5, scanner: fake}, ackLimits, nil)

	if fake.runs != 0 {
		t.Errorf("the scanner ran without its folder: %v", fake.dirs)
	}
	want := "Secrets scan incomplete: a temporary link could not be made; 2 files were not scanned."
	var lost int
	for _, m := range msgs {
		switch {
		case m.Content == want:
			lost++
			if _, onRepo := m.Source.(model.Repository); !onRepo || !m.Transient {
				t.Errorf("want a Transient acknowledgement on the repository, got %+v", m)
			}
		default:
			t.Errorf("unexpected message %+v", m)
		}
	}
	if lost != 1 {
		t.Errorf("want one acknowledgement %q, got %v", want, msgs)
	}
	if sp.failed() {
		t.Errorf("a failed folder must not stop the spool: %v", sp.writeErr())
	}
	logged := false
	for _, d := range logger.Drain() {
		logged = logged || strings.Contains(d.Message, "scan-2")
	}
	if !logged {
		t.Error("the folder's error is not in the log")
	}
}

// TestIsFreeOfSecretsOneWriteFails pins a temp dir whose one copy write
// fails: the walk of that archive ends there, the archive counts as not
// scanned, and the scanner still runs over the copies written before the
// failure and the files scanned where they are.
func TestIsFreeOfSecretsOneWriteFails(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.txt")
	testkit.WriteFile(t, plain, []byte("token = abc\n"))
	archive := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{{"a.txt", "token = a\n"}, {"b.txt", "token = b\n"}}...)
	files := []model.File{model.ToFile(archive, "", -1, ""), model.ToFile(plain, "", -1, "")}

	sp := newSpool(0, nil)
	// b.txt's copy takes number 1: a file of its name is in the way.
	testkit.WriteFile(t, filepath.Join(sp.dir, "00001_b.txt"), nil)
	var logger model.Logger
	in := scanInput{run: testRun(t, sp), logger: &logger}
	fake := &goScanner{report: echoFinding}
	msgs := runScan(context.Background(), &in, model.Repository{Files: files}, &secretAttrs{timeoutSeconds: 5, scanner: fake}, ackLimits, nil)

	want := "Secrets scan incomplete: a temporary copy could not be written; 1 file was not scanned."
	var got []string
	for _, m := range msgs {
		switch {
		case m.Content == want:
			got = append(got, "lost")
		case strings.HasPrefix(m.Content, "Possible secret"):
			src := m.Source.(model.File)
			got = append(got, src.ArchiveName+">"+src.Name)
		default:
			t.Errorf("unexpected message %+v", m)
		}
	}
	if w := []string{"lost", "data.zip>a.txt", ">plain.txt"}; !slices.Equal(got, w) {
		t.Errorf("got %v, want %v", got, w)
	}
	if sp.writeErr() == nil {
		t.Error("the failed copy must be the spool's failed write")
	}
}

// TestIsFreeOfSecretsWriteFailure pins a temp dir that takes no write: what
// was left unscanned is counted in ONE repository-level, Transient
// acknowledgement, logged without a file subject (the server would turn a
// subject into a per-file note). There is no file scanned in place in it:
// with the temp dir missing, the run's folder cannot be made either, so such
// a file would count as not scanned too (TestIsFreeOfSecretsOneWriteFails
// keeps one). A failure met in a walk ends it: the archive
// counts as one, the notes about its failed member and about the member met after it are
// dropped, and those about members met before it are kept. An archive met
// after the failure is not walked, and a container not extracted; each counts
// as one.
func TestIsFreeOfSecretsWriteFailure(t *testing.T) {
	dir := t.TempDir()
	long := docxXML(strings.Repeat("words ", 100)) // three parts of it exceed the 1000-byte text cap
	docxBytes := testkit.Zip(t, testkit.Member{"word/document.xml", long}, testkit.Member{"word/header1.xml", long}, testkit.Member{"word/footer1.xml", long})
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		testkit.WriteFile(t, p, data)
		return p
	}
	docx := write("notes.docx", docxBytes)
	odd := write("odd.xlsx", testkit.Zip(t, testkit.Member{"not-an-xlsx.txt", "hello"})) // extracted, it is unparsable
	zipPath := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{
		{"big.txt", strings.Repeat("y", 1500)}, // never read: its note stays
		{"report.docx", string(docxBytes)},     // its copy fails
		{"more.docx", string(docxBytes)},       // met after the failed member, never scanned
		{"inner.txt", "token = abc\n"},
	}...)

	docxFile := model.File{Path: docx, Name: "notes.docx", Size: model.FileSize(docx)}
	oddFile := model.File{Path: odd, Name: "odd.xlsx", Size: model.FileSize(odd)}
	zipFile := model.File{Path: zipPath, Name: "data.zip", Size: model.FileSize(zipPath), IsArchive: true}

	var logger model.Logger

	tests := []struct {
		name     string
		files    []model.File
		lost     string // the files the failure left unscanned, worded
		keptAcks int    // big.txt's, from a walk
	}{
		// report.docx fails: the walk ends, the archive counts as one.
		{"failure in a walk", []model.File{zipFile}, "1 file was", 1},
		// notes.docx fails; the archive is then not walked.
		{"archive after the failure", []model.File{docxFile, zipFile}, "2 files were", 0},
		// notes.docx fails; odd.xlsx is then not extracted.
		{"container after the failure", []model.File{docxFile, oddFile}, "2 files were", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := scanInput{run: testRun(t, &spool{dir: filepath.Join(dir, "missing")}), logger: &logger}
			fake := &goScanner{}
			limits := ackLimits
			limits.MaxTotalArchiveMemory = 1 << 20 // room for the docx members under the OOXML budget
			msgs := runScan(context.Background(), &in, model.Repository{Files: tt.files}, &secretAttrs{timeoutSeconds: 5, scanner: fake}, limits, nil)

			if fake.runs != 0 {
				t.Errorf("nothing was staged, yet the scanner ran over %v", fake.dirs)
			}
			want := fmt.Sprintf("Secrets scan incomplete: a temporary copy could not be written; %s not scanned.", tt.lost)
			var lost, kept int
			for _, m := range msgs {
				switch {
				case m.Content == want:
					lost++
					if _, onRepo := m.Source.(model.Repository); !onRepo || !m.Transient {
						t.Errorf("want a Transient acknowledgement on the repository, got %+v", m)
					}
				case strings.Contains(m.Content, "exceeds maximum archive member size"):
					kept++
				default:
					t.Errorf("unexpected message %+v", m)
				}
			}
			if lost != 1 || kept != tt.keptAcks {
				t.Errorf("want %q once and %d member acknowledgement(s), got %v", want, tt.keptAcks, msgs)
			}
		})
	}
	logged := false
	for _, d := range logger.Drain() {
		if strings.Contains(d.Message, "not scanned") {
			logged = true
			if d.Subject != "" {
				t.Errorf("the temp failure is logged with subject %q", d.Subject)
			}
		}
	}
	if !logged {
		t.Error("the temp failure is not logged")
	}
}

// TestSpoolStopsAfterFailedWrite pins that a failed write ends the writing:
// the next write is refused with the same error, even once the disk would take
// it again.
func TestSpoolStopsAfterFailedWrite(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	s := newSpool(0, nil)
	if s.err != nil {
		t.Fatal(s.err)
	}
	defer s.remove()
	if err := os.Remove(s.dir); err != nil {
		t.Fatal(err)
	}
	_, first := s.write(context.Background(), "a.txt", [][]byte{[]byte("a")}, nil)
	if first == nil || !s.failed() {
		t.Fatalf("a write into a removed dir must fail, got %v", first)
	}
	if err := os.Mkdir(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.write(context.Background(), "b.txt", [][]byte{[]byte("b")}, nil); err != first {
		t.Errorf("the next write must be refused with the first error, got %v", err)
	}
	if entries, _ := os.ReadDir(s.dir); len(entries) != 0 {
		t.Errorf("nothing may be written after a failure, found %v", entries)
	}
}

// TestSpoolWriteAfterRemove pins that remove ends the writing for good: a
// later write fails with errSpoolRemoved and creates neither the directory
// nor a file, and a second remove is a no-op.
func TestSpoolWriteAfterRemove(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	s := newSpool(0, nil)
	if s.err != nil {
		t.Fatal(s.err)
	}
	s.remove()
	if _, err := s.write(context.Background(), "a.txt", [][]byte{[]byte("a")}, nil); err != errSpoolRemoved {
		t.Errorf("want errSpoolRemoved, got %v", err)
	}
	if dirExists(s.dir) {
		t.Errorf("a write after remove left %s", s.dir)
	}
	s.remove()
	liveSpools.mu.Lock()
	_, live := liveSpools.all[s]
	liveSpools.mu.Unlock()
	if live {
		t.Error("a removed spool is still registered")
	}
}

// TestCondenseSecretFindingsUnknownPath pins that a finding for a path the
// run never staged is reported on the repository, never on that path: it
// may be a temp copy, gone once the run ends.
func TestCondenseSecretFindingsUnknownPath(t *testing.T) {
	msgs := condenseSecretFindings([]secretFinding{{Path: "/tmp/pc-secrets-x/00000_a.txt", Rule: "r", Line: 1}}, &scanInput{})
	if len(msgs) != 1 {
		t.Fatalf("want one finding, got %+v", msgs)
	}
	if _, ok := msgs[0].Source.(model.Repository); !ok {
		t.Errorf("want the finding on the repository, got %+v", msgs[0].Source)
	}
}

// TestSpoolRemoveWaitsForWriteInFlight pins that remove waits for a write
// that has its file open: once remove returns, neither the file nor the
// directory is left.
func TestSpoolRemoveWaitsForWriteInFlight(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	s := newSpool(0, nil)
	if s.err != nil {
		t.Fatal(s.err)
	}
	opened, release := make(chan struct{}), make(chan struct{})
	s.opened = func() { close(opened); <-release }
	written := make(chan string)
	go func() {
		p, _ := s.write(context.Background(), "a.txt", [][]byte{[]byte("a")}, nil)
		written <- p
	}()
	<-opened
	removed := make(chan struct{})
	go func() { s.remove(); close(removed) }()
	select {
	case <-removed:
		t.Fatal("remove returned while a write had its file open")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	p := <-written
	<-removed
	if _, err := os.Stat(p); err == nil || dirExists(s.dir) {
		t.Errorf("remove left %s (write returned %q)", s.dir, p)
	}
}

// TestIsFreeOfSecretsOutsideARun pins that the check refuses to run without
// a Session: it would have nowhere to write its copies, and a scan that
// silently skipped them would read as clean.
func TestIsFreeOfSecretsOutsideARun(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("want a panic outside a run")
		}
	}()
	isFreeOfSecrets(context.Background(), model.Repository{}, &secretAttrs{timeoutSeconds: 5, scanner: &goScanner{}}, newBatch(secretsTestConfig(nil).General), nil)
}

// TestSharedWalkWriteFailure pins a failed write met during the keyword
// check's walk: the secrets scan then reports what its own walk reports on
// the same failure - the archive lost once, the note about the member before
// the failed one kept, those about it and the member met after it dropped -
// while the keyword check still scans every member.
func TestSharedWalkWriteFailure(t *testing.T) {
	dir := t.TempDir()
	long := docxXML(strings.Repeat("words ", 100))
	docxBytes := testkit.Zip(t, testkit.Member{"word/document.xml", long}, testkit.Member{"word/header1.xml", long}, testkit.Member{"word/footer1.xml", long})
	zipPath := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{
		{"big.txt", strings.Repeat("y", 1500)}, // never read: its note stays
		{"report.docx", string(docxBytes)},     // its copy fails
		{"more.docx", string(docxBytes)},       // met after the failed member, never scanned
		{"inner.txt", "token = abc\n"},
	}...)

	zipFile := model.File{Path: zipPath, Name: "data.zip", Size: model.FileSize(zipPath), IsArchive: true}
	limits := ackLimits
	limits.MaxTotalArchiveMemory = 1 << 20

	run := func(shared bool) (secrets, keywords []model.Message) {
		sess := testRun(t, &spool{dir: filepath.Join(dir, "missing")})
		sess.stage = testStage(secretGate{rule: &BoundRule{unfiltered: true}, limit: 1 << 30})
		sess.stage.limits = limits
		if shared {
			def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", keywordConfig([]string{"token"}), ScopeArchiveMember)
			b := *batch
			b.limits, b.run = limits, sess
			keywords = def.RunFile(context.Background(), zipFile, ScopeArchiveMember, &b, rules)
		}
		in := scanInput{run: sess}
		secrets = runScan(context.Background(), &in, model.Repository{Files: []model.File{zipFile}}, &secretAttrs{timeoutSeconds: 5, scanner: &goScanner{}}, limits, nil)
		if walks := sess.walks.Load(); walks != 1 {
			t.Errorf("shared=%v: want the archive walked once, got %d walks", shared, walks)
		}
		return secrets, keywords
	}
	shared, keywords := run(true)
	alone, _ := run(false)
	if fmt.Sprint(shared) != fmt.Sprint(alone) {
		t.Errorf("secrets messages differ:\nshared: %v\nalone:  %v", shared, alone)
	}
	want := "Secrets scan incomplete: a temporary copy could not be written; 1 file was not scanned."
	if len(alone) != 2 || !strings.Contains(alone[0].Content, "exceeds maximum archive member size") || alone[1].Content != want {
		t.Errorf("want big.txt's note and %q, got %v", want, alone)
	}
	found := false
	for _, m := range keywords {
		if src, ok := m.Source.(model.File); ok && src.Name == "inner.txt" && !m.Skipped {
			found = true
		}
	}
	if !found {
		t.Errorf("the keyword check must still scan the members after the failure, got %v", keywords)
	}
}

// keywordsAndSecrets is the keyword check beside one secrets rule.
func keywordsAndSecrets(maxFileSize int64, exclude ...string) config.Config {
	cfg := keywordConfig([]string{"token"})
	params := map[string]interface{}{}
	if maxFileSize > 0 {
		params["maxFileSize"] = maxFileSize
	}
	cfg.Rules = append(cfg.Rules, config.RuleSpec{
		Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: true, Exclude: exclude,
		Params: []map[string]interface{}{params},
	})
	return cfg
}

// beginRun begins a run of cfg with the secrets scanner replaced by fake; the
// test's cleanup ends it.
func beginRun(t *testing.T, cfg config.Config, fake *goScanner) *Session {
	t.Helper()
	cfg.Rules = testkit.WithAnchors(cfg.Rules, AnchoredChecks())
	plan, err := Compile(&cfg, fakeSecretsRegistry(fake))
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	sess := plan.Begin(nil)
	t.Cleanup(sess.End)
	return sess
}

// runEntry is the run's entry of check at scope.
func runEntry(t *testing.T, sess *Session, scope Scope, check string) PlanEntry {
	t.Helper()
	for _, entry := range sess.scope(scope) {
		if entry.Def.Name == check {
			return entry
		}
	}
	t.Fatalf("no %s entry at scope %s", check, scope)
	return PlanEntry{}
}

// copiesWritten is how many writes the run's spool started.
func copiesWritten(sess *Session) int {
	sess.spool.mu.Lock()
	defer sess.spool.mu.Unlock()
	return sess.spool.seq
}

// TestKeywordTapWritesOnlyWhatSecretsRead pins the gate of the keyword
// check's hand-over: it writes a copy of a top-level file's text only when
// some secrets rule reads the file - not over every rule's maxFileSize, not
// excluded by every rule's selector - and only when it extracted under the
// secrets side's limits.
func TestKeywordTapWritesOnlyWhatSecretsRead(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	docx := testkit.WriteZip(t, filepath.Join(t.TempDir(), "notes.docx"), []testkit.Member{{"word/document.xml", docxXML("token = abc")}}...)
	file := model.ToFile(docx, "", -1, "")
	understated := file
	understated.Size = 1 // a recorded size under the file's own
	tests := []struct {
		name        string
		cfg         config.Config
		otherLimits bool
		want        int
		file        *model.File // nil: file
	}{
		{"read", keywordsAndSecrets(0), false, 1, nil},
		{"over every maxFileSize", keywordsAndSecrets(file.Size - 1), false, 0, nil},
		{"over every maxFileSize on disk", keywordsAndSecrets(file.Size - 1), false, 0, &understated},
		{"excluded by every selector", keywordsAndSecrets(0, `\.docx$`), false, 0, nil},
		{"other limits", keywordsAndSecrets(0), true, 0, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := file
			if tt.file != nil {
				file = *tt.file
			}
			sess := beginRun(t, tt.cfg, &goScanner{})
			kw := runEntry(t, sess, ScopeFile, "IsFreeOfKeywords")
			batch := *kw.Batch
			if tt.otherLimits {
				batch.limits.MaxArchiveFileSize--
			}
			kw.Def.RunFile(context.Background(), file, ScopeFile, &batch, kw.Rules)
			if got := copiesWritten(sess); got != tt.want {
				t.Errorf("want %d copies written, got %d", tt.want, got)
			}
			if staged := sess.stage.staged(sess.stage.files, file.Path) != nil; staged != (tt.want == 1) {
				t.Errorf("staged = %v, want %v", staged, tt.want == 1)
			}
		})
	}
}

// TestCancelledHandOverIsNotShared pins that an extraction or a walk the
// caller cancelled is never taken for finished: the secrets scan then reads
// the file itself and reports it in full.
func TestCancelledHandOverIsNotShared(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	docx := model.ToFile(testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), []testkit.Member{{"word/document.xml", docxXML("token = abc")}}...), "", -1, "")
	archive := model.ToFile(testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{{"a.txt", "token = abc\n"}}...), "", -1, "")
	fake := &goScanner{report: echoFinding}
	sess := beginRun(t, keywordsAndSecrets(0), fake)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	kw := runEntry(t, sess, ScopeFile, "IsFreeOfKeywords")
	kw.Def.RunFile(cancelled, docx, ScopeFile, kw.Batch, kw.Rules) // OOXML extraction ignores ctx: the text is offered
	member := runEntry(t, sess, ScopeArchiveMember, "IsFreeOfKeywords")
	member.Def.RunFile(cancelled, archive, ScopeArchiveMember, member.Batch, member.Rules)
	if sess.stage.staged(sess.stage.files, docx.Path) != nil || sess.stage.staged(sess.stage.archives, archive.Path) != nil {
		t.Fatal("a cancelled hand-over counts as finished")
	}
	sec := runEntry(t, sess, ScopeRepository, "IsFreeOfSecrets")
	msgs := sec.Def.RunRepository(context.Background(), model.Repository{Files: []model.File{docx, archive}}, sec.Batch, sec.Rules)
	if secretsFound(msgs) != 2 {
		t.Errorf("want both files scanned, got %v", msgs)
	}
	if e, w := sess.extractions.Load(), sess.walks.Load(); e != 2 || w != 2 {
		t.Errorf("want the secrets scan to extract and walk again: %d extractions, %d walks", e, w)
	}
}

// secretsFound counts the findings among msgs.
func secretsFound(msgs []model.Message) int {
	n := 0
	for _, m := range msgs {
		if strings.HasPrefix(m.Content, "Possible secret") {
			n++
		}
	}
	return n
}

// TestSharedWalkPanicFallsBack pins a keyword walk that panics after it has
// staged some members: its record stays unfinished, and the secrets scan
// walks the archive itself and reports every member, as it does alone.
func TestSharedWalkPanicFallsBack(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	archive := model.ToFile(testkit.WriteZip(t, filepath.Join(t.TempDir(), "data.zip"), []testkit.Member{
		{"a.txt", "token = abc\n"}, {"b.txt", "token = abc\n"}, {"c.txt", "token = abc\n"}, {"d.txt", "token = abc\n"},
	}...),

		"", -1, "")
	repo := model.Repository{Files: []model.File{archive}}
	sess := beginRun(t, keywordsAndSecrets(0), &goScanner{report: echoFinding})
	members := 0
	sess.stage.onMember = func() {
		if members++; members == 3 {
			panic("walk")
		}
	}
	kw := runEntry(t, sess, ScopeArchiveMember, "IsFreeOfKeywords")
	func() {
		defer func() { _ = recover() }()
		kw.Def.RunFile(context.Background(), archive, ScopeArchiveMember, kw.Batch, kw.Rules)
	}()
	sess.stage.onMember = nil
	if members != 3 {
		t.Fatalf("the walk must panic at its third member, staged %d", members)
	}
	sec := runEntry(t, sess, ScopeRepository, "IsFreeOfSecrets")
	shared := sec.Def.RunRepository(context.Background(), repo, sec.Batch, sec.Rules)
	alone := runSecretsRule(t, context.Background(), secretsTestConfig(nil), repo, &goScanner{report: echoFinding})
	if fmt.Sprint(shared) != fmt.Sprint(alone) || secretsFound(alone) != 4 {
		t.Errorf("after a panicked walk:\nshared: %v\nalone:  %v", shared, alone)
	}
	if w := sess.walks.Load(); w != 2 {
		t.Errorf("want the secrets scan to walk again, got %d walks", w)
	}
}

// TestKeywordWalkUnderOtherLimitsIsNotShared pins the archive half of the
// hand-over gate: a keyword walk under limits other than the secrets side's
// stages nothing, and the secrets scan walks the archive itself.
func TestKeywordWalkUnderOtherLimitsIsNotShared(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	archive := model.ToFile(testkit.WriteZip(t, filepath.Join(t.TempDir(), "data.zip"), []testkit.Member{{"a.txt", "token = abc\n"}}...), "", -1, "")
	sess := beginRun(t, keywordsAndSecrets(0), &goScanner{report: echoFinding})
	kw := runEntry(t, sess, ScopeArchiveMember, "IsFreeOfKeywords")
	batch := *kw.Batch
	batch.limits.MaxArchiveFileSize--
	kw.Def.RunFile(context.Background(), archive, ScopeArchiveMember, &batch, kw.Rules)
	if sess.stage.staged(sess.stage.archives, archive.Path) != nil || copiesWritten(sess) != 0 {
		t.Fatal("a walk under other limits was shared")
	}
	sec := runEntry(t, sess, ScopeRepository, "IsFreeOfSecrets")
	msgs := sec.Def.RunRepository(context.Background(), model.Repository{Files: []model.File{archive}}, sec.Batch, sec.Rules)
	if secretsFound(msgs) != 1 {
		t.Errorf("want the member scanned, got %v", msgs)
	}
	if w := sess.walks.Load(); w != 2 {
		t.Errorf("want the secrets scan to walk the archive itself, got %d walks", w)
	}
}
