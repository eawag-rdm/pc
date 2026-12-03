package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/testkit"
)

// runSecretsRule runs the secrets check over repository through the registry,
// with its scanner replaced by fake, in a run of its own: Begin before, End
// after, as the engine runs it.
func runSecretsRule(t *testing.T, ctx context.Context, cfg config.Config, repository model.Repository, fake *goScanner) []model.Message {
	t.Helper()
	return runRepoRuleIn(t, ctx, fakeSecretsRegistry(fake), "IsFreeOfSecrets", cfg, repository, nil)
}

// testInput is the scanner input of a rule of its own over files, in a
// testRun of sp.
func testInput(t *testing.T, sp *spool, files ...model.File) scanInput {
	t.Helper()
	run := testRun(t, sp)
	return scanInput{run: run, rs: run.addScan(&secretAttrs{}), files: files}
}

// secretsTestConfig declares one enabled secrets rule with an empty parameter set
// (the default scanner) for the fixtures to amend.
func secretsTestConfig(generalOverride *config.GeneralConfig) config.Config {
	general := &config.GeneralConfig{
		MaxFileSize:     1 << 30,
		MaxUnpackedSize: 100 * 1024 * 1024,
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

// TestIsFreeOfSecretsSizeGate pins the two whole-file size caps and how they combine.
// The lower of the two applies, and each oversized file gets a note naming it.
func TestIsFreeOfSecretsSizeGate(t *testing.T) {
	small := tempFile(t, []byte("small"))
	big := tempFile(t, []byte(strings.Repeat("x", 2048)))
	big2 := tempFile(t, []byte(strings.Repeat("x", 2048)))
	defer os.Remove(small)
	defer os.Remove(big)
	defer os.Remove(big2)

	tests := []struct {
		name        string
		general     int64
		maxFileSize int64 // 0 = the rule declares no cap of its own
		wantLimit   string
	}{
		{"the global gate binds with no rule cap", 1024, 0, "Secrets scan skipped: larger than maxFileSize (1 KiB)."},
		{"the rule's cap binds below the global gate", 1024 * 1024, 1024, "Secrets scan skipped: larger than the rule's maxFileSize (1 KiB)."},
		{"the global gate still binds under a laxer rule cap", 1024, 1024 * 1024, "Secrets scan skipped: larger than maxFileSize (1 KiB)."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := secretsTestConfig(&config.GeneralConfig{
				MaxFileSize:     tt.general,
				MaxUnpackedSize: 100 * 1024 * 1024,
			})
			if tt.maxFileSize > 0 {
				secretsRuleSpec(t, &cfg).Params[0]["maxFileSize"] = tt.maxFileSize
			}

			files := []model.File{
				{Path: small, Name: "small.txt", Size: 5},
				{Path: big, Name: "big.txt", Size: 2048},
				{Path: big2, Name: "big2.txt", Size: 2048},
			}
			fake := &goScanner{}
			msgs := runSecretsRule(t, context.Background(), cfg, model.Repository{Files: files}, fake)

			if len(msgs) != 2 {
				t.Fatalf("want one warning per oversized file, got %v", msgs)
			}
			for i, name := range []string{"big.txt", "big2.txt"} {
				src, onFile := msgs[i].Source.(model.File)
				if msgs[i].Kind != model.Warning || !onFile || src.Name != name || msgs[i].Content != tt.wantLimit {
					t.Errorf("want %q on %s, got %v", tt.wantLimit, name, msgs[i])
				}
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
		MaxFileSize:     1024,
		MaxUnpackedSize: 100 * 1024 * 1024,
	})
	files := []model.File{{Path: big, Name: "big.txt", Size: 5}} // the record understates it
	fake := &goScanner{}
	msgs := runSecretsRule(t, context.Background(), cfg, model.Repository{Files: files}, fake)

	if len(msgs) != 1 || msgs[0].Source != model.Source(files[0]) {
		t.Fatalf("want one warning on the oversized file, got %v", msgs)
	}
	if len(fake.paths) != 0 {
		t.Errorf("an oversized file reached the scanner: %v", fake.paths)
	}
}

// TestIsFreeOfSecretsRuleSizeGateArchive: the rule's cap does not apply to an
// archive container (its type's package total does): a small member of an
// archive over the cap is scanned.
func TestIsFreeOfSecretsRuleSizeGateArchive(t *testing.T) {
	dir := t.TempDir()
	zipPath := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{{"inner/secret.txt", "token = abc\n"}}...)
	plain := filepath.Join(dir, "notes.txt")
	testkit.WriteFile(t, plain, []byte("token = abc\n"))

	cfg := secretsTestConfig(nil)
	zipSize := model.FileSize(zipPath)
	secretsRuleSpec(t, &cfg).Params[0]["maxFileSize"] = zipSize - 1

	files := []model.File{
		{Path: plain, Name: "notes.txt", Size: model.FileSize(plain)},
		{Path: zipPath, Name: "data.zip", Size: zipSize, IsArchive: true},
	}
	fake := &goScanner{}
	msgs := runSecretsRule(t, context.Background(), cfg, model.Repository{Files: files}, fake)

	if len(msgs) != 0 || len(fake.paths) != 2 {
		t.Fatalf("want the file and the member scanned, no note; got %v, scanned %v", msgs, fake.paths)
	}
}

func TestIsFreeOfSecretsArchiveExtraction(t *testing.T) {
	dir := t.TempDir()
	zipPath := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{
		{"inner/secret.txt", "token = abc\n"},
		{"inner/too-big.txt", strings.Repeat("y", 4096)},
	}...)

	general := &config.GeneralConfig{
		MaxFileSize:     1024, // big member exceeds this
		MaxUnpackedSize: 100 * 1024 * 1024,
	}
	archive := model.File{Path: zipPath, Name: "data.zip", Size: model.FileSize(zipPath), IsArchive: true}
	fake := &goScanner{report: echoFinding}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(general), model.Repository{Files: []model.File{archive}}, fake)

	if len(fake.paths) != 1 || !strings.HasSuffix(fake.paths[0], "_secret.txt") || fake.contents[fake.paths[0]] != "token = abc\n" {
		t.Fatalf("want the small member, and only it, extracted and scanned, got %v %v", fake.paths, fake.contents)
	}
	// The finding in the temp copy is reported against the member, and the
	// iterator's note on the oversized member is handed on.
	foundFinding, foundNote := false, false
	for _, m := range msgs {
		src, isFile := m.Source.(model.File)
		if !isFile {
			continue
		}
		if m.Kind == model.Finding && src.Name == "inner/secret.txt" && src.ArchiveName == "data.zip" && src.Path == zipPath {
			foundFinding = true
		}
		if m.Kind != model.Finding && strings.Contains(src.Name, "too-big") {
			foundNote = true
		}
	}
	if !foundFinding {
		t.Errorf("expected the finding on the member inner/secret.txt of data.zip, got %v", msgs)
	}
	if !foundNote {
		t.Errorf("expected a note for the oversized member, got %v", msgs)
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

func TestIsFreeOfSecretsTopLevelContainers(t *testing.T) {
	dir := t.TempDir()
	docx := testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), []testkit.Member{{"word/document.xml", docxXML("first", "token in docx")}}...)
	pdf := namedFile(t, "doc.pdf", testkit.PDF("clean page", "token in pdf"))
	tests := []struct {
		file model.File
		text string // a piece of the text the scanner must see
	}{
		{model.File{Path: docx, Name: "notes.docx"}, "token in docx"},
		{model.File{Path: "../testdata/test.xlsx", Name: "test.xlsx"}, "column2"},
		{pdf, "token in pdf"},
		{namedFile(t, "attachment", testkit.PDF("clean page", "token in a renamed pdf")), "token in a renamed pdf"},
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
			if len(msgs) != 1 || msgs[0].Kind != model.Finding {
				t.Fatalf("want one finding, got %v", msgs)
			}
			if src, ok := msgs[0].Source.(model.File); !ok || src.Name != tt.file.Name || src.Path != tt.file.Path {
				t.Errorf("finding not mapped back to %s: %+v", tt.file.Name, msgs[0].Source)
			}
		})
	}
}

// TestIsFreeOfSecretsTopLevelNonContainers pins the fall-through: a file named
// like a container that is not one (no zip, no %PDF magic), or a PDF by content
// that cannot be parsed, reaches the scanner as itself, with no note.
func TestIsFreeOfSecretsTopLevelNonContainers(t *testing.T) {
	dir := t.TempDir()
	fakeDOCX := filepath.Join(dir, "fake.docx")
	fakePDF := filepath.Join(dir, "fake.pdf")
	unparsable := filepath.Join(dir, "attachment")
	for _, p := range []string{fakeDOCX, fakePDF} {
		testkit.WriteFile(t, p, []byte("token = abc\n"))
	}
	testkit.WriteFile(t, unparsable, []byte("%PDF-1.4\n\x00\x01 token = abc\n"))
	files := []model.File{
		{Path: fakeDOCX, Name: "fake.docx", Size: 12},
		{Path: fakePDF, Name: "fake.pdf", Size: 12},
		{Path: unparsable, Name: "attachment", Size: 24},
	}
	fake := &goScanner{}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: files}, fake)
	if len(msgs) != 0 {
		t.Errorf("want no message, got %v", msgs)
	}
	if want := []string{unparsable, fakeDOCX, fakePDF}; !slices.Equal(fake.paths, want) {
		t.Errorf("each must reach the scanner as itself: got %v, want %v", fake.paths, want)
	}
}

// TestIsFreeOfSecretsHandsOnlyRegularFiles pins what never reaches the scanner:
// directories, FIFOs and paths that cannot be stat'ed. Only the last is
// noted, as Transient: a retry may clear the error.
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
		t.Fatalf("want one note per path that could not be stat'ed, got %v", msgs)
	}
	for i, want := range []struct {
		file      model.File
		transient bool
	}{{missing, true}, {notDir, false}} {
		m := msgs[i]
		if m.Kind == model.Finding || m.Content != "Secrets scan failed: the file could not be read." || m.Transient != want.transient || m.Source != model.Source(want.file) {
			t.Errorf("note %d = %+v, want %q on %s, Transient %v", i, m, "Secrets scan failed: the file could not be read.", want.file.Name, want.transient)
		}
	}
}

func TestIsFreeOfSecretsUnreadableTextFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0 does not block root")
	}
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "locked.txt"), []byte("token = abc\n"))
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	file := model.File{Path: path, Name: "locked.txt", Size: 12}
	fake := &goScanner{}
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: []model.File{file}}, fake)
	if len(fake.paths) != 0 {
		t.Errorf("an unreadable file must not reach the scanner, got %v", fake.paths)
	}
	afterFailedCopy := testInput(t, &spool{err: errors.New("no temp dir")}, file)
	failed := stageFile(context.Background(), &afterFailedCopy, 0, smallLimits)
	for _, got := range [][]model.Message{msgs, failed} {
		if len(got) != 1 || got[0].Kind == model.Finding || got[0].Content != "Secrets scan failed: the file could not be read." || !got[0].Transient || got[0].Source != model.Source(file) {
			t.Errorf("want one transient read note on %s, got %+v", file.Name, got)
		}
	}
	if len(afterFailedCopy.inputs) != 0 {
		t.Errorf("after a failed copy, an unreadable file must not reach the scanner, got %v", afterFailedCopy.inputs)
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
	general := &config.GeneralConfig{MaxFileSize: 1024, MaxUnpackedSize: 1 << 20}

	// Cancelled up front: the missing file is not stat'ed and the broken
	// archive not opened, so neither is noted, and nothing is scanned.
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
		walkArchive(cancelWhen{context.Background(), copied}, &in, 0, general.Limits(), nil)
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

// TestIsFreeOfSecretsDamagedContainer pins the note: a docx pc cannot
// parse gives the keyword check's note and is not passed raw, where the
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

	const parseNote = "Secrets scan failed: the document could not be read as docx/xlsx."
	if len(msgs) != 1 || msgs[0].Kind == model.Finding || msgs[0].Content != parseNote {
		t.Fatalf("want the parse note only, got %v", msgs)
	}
	if src, ok := msgs[0].Source.(model.File); !ok || src.Name != "notes.docx" {
		t.Errorf("note not on the docx: %+v", msgs[0].Source)
	}
	if !slices.Equal(fake.paths, []string{plain}) {
		t.Errorf("a damaged docx must not reach the scanner, got %v", fake.paths)
	}
}

// TestIsFreeOfSecretsTempDirUnavailable pins the one note for a
// temp dir that cannot be created: it counts the unscanned files, and the
// scanner does not run. It is Transient, so a retry is not served the cache.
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
	const want = "Secrets scan failed for 3 files: no temporary directory could be created (retry later)."
	if len(msgs) != 1 || msgs[0].Kind == model.Finding || msgs[0].Content != want || !msgs[0].Transient {
		t.Fatalf("want %q only, got %v", want, msgs)
	}
	if _, ok := msgs[0].Source.(model.Repository); !ok {
		t.Errorf("note not on the repository: %+v", msgs[0].Source)
	}
	if fake.runs != 0 {
		t.Errorf("the scanner ran without its folder: %v", fake.dirs)
	}
}

func TestIsFreeOfSecretsScannerFailureText(t *testing.T) {
	const serverPath = "/var/lib/ckan/resources/abc/def/0123456789"
	content := tempFile(t, []byte("nothing\n"))
	defer os.Remove(content)
	file := model.File{Path: content, Name: "data.txt", Size: 8}
	fake := &goScanner{err: fmt.Errorf("betterleaks: exit status 2 (stderr: open %s: permission denied)", serverPath)}
	msgs := runRepoRuleIn(t, context.Background(), fakeSecretsRegistry(fake), "IsFreeOfSecrets", secretsTestConfig(nil), model.Repository{Files: []model.File{file}}, &model.Logger{})

	if len(msgs) != 1 || !strings.Contains(msgs[0].Detail, serverPath) || strings.Contains(msgs[0].Content, serverPath) {
		t.Errorf("got %+v, want one note with the scanner's error as detail, not in its text", msgs)
	}
}

// TestSecretFilterGatesFilesAndMembers is the wiring test: ONE compiled
// selector filters top-level files and archive members within a single scan,
// so a pattern like `secret.*\.txt$` drops both.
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

// The scanner is a separate process: it inherits nothing from GOMAXPROCS.
func TestSecretScannerSettings(t *testing.T) {
	for _, tc := range []struct {
		name   string
		params map[string]interface{}
		cores  int
		want   secretAttrs
	}{
		{"defaults", nil, 64, secretAttrs{timeoutSeconds: 120, maxProcs: 4}},
		{"every knob set", map[string]interface{}{"binary": "/opt/bl", "timeoutSeconds": int64(30), "maxProcs": int64(1), "maxFileSize": int64(4096)}, 64,
			secretAttrs{binary: "/opt/bl", timeoutSeconds: 30, maxProcs: 1, maxFileSize: 4096}},
		{"maxProcs over the budget takes the budget", map[string]interface{}{"maxProcs": int64(8)}, 2, secretAttrs{timeoutSeconds: 120, maxProcs: 2}},
		{"maxProcs under the budget stands", map[string]interface{}{"maxProcs": int64(1)}, 8, secretAttrs{timeoutSeconds: 120, maxProcs: 1}},
		{"no maxProcs on a smaller budget takes the budget", nil, 1, secretAttrs{timeoutSeconds: 120, maxProcs: 1}},
	} {
		if got := secretAttrsFrom(tc.params, &config.GeneralConfig{MaxCores: tc.cores}); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// TestSecretScanChildInheritsMaxCores pins the wiring, not the clamp: the
// bind must take the cap from the config it is handed, so the child scanner
// honours [general] maxCores however the rule was written.
func TestSecretScanChildInheritsMaxCores(t *testing.T) {
	content := tempFile(t, []byte("nothing to find\n"))
	defer os.Remove(content)

	cfg := secretsTestConfig(&config.GeneralConfig{
		MaxFileSize:     1 << 30,
		MaxUnpackedSize: 100 * 1024 * 1024,
		MaxCores:        2,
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

func TestIsFreeOfSecretsRealBinary(t *testing.T) {
	testkit.Tool(t, "betterleaks")
	// Built at run time, so the token literal never appears in the source.
	tail := "8vK2mQ7xLpZ4wT9nB6cJ3hF5dS1gY0aE7uWq"
	token := "gh" + "p_" + tail
	line := "github_token = \"" + token + "\"\n"
	dir := t.TempDir()
	in := func(name string) model.File {
		return model.NewFile(filepath.Join(dir, name), "", -1, "")
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T) model.File
		want  string // the Name of the File the finding is reported on
	}{
		{"plain text", func(t *testing.T) model.File {
			testkit.WriteFile(t, filepath.Join(dir, "config.txt"), []byte(line))
			return in("config.txt")
		}, "config.txt"},
		{"docx", func(t *testing.T) model.File {
			testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), testkit.Member{"word/document.xml", docxXML("intro", "github_token = "+token)})
			return in("notes.docx")
		}, "notes.docx"},
		{"archive member", func(t *testing.T) model.File {
			testkit.WriteZip(t, filepath.Join(dir, "data.zip"), testkit.Member{"conf/Zugang ö.txt", line})
			return in("data.zip")
		}, "conf/Zugang ö.txt"},
		{"relative path", func(t *testing.T) model.File {
			t.Chdir(t.TempDir())
			testkit.WriteFile(t, "config.txt", []byte(line))
			return model.File{Path: "config.txt", Name: "config.txt", Size: model.FileSize("config.txt")}
		}, "config.txt"},
		{"symlink to a file outside the package", func(t *testing.T) model.File {
			outside := filepath.Join(t.TempDir(), "real-config.txt")
			testkit.WriteFile(t, outside, []byte(line))
			link := filepath.Join(t.TempDir(), "config.txt")
			if err := os.Symlink(outside, link); err != nil {
				t.Fatal(err)
			}
			return model.File{Path: link, Name: "config.txt", Size: model.FileSize(link)}
		}, "config.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := tc.setup(t)
			msgs := runRepoRule(t, "IsFreeOfSecrets", secretsTestConfig(nil), model.Repository{Files: []model.File{file}})
			found := false
			for _, m := range msgs {
				if strings.Contains(m.Content, tail) {
					t.Errorf("secret value leaked into message: %s", m.Content)
				}
				if m.Kind != model.Finding {
					t.Errorf("unexpected note with real binary: %s", m.Content)
					continue
				}
				// The token rule itself, not a generic key rule that the
				// assignment alone could trip.
				if src, ok := m.Source.(model.File); ok && src.Name == tc.want && strings.Contains(m.Content, "github-pat") {
					found = true
				}
			}
			if !found {
				t.Errorf("the planted token was not reported on %s: %v", tc.want, msgs)
			}
		})
	}
}

// TestIsFreeOfSecretsRealBinaryLinkedFiles pins the files scanned where they
// are, with the real scanner, through each way the run's folder links them:
// a symlink, and on Windows a hard link or a copy.
func TestIsFreeOfSecretsRealBinaryLinkedFiles(t *testing.T) {
	testkit.Tool(t, "betterleaks")
	tail := "8vK2mQ7xLpZ4wT9nB6cJ3hF5dS1gY0aE7uWq"
	content := []byte("github_token = \"gh" + "p_" + tail + "\"\n")
	pkg := t.TempDir()
	var files []model.File
	for _, rel := range []string{"a b/Zugangsdaten ö.txt", "plain.txt", ".git/config", ".git_/config", "node_modules/x/conf.js", "logo.png", "deep/er/ä/.env"} {
		p := filepath.Join(pkg, rel)
		testkit.WriteFile(t, p, content)
		f := model.NewFile(p, "", -1, "")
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
				if !ok || m.Kind != model.Finding || !strings.Contains(m.Content, "github-pat") {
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

// TestIsFreeOfSecretsLinkFallbacks pins the other ways the run's folder links its
// inputs on a file system without hard links: a symlink, or on Windows a copy.
// Each finding still maps back to its File.
func TestIsFreeOfSecretsLinkFallbacks(t *testing.T) {
	setLinkers(t, hardLinkOrCopy, failLink)
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.txt")
	testkit.WriteFile(t, plain, []byte("token = abc\n"))
	archive := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{{"inner.txt", "token = a\n"}}...)
	files := []model.File{model.NewFile(archive, "", -1, ""), model.NewFile(plain, "", -1, "")}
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

// TestIsFreeOfSecretsRelativePaths pins a repository listed by relative paths, as a
// relative -location gives: the scanner is handed absolute paths only, and each
// finding maps back to its File, in place or as an archive member's copy.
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

// TestIsFreeOfSecretsCopiesInOneFolder pins the hand-over of the copies: one scanner
// run gets them as ONE folder holding exactly those copies, and a finding maps
// back to the member or file each copy came from.
func TestIsFreeOfSecretsCopiesInOneFolder(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	archive := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{
		{"a.txt", "token = a\n"}, {"sub/b.txt", "token = b\n"}, {"c d ü.txt", "token = c\n"},
	}...)
	docx := testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), []testkit.Member{{"word/document.xml", docxXML("token = d")}}...)
	files := []model.File{model.NewFile(archive, "", -1, ""), model.NewFile(docx, "", -1, "")}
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

// TestIsFreeOfSecretsSymlinks pins a file listed by a symlink: the scanner,
// which skips a symlink, is handed the target, and a finding there maps back
// to the link's File.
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

func TestSecretParamErrors(t *testing.T) {
	for _, tc := range []struct {
		params map[string]interface{}
		want   []string // nil: the parameters load
	}{
		{map[string]interface{}{"nonsense": true}, []string{"binary", "timeoutSeconds", "maxProcs", "maxFileSize"}},
		{map[string]interface{}{"timeoutSeconds": int64(0)}, []string{"timeoutSeconds"}},
		{map[string]interface{}{"maxFileSize": int64(0)}, nil},
		{map[string]interface{}{"maxFileSize": int64(-1)}, []string{"maxFileSize"}},
	} {
		err := checkSecretAttrs(tc.params)
		if (err == nil) != (tc.want == nil) {
			t.Errorf("%v: error %v, want one naming %q", tc.params, err, tc.want)
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%v: the error must name %q: %v", tc.params, want, err)
			}
		}
		if err != nil && strings.Contains(err.Error(), "enabled") {
			t.Errorf("%v: the error must not name enabled: %v", tc.params, err)
		}
	}
}

// TestIsFreeOfSecretsExtractedMemberNames pins which member copies end in .txt: PDF
// text, also for a PDF found by its content under another name, but not a text
// member that is only named .pdf.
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

// TestIsFreeOfSecretsWriteFailure pins a temp dir that takes no write: the files left
// unscanned are counted in ONE repository-level, Transient note, and a
// walk that fails ends there, its archive counting as one.
func TestIsFreeOfSecretsWriteFailure(t *testing.T) {
	dir := t.TempDir()
	docxBytes := testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("words")})
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		testkit.WriteFile(t, p, data)
		return p
	}
	docx := write("notes.docx", docxBytes)
	odd := write("odd.xlsx", testkit.Zip(t, testkit.Member{"not-an-xlsx.txt", "hello"})) // extracted, it is unparsable
	zipPath := testkit.WriteZip(t, filepath.Join(dir, "data.zip"), []testkit.Member{
		{"big.txt", strings.Repeat("y", 6000)}, // never read: its note stays
		{"report.docx", string(docxBytes)},     // its copy fails
		{"more.docx", string(docxBytes)},       // met after the failed member, never scanned
		{"inner.txt", "token = abc\n"},
	}...)

	docxFile := model.File{Path: docx, Name: "notes.docx", Size: model.FileSize(docx)}
	oddFile := model.File{Path: odd, Name: "odd.xlsx", Size: model.FileSize(odd)}
	zipFile := model.File{Path: zipPath, Name: "data.zip", Size: model.FileSize(zipPath), IsArchive: true}

	var logger model.Logger

	tests := []struct {
		name      string
		files     []model.File
		lost      string // the files the failure left unscanned, worded
		keptNotes int    // big.txt's, from a walk
	}{
		// report.docx fails: the walk ends, the archive counts as one.
		{"failure in a walk", []model.File{zipFile}, "1 file", 1},
		// notes.docx fails; the archive is then not walked.
		{"archive after the failure", []model.File{docxFile, zipFile}, "2 files", 0},
		// notes.docx fails; odd.xlsx is then not extracted.
		{"container after the failure", []model.File{docxFile, oddFile}, "2 files", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := scanInput{run: testRun(t, &spool{dir: filepath.Join(dir, "missing")}), logger: &logger}
			fake := &goScanner{}
			limits := smallLimits
			limits.MaxFileSize = 5000        // above the archive, below big.txt
			limits.MaxUnpackedSize = 1 << 20 // room for the docx members and their inner parts
			msgs := runScan(context.Background(), &in, model.Repository{Files: tt.files}, &secretAttrs{timeoutSeconds: 5, scanner: fake}, limits, nil)

			if fake.runs != 0 {
				t.Errorf("nothing was staged, yet the scanner ran over %v", fake.dirs)
			}
			want := fmt.Sprintf("Secrets scan failed for %s: a temporary copy could not be written (retry later).", tt.lost)
			var lost, kept int
			for _, m := range msgs {
				switch {
				case m.Content == want:
					lost++
					if _, onRepo := m.Source.(model.Repository); !onRepo || !m.Transient || m.Detail == "" {
						t.Errorf("want a Transient note on the repository, with the error as detail, got %+v", m)
					}
				case strings.Contains(m.Content, "larger than maxFileSize"):
					kept++
				default:
					t.Errorf("unexpected message %+v", m)
				}
			}
			if lost != 1 || kept != tt.keptNotes {
				t.Errorf("want %q once and %d member note(s), got %v", want, tt.keptNotes, msgs)
			}
		})
	}

	// A link that could not be made is worded apart from a copy.
	setLinkers(t, failLink, failLink)
	t.Setenv("TMPDIR", t.TempDir())
	plain := model.NewFile(write("plain.txt", []byte("token = abc\n")), "", -1, "")
	msgs := runSecretsRule(t, context.Background(), secretsTestConfig(nil), model.Repository{Files: []model.File{plain}}, &goScanner{})
	want := "Secrets scan failed for 1 file: a temporary link could not be made (retry later)."
	if len(msgs) != 1 || msgs[0].Content != want || !msgs[0].Transient {
		t.Errorf("want only %q, Transient; got %v", want, msgs)
	}
}

func TestSecretsScanHasNoBinaryNote(t *testing.T) {
	file := namedFile(t, "a.zip", testkit.Zip(t,
		testkit.Member{"raw/blob.bin", "\x00\x01\x02\x00\xff\xfe"},
		testkit.Member{"dir/big.txt", strings.Repeat("x", 1500)}))
	file.IsArchive = true
	cfg := secretsTestConfig(&config.GeneralConfig{MaxFileSize: 1000, MaxUnpackedSize: 100 * 1024 * 1024})
	want := []string{"Secrets scan skipped: larger than maxFileSize (1000 bytes)."}
	var got []string
	for _, m := range runSecretsRule(t, context.Background(), cfg, model.Repository{Files: []model.File{file}}, &goScanner{}) {
		got = append(got, m.Content)
	}
	if !slices.Equal(got, want) {
		t.Errorf("secrets notes %q, want %q", got, want)
	}
}

// TestSecretsExtractionUsesPool: the secrets scan's own extraction draws from
// the run's pool and words its note as a secrets-scan skip.
func TestSecretsExtractionUsesPool(t *testing.T) {
	pdf := namedFile(t, "a.pdf", testkit.PDF("text"))
	in := testInput(t, newSpool(0, nil), pdf)
	in.run.pool = parsers.NewMemoryPool(100)
	msgs := stageFile(context.Background(), &in, 0, smallLimits)
	want := "Secrets scan skipped: needs more memory than maxMemory allows (100 bytes)."
	if len(msgs) != 1 || msgs[0].Content != want {
		t.Errorf("want %q, got %+v", want, msgs)
	}
	in.run.pool = parsers.NewMemoryPool(1 << 30) // fits: released once staged
	stageFile(context.Background(), &in, 0, smallLimits)
	if n := in.run.pool.Used(); n != 0 {
		t.Errorf("%d bytes still reserved", n)
	}
}
