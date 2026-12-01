package checks_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// The lifetime tests run whole analyses through checks.Run with the
// in-process fake scanner and $TMPDIR in the test's own directory, and assert
// that no pc-secrets-* directory is left behind, whatever ended the run.

// lifetimeRun is one analysis set up for a lifetime test.
type lifetimeRun struct {
	tmp   string // $TMPDIR for the run
	cfg   config.Config
	plan  *checks.Plan
	files []model.File
}

// newLifetimeRun compiles secretsRules (none: the secrets check off) with the
// fake scanner, whose runs call onScan, over a plain file and a zip whose
// member the secrets scan copies to its temp directory.
func newLifetimeRun(t *testing.T, secretsRules int, onScan func(ctx context.Context, dir string)) lifetimeRun {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	data := t.TempDir()
	plain := filepath.Join(data, "plain.txt")
	testkit.WriteFile(t, plain, []byte("token = abc\n"))
	archive := filepath.Join(data, "data.zip")
	testkit.WriteZip(t, archive, testkit.Member{"inner.txt", "token = abc\n"})

	var rules []config.RuleSpec
	for i := range secretsRules {
		// Each its own maxFileSize, all above the files: Compile refuses
		// two rules that bind the same parameters.
		rules = append(rules, config.RuleSpec{
			Name: "secrets-" + string(rune('a'+i)), Check: "IsFreeOfSecrets", Enabled: true,
			Params: []map[string]interface{}{{"maxFileSize": int64(1<<20 + i)}},
		})
	}
	for _, name := range checks.AnchoredChecks() {
		rules = append(rules, config.RuleSpec{Name: name, Check: name, Enabled: true})
	}
	cfg := config.Config{
		General: &config.GeneralConfig{
			MaxArchiveFileSize:     1 << 20,
			MaxUnpackedSize:        1 << 24,
			MaxContentScanFileSize: 1 << 24,
		},
		Rules: rules,
	}
	plan, err := checks.Compile(&cfg, checks.SecretsRegistryForTest(onScan))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	files := []model.File{
		model.ToFile(plain, "", -1, ""),
		model.ToFile(archive, "", -1, ""),
	}
	return lifetimeRun{tmp: tmp, cfg: cfg, plan: plan, files: files}
}

func (r lifetimeRun) run(ctx context.Context, progress checks.ProgressCallback) []model.Message {
	return checks.Run(ctx, &model.Logger{}, r.plan, r.files, nil, progress).Messages
}

// spoolDirs returns the pc-secrets-* directories under tmp.
func spoolDirs(t *testing.T, tmp string) []string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(tmp, "pc-secrets-*"))
	if err != nil {
		t.Fatal(err)
	}
	return dirs
}

// assertNoSpool fails when a pc-secrets-* directory is left under tmp.
func assertNoSpool(t *testing.T, tmp string) {
	t.Helper()
	if dirs := spoolDirs(t, tmp); len(dirs) != 0 {
		t.Errorf("temp copies left behind: %v", dirs)
	}
}

// copiesIn counts the copies in the one pc-secrets-* directory under tmp -
// its files; the scanner runs' folders are not counted - or returns -1 when
// there is not exactly one.
func copiesIn(t *testing.T, tmp string) int {
	t.Helper()
	dirs := spoolDirs(t, tmp)
	if len(dirs) != 1 {
		return -1
	}
	entries, err := os.ReadDir(dirs[0])
	if err != nil {
		return -1
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() {
			n++
		}
	}
	return n
}

// secretFindings counts the secrets scan's findings among messages.
func secretFindings(messages []model.Message) int {
	n := 0
	for _, m := range messages {
		if strings.HasPrefix(m.Content, "Possible secret") {
			n++
		}
	}
	return n
}

// TestSessionLifetimeNormalRun pins the normal end: the scanner sees the
// member's copy in the run's one directory, and the directory is gone when
// applyAllChecks returns. Two secrets rules share that one directory, and the
// one copy the keyword check's walk wrote.
func TestSessionLifetimeNormalRun(t *testing.T) {
	var copies []int
	var r lifetimeRun
	r = newLifetimeRun(t, 2, func(context.Context, string) {
		copies = append(copies, copiesIn(t, r.tmp))
	})
	messages := r.run(context.Background(), nil)
	if len(copies) != 2 || copies[0] != 1 || copies[1] != 1 {
		t.Errorf("want both rules' runs in one directory, holding the one copy; got %v", copies)
	}
	if got := secretFindings(messages); got != 4 {
		t.Errorf("want 2 findings per rule, got %d in %v", got, messages)
	}
	assertNoSpool(t, r.tmp)
}

// TestSessionLifetimeCancelled pins a run cancelled mid-phase, with copies on
// disk: the directory goes with the run.
func TestSessionLifetimeCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	copies := -1
	var r lifetimeRun
	r = newLifetimeRun(t, 1, func(context.Context, string) {
		copies = copiesIn(t, r.tmp)
		cancel()
	})
	r.run(ctx, nil)
	if copies != 1 {
		t.Fatalf("the fixture must have a copy on disk when it cancels, got %d", copies)
	}
	assertNoSpool(t, r.tmp)
}

// TestSessionLifetimeProgressPanic pins a progress callback whose panic
// escapes applyAllChecks - a phase's opening report is not guarded - after the
// secrets scan has written its copies.
func TestSessionLifetimeProgressPanic(t *testing.T) {
	scanned := false
	r := newLifetimeRun(t, 1, func(context.Context, string) { scanned = true })
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the progress panic must escape applyAllChecks")
			}
		}()
		r.run(context.Background(), func(p model.Progress) {
			if p.Phase == model.PhaseFinalizing {
				panic("progress")
			}
		})
	}()
	if !scanned {
		t.Fatal("the fixture must panic after the scan")
	}
	assertNoSpool(t, r.tmp)
}

// TestSessionLifetimeCheckPanic pins a check that panics while its copies are
// on disk: the engine recovers it, and the directory still goes.
func TestSessionLifetimeCheckPanic(t *testing.T) {
	r := newLifetimeRun(t, 1, func(context.Context, string) { panic("scanner") })
	messages := r.run(context.Background(), nil)
	panicked := false
	for _, m := range messages {
		if m.TestName == "IsFreeOfSecrets" && m.Skipped {
			panicked = true
		}
	}
	if !panicked {
		t.Errorf("the recovered panic must be acknowledged, got %v", messages)
	}
	assertNoSpool(t, r.tmp)
}

// TestSessionLifetimeRemovedWhileLive pins RemoveScanTempDirs during a run:
// the directory goes at once, the run ends without an error message or a
// warning, and the second secrets rule writes nothing and runs no scanner.
func TestSessionLifetimeRemovedWhileLive(t *testing.T) {
	t.Cleanup(checks.UndoRemoveScanTempDirsForTest)
	runs := 0
	var r lifetimeRun
	r = newLifetimeRun(t, 2, func(context.Context, string) {
		runs++
		checks.RemoveScanTempDirs()
		assertNoSpool(t, r.tmp)
	})
	res := checks.Run(context.Background(), &model.Logger{}, r.plan, r.files, nil, nil)
	messages, diagnostics := res.Messages, res.Diagnostics
	if runs != 1 {
		t.Errorf("no scanner may run after the removal, got %d runs", runs)
	}
	for _, m := range messages {
		if strings.Contains(m.Content, "Secrets scan") {
			t.Errorf("unexpected message after the removal: %+v", m)
		}
	}
	for _, d := range diagnostics {
		if strings.Contains(d.Message, "IsFreeOfSecrets") {
			t.Errorf("unexpected warning after the removal: %+v", d)
		}
	}
	assertNoSpool(t, r.tmp)
}

// TestSessionLifetimeBeginAfterRemove pins a run that begins after
// RemoveScanTempDirs, as one may while the process exits: it creates no
// directory at any point, runs no scanner and reports nothing about it.
func TestSessionLifetimeBeginAfterRemove(t *testing.T) {
	runs := 0
	r := newLifetimeRun(t, 1, func(context.Context, string) { runs++ })
	checks.RemoveScanTempDirs()
	t.Cleanup(checks.UndoRemoveScanTempDirsForTest)
	seen := false
	messages := r.run(context.Background(), func(p model.Progress) {
		if p.Phase == model.PhaseFinalizing {
			seen = true
			assertNoSpool(t, r.tmp)
		}
	})
	if !seen {
		t.Fatal("no finalizing report")
	}
	if runs != 0 {
		t.Errorf("no scanner may run after the removal, got %d runs", runs)
	}
	for _, m := range messages {
		if strings.Contains(m.Content, "Secrets scan") {
			t.Errorf("unexpected message after the removal: %+v", m)
		}
	}
	assertNoSpool(t, r.tmp)
}

// TestSessionSecretsOffCreatesNothing pins that with no secrets rule a run
// creates no directory at any point.
func TestSessionSecretsOffCreatesNothing(t *testing.T) {
	r := newLifetimeRun(t, 0, nil)
	sess := r.plan.Begin(nil)
	assertNoSpool(t, r.tmp)
	sess.End()

	seen := false
	r.run(context.Background(), func(p model.Progress) {
		if p.Phase == model.PhaseFinalizing {
			seen = true
			assertNoSpool(t, r.tmp)
		}
	})
	if !seen {
		t.Fatal("no finalizing report")
	}
	assertNoSpool(t, r.tmp)
}

// countedRun runs secretsRules secrets rules and the anchored checks over one
// docx and one zip, and returns the run's counters: the extractions of
// top-level containers and the archive walks of all its checks.
func countedRun(t *testing.T, secretsRules int) (extractions, walks int64) {
	t.Helper()
	r := newLifetimeRun(t, secretsRules, nil)
	docx := filepath.Join(t.TempDir(), "notes.docx")
	testkit.WriteZip(t, docx, testkit.Member{"word/document.xml", `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>token = abc</w:t></w:r></w:p></w:body></w:document>`})
	r.files = []model.File{model.ToFile(docx, "", -1, ""), r.files[1]}
	var sess *checks.Session
	checks.OnBeginForTest(r.plan, func(s *checks.Session) { sess = s })
	r.run(context.Background(), nil)
	if sess == nil {
		t.Fatal("the run began no session")
	}
	return sess.CountsForTest()
}

// TestSessionCountsExtractions pins what the counters count: the keyword
// check extracts the docx and walks the zip once, for both secrets rules.
func TestSessionCountsExtractions(t *testing.T) {
	if e, w := countedRun(t, 2); e != 1 || w != 1 {
		t.Errorf("want 1 extraction and 1 walk, got %d and %d", e, w)
	}
}
