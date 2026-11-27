package checks_test

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/pkg/checks"
	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/structs"
	"github.com/eawag-rdm/pc/pkg/utils"
)

// The lifetime tests run whole analyses through utils.ApplyAllChecks with the
// in-process fake scanner and $TMPDIR in the test's own directory, and assert
// that no pc-secrets-* directory is left behind, whatever ended the run.

// lifetimeRun is one analysis set up for a lifetime test.
type lifetimeRun struct {
	tmp   string // $TMPDIR for the run
	cfg   config.Config
	plan  *checks.Plan
	files []structs.File
}

// newLifetimeRun compiles secretsRules (none: the secrets check off) with the
// fake scanner, whose runs call onScan, over a plain file and a zip whose
// member the secrets scan copies to its temp directory.
func newLifetimeRun(t *testing.T, secretsRules int, onScan func(ctx context.Context, paths []string)) lifetimeRun {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	data := t.TempDir()
	plain := filepath.Join(data, "plain.txt")
	if err := os.WriteFile(plain, []byte("token = abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(data, "data.zip")
	writeZip(t, archive, "inner.txt", "token = abc\n")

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
			MaxTotalArchiveMemory:  1 << 24,
			MaxContentScanFileSize: 1 << 24,
		},
		Rules: rules,
	}
	plan, err := checks.Compile(&cfg, checks.SecretsRegistryForTest(onScan))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	files := []structs.File{
		structs.ToFile(plain, "", -1, ""),
		structs.ToFile(archive, "", -1, ""),
	}
	return lifetimeRun{tmp: tmp, cfg: cfg, plan: plan, files: files}
}

func (r lifetimeRun) run(ctx context.Context, progress utils.ProgressCallback) []structs.Message {
	messages, _, _ := utils.ApplyAllChecks(ctx, r.cfg, r.plan, r.files, progress)
	return messages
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

// copiesIn counts the files in the one pc-secrets-* directory under tmp, or
// returns -1 when there is not exactly one.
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
	return len(entries)
}

func writeZip(t *testing.T, path, member, content string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create(member)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// secretFindings counts the secrets scan's findings among messages.
func secretFindings(messages []structs.Message) int {
	n := 0
	for _, m := range messages {
		if strings.HasPrefix(m.Content, "Possible secret(s) detected") {
			n++
		}
	}
	return n
}

// TestSessionLifetimeNormalRun pins the normal end: the scanner sees the
// member's copy in the run's one directory, and the directory is gone when
// ApplyAllChecks returns. Two secrets rules share that one directory, and the
// one copy the keyword check's walk wrote.
func TestSessionLifetimeNormalRun(t *testing.T) {
	var copies []int
	var r lifetimeRun
	r = newLifetimeRun(t, 2, func(context.Context, []string) {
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
	r = newLifetimeRun(t, 1, func(context.Context, []string) {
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
// escapes ApplyAllChecks - a phase's opening report is not guarded - after the
// secrets scan has written its copies.
func TestSessionLifetimeProgressPanic(t *testing.T) {
	scanned := false
	r := newLifetimeRun(t, 1, func(context.Context, []string) { scanned = true })
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the progress panic must escape ApplyAllChecks")
			}
		}()
		r.run(context.Background(), func(p structs.Progress) {
			if p.Phase == structs.PhaseFinalizing {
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
	r := newLifetimeRun(t, 1, func(context.Context, []string) { panic("scanner") })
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
	output.GlobalLogger.SetJSONMode(true)
	output.GlobalLogger.ClearMessages()
	defer func() {
		output.GlobalLogger.ClearMessages()
		output.GlobalLogger.SetJSONMode(false)
	}()
	t.Cleanup(checks.UndoRemoveScanTempDirsForTest)
	runs := 0
	var r lifetimeRun
	r = newLifetimeRun(t, 2, func(context.Context, []string) {
		runs++
		checks.RemoveScanTempDirs()
		assertNoSpool(t, r.tmp)
	})
	messages := r.run(context.Background(), nil)
	if runs != 1 {
		t.Errorf("no scanner may run after the removal, got %d runs", runs)
	}
	for _, m := range messages {
		if strings.Contains(m.Content, "Secrets scan") {
			t.Errorf("unexpected message after the removal: %+v", m)
		}
	}
	for _, d := range output.GlobalLogger.GetMessages() {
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
	r := newLifetimeRun(t, 1, func(context.Context, []string) { runs++ })
	checks.RemoveScanTempDirs()
	t.Cleanup(checks.UndoRemoveScanTempDirsForTest)
	seen := false
	messages := r.run(context.Background(), func(p structs.Progress) {
		if p.Phase == structs.PhaseFinalizing {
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
// creates no directory at any point, and the session serves the plan's own
// entries.
func TestSessionSecretsOffCreatesNothing(t *testing.T) {
	r := newLifetimeRun(t, 0, nil)
	sess := r.plan.Begin()
	for sc := checks.Scope(0); sc < checks.NumScopes; sc++ {
		got, want := sess.Scope(sc), r.plan.Scope(sc)
		if len(got) != len(want) || (len(got) > 0 && &got[0] != &want[0]) {
			t.Errorf("scope %v: the session must serve the plan's own entries", sc)
		}
	}
	assertNoSpool(t, r.tmp)
	sess.End()

	seen := false
	r.run(context.Background(), func(p structs.Progress) {
		if p.Phase == structs.PhaseFinalizing {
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
	writeZip(t, docx, "word/document.xml", `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>token = abc</w:t></w:r></w:p></w:body></w:document>`)
	r.files = []structs.File{structs.ToFile(docx, "", -1, ""), r.files[1]}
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
