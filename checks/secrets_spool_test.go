package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// Two secrets rules that read different files: one the top-level files but
// b.txt, and the tar.gz members; two the zip members alone. A selector is
// also the rule's member filter, so they exclude rather than include.
var (
	ruleOne = config.RuleSpec{Name: "one", Exclude: []string{`^b\.txt$`, `\.zip$`}}
	ruleTwo = config.RuleSpec{Name: "two", Exclude: []string{`^[abc]\.txt$`, `\.docx$`, `\.tar\.gz$`}}
)

func TestSecretBatchesFindSameAsOneBatch(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: runs without -short (merge gate, CI)")
	}
	files := batchFiles(t)
	configs := map[string]config.Config{
		"secrets alone":    batchConfig(false, config.RuleSpec{Name: "one"}),
		"with keywords":    batchConfig(true, config.RuleSpec{Name: "one"}),
		"two rules":        batchConfig(true, config.RuleSpec{Name: "one"}, config.RuleSpec{Name: "two"}),
		"two selectors":    batchConfig(true, ruleOne, ruleTwo),
		"two rules, alone": batchConfig(false, ruleOne, ruleTwo),
	}
	for name, cfg := range configs {
		t.Run(name, func(t *testing.T) {
			whole := runBatched(t, context.Background(), cfg, files, 0, batchScanners(nil))
			if len(whole.secrets) < 10 {
				t.Fatalf("the fixture must find secrets, got %q", whole.secrets)
			}
			for _, budget := range []int64{200, 600, 1 << 20} {
				fake := batchScanners(nil)
				got := runBatched(t, context.Background(), cfg, files, budget, fake)
				if !slices.Equal(got.secrets, whole.secrets) {
					t.Fatalf("budget %d: messages differ from one batch:\ngot:  %q\nwant: %q", budget, got.secrets, whole.secrets)
				}
				runs := 0
				for _, r := range fake.rules {
					runs += r.runs
					for i, used := range r.peaks {
						if used > budget {
							t.Errorf("budget %d: run %d saw %d bytes of copies kept", budget, i, used)
						}
					}
					for i, n := range r.folders {
						if n != 1 {
							t.Errorf("budget %d: run %d saw %d scan folders, want its own only", budget, i, n)
						}
					}
				}
				if budget < 1000 && runs <= len(fake.rules) {
					t.Errorf("budget %d: want several batches, got %d scanner runs for %d rules", budget, runs, len(fake.rules))
				}
			}
		})
	}
}

func TestSecretBatchesRulesSeeOwnFiles(t *testing.T) {
	fake := batchScanners(nil)
	runBatched(t, context.Background(), batchConfig(true, ruleOne, ruleTwo), batchFiles(t), 300, fake)
	one, two := fake.rules["one"], fake.rules["two"]
	if one.runs < 2 || two.runs < 2 {
		t.Fatalf("want several batches per rule, got %d and %d runs", one.runs, two.runs)
	}
	for i, names := range one.names {
		for _, n := range names {
			if strings.HasPrefix(n, "m") || n == "b.txt" {
				t.Errorf("rule one, run %d read %q", i, n)
			}
			if inPlace := n == "a.txt" || n == "c.txt"; inPlace && i != len(one.names)-1 {
				t.Errorf("rule one, run %d of %d read %q, a file scanned where it is", i, len(one.names), n)
			}
		}
	}
	if last := one.names[len(one.names)-1]; !slices.Contains(last, "a.txt") || !slices.Contains(last, "c.txt") {
		t.Errorf("rule one's last batch must read the files scanned where they are, read %q", last)
	}
	var members []string
	for _, names := range two.names {
		for _, n := range names {
			if !strings.HasPrefix(n, "m") {
				t.Errorf("rule two read %q, not a zip member", n)
			}
			members = append(members, n)
		}
	}
	if len(members) != 30 {
		t.Errorf("rule two must read each of the 30 zip members once, read %d: %q", len(members), members)
	}
}

// runAlone runs a secrets rule alone over files, below the registry, in a
// run whose spool keeps budget bytes; fake scans, with secretLines unless it
// reports otherwise. It returns the messages and the run's diagnostics.
func runAlone(t *testing.T, ctx context.Context, files []model.File, budget int64, timeoutSeconds int, fake *goScanner) []model.Message {
	t.Helper()
	if fake.report == nil {
		fake.report = secretLines
	}
	run := testRun(t, nil)
	run.spool = newSpool(budget, run.flushBatch)
	in := scanInput{run: run}
	return runScan(ctx, &in, model.Repository{Files: files}, &secretAttrs{timeoutSeconds: timeoutSeconds, scanner: fake}, smallLimits, nil)
}

// zipOf writes a zip of n members of size bytes each, every one with a
// secret on its first line.
func zipOf(t *testing.T, n, size int) model.File {
	t.Helper()
	var members []testkit.Member
	for i := range n {
		body := fmt.Sprintf("SECRET %02d\n", i)
		members = append(members, testkit.Member{fmt.Sprintf("m%02d.txt", i), body + strings.Repeat("x", size-len(body))})
	}
	p := testkit.WriteZip(t, filepath.Join(t.TempDir(), "data.zip"), members...)
	return model.NewFile(p, "", -1, "")
}

// failRun fails the scanner's run number n.
func failRun(n int) func(context.Context, int) error {
	return func(_ context.Context, run int) error {
		if run == n {
			return errors.New("scanner crashed")
		}
		return nil
	}
}

func TestSecretBatchFailureLosesOnlyItsFiles(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	archives := []model.File{zipOf(t, 4, 50), zipOf(t, 4, 50), zipOf(t, 4, 50)}
	plain := model.NewFile(testkit.WriteFile(t, filepath.Join(t.TempDir(), "p.txt"), []byte("SECRET\n")), "", -1, "")
	fake := &goScanner{hook: failRun(1)}
	// 200 bytes: one archive's four members per batch.
	msgs := runAlone(t, context.Background(), append(archives, plain), 200, 60, fake)
	if fake.runs != 3 {
		t.Fatalf("want 3 scanner runs (two batches, then the last), got %d", fake.runs)
	}
	if found := secretsFound(msgs); found != 9 { // the first and third archive, and p.txt
		t.Errorf("want 9 findings, got %d: %v", found, msgs)
	}
	want := "Secrets scan failed for 1 file: the scanner stopped with an error."
	if last := msgs[len(msgs)-1]; last.Content != want || !last.Transient {
		t.Errorf("want %q, Transient, last; got %v", want, msgs)
	}
	for _, m := range msgs {
		if f, ok := m.Source.(model.File); ok && f.Path == archives[1].Path {
			t.Errorf("the failed batch's archive must report nothing, got %v", m)
		}
	}
}

func TestOneBatchFailureNote(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	archive := zipOf(t, 6, 50)
	msgs := runAlone(t, context.Background(), []model.File{archive}, 1<<20, 60, &goScanner{hook: failRun(0)})
	if len(msgs) != 1 || msgs[0].Content != "Secrets scan failed: the scanner stopped with an error." || !msgs[0].Transient {
		t.Errorf("one batch: want only %q, got %v", "Secrets scan failed: the scanner stopped with an error.", msgs)
	}
}

func TestSecretBatchTimeoutIsTotal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t.Setenv("TMPDIR", t.TempDir())
		var archives []model.File
		for range 5 {
			archives = append(archives, zipOf(t, 2, 50))
		}
		// Each run takes 400ms of the 1s: two finish, the third runs out.
		fake := &goScanner{hook: func(ctx context.Context, _ int) error {
			select {
			case <-time.After(400 * time.Millisecond):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
		msgs := runAlone(t, context.Background(), archives, 100, 1, fake)
		if fake.runs != 3 {
			t.Errorf("want 3 scanner runs, the rest after the time ran out not run; got %d", fake.runs)
		}
		if found := secretsFound(msgs); found != 4 {
			t.Errorf("want the first two batches' 4 findings, got %v", msgs)
		}
		want := "Secrets scan skipped for 3 files: the scanner took longer than timeoutSeconds (1 s)."
		if last := msgs[len(msgs)-1]; last.Content != want || !last.Transient || last.Detail == "" {
			t.Errorf("want %q last, Transient; got %v", want, msgs)
		}

		// One batch that runs out of time: nothing was scanned.
		fake = &goScanner{hook: func(ctx context.Context, _ int) error { <-ctx.Done(); return ctx.Err() }}
		msgs = runAlone(t, context.Background(), archives[:1], 100, 2, fake)
		want = "Secrets scan skipped: the scanner took longer than timeoutSeconds (2 s)."
		if len(msgs) != 1 || msgs[0].Content != want || !msgs[0].Transient {
			t.Errorf("one batch: want only %q, Transient; got %v", want, msgs)
		}
	})
}

func TestSecretBatchFileCountedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t.Setenv("TMPDIR", t.TempDir())
		// Two members per batch: the first batch fails, the second runs out of
		// time, the later ones find the time spent; the second archive is in those.
		fake := &goScanner{hook: func(ctx context.Context, run int) error {
			if run == 0 {
				return errors.New("scanner crashed")
			}
			<-ctx.Done()
			return ctx.Err()
		}}
		msgs := runAlone(t, context.Background(), []model.File{zipOf(t, 6, 50), zipOf(t, 2, 50)}, 100, 1, fake)
		var got []string
		for _, m := range msgs {
			got = append(got, m.Content+" | "+m.Detail)
		}
		want := []string{
			"Secrets scan failed for 1 file: the scanner stopped with an error. | scanner crashed",
			"Secrets scan skipped for 1 file: the scanner took longer than timeoutSeconds (1 s). | context deadline exceeded",
		}
		if !slices.Equal(got, want) {
			t.Errorf("got %q, want each note once, with an error of its own kind: %q", got, want)
		}
	})
}

func TestSecretBatchCancelledMidFlush(t *testing.T) {
	files := batchFiles(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fake := batchScanners(func(ctx context.Context, run int) error {
		if run == 0 {
			cancel()
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
	done := make(chan batchRun)
	go func() { done <- runBatched(t, ctx, batchConfig(true, config.RuleSpec{Name: "one"}), files, 200, fake) }()
	select {
	case run := <-done:
		if used, _ := spoolUsage(run.state.spool.dir); used != 0 {
			t.Errorf("the run left %d bytes of copies", used)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the run did not return: deadlock")
	}
}

func TestSpoolBatchesConcurrentWriters(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	const budget, size = 100, 30
	var mu sync.Mutex
	seen := map[string]int{}
	var s *spool
	var active atomic.Int32
	s = newSpool(budget, func(_ context.Context, copies []spoolCopy) {
		if active.Add(1) > 1 {
			t.Error("two flushes at once")
		}
		defer active.Add(-1)
		if len(copies) == 0 {
			t.Error("a flush of no copy: it should have waited for the writes in flight")
		}
		time.Sleep(time.Millisecond) // writers pile up behind the flush
		var total int64
		for _, c := range copies {
			total += c.size
			data, err := os.ReadFile(c.path)
			if err != nil || len(data) != size {
				t.Errorf("flushed copy %s: %d bytes, %v", c.path, len(data), err)
			}
		}
		if total > budget {
			t.Errorf("a batch of %d bytes, over the budget", total)
		}
		if used, _ := spoolUsage(s.dir); used > budget {
			t.Errorf("the directory keeps %d bytes during a flush", used)
		}
		mu.Lock()
		for _, c := range copies {
			seen[c.path]++
		}
		mu.Unlock()
	})
	defer s.remove()
	var wg sync.WaitGroup
	var written sync.Map
	for w := range 16 {
		wg.Go(func() {
			for i := range 20 {
				p, err := s.write(context.Background(), fmt.Sprintf("w%d-%d", w, i), [][]byte{[]byte(strings.Repeat("z", size))}, nil)
				if err != nil {
					t.Errorf("write: %v", err)
					return
				}
				written.Store(p, true)
			}
		})
	}
	wg.Wait()
	n := 0
	written.Range(func(k, _ any) bool {
		n++
		p := k.(string)
		if seen[p] > 1 || (seen[p] == 0) != s.kept(p) {
			t.Errorf("copy %s flushed %d times, kept %v", p, seen[p], s.kept(p))
		}
		return true
	})
	if n != 320 {
		t.Errorf("want 320 copies written, got %d", n)
	}
	if used, _ := spoolUsage(s.dir); used > budget || used != s.used {
		t.Errorf("the directory keeps %d bytes, the spool counts %d", used, s.used)
	}
	if p, err := s.write(context.Background(), "big", [][]byte{make([]byte, budget+1)}, nil); err != nil || !s.kept(p) {
		t.Errorf("a copy over the whole budget must be written alone: err %v", err)
	}
}

func TestSecretBatchesRealBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: runs without -short (merge gate, CI)")
	}
	testkit.Tool(t, "betterleaks")
	tail := "8vK2mQ7xLpZ4wT9nB6cJ3hF5dS1gY0aE7uWq"
	token := "gh" + "p_" + tail
	dir := t.TempDir()
	var members []testkit.Member
	for i := range 40 {
		body := fmt.Sprintf("line %d\n", i)
		if i%4 == 0 {
			body += "github_token = \"" + token + "\"\n"
		}
		members = append(members, testkit.Member{fmt.Sprintf("conf/m%02d.txt", i), body})
	}
	files := []model.File{
		model.NewFile(testkit.WriteZip(t, filepath.Join(dir, "data.zip"), members...), "", -1, ""),
		model.NewFile(testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), testkit.Member{"word/document.xml", docxXML("github_token = " + token)}), "", -1, ""),
		model.NewFile(testkit.WriteFile(t, filepath.Join(dir, "plain.txt"), []byte("github_token = \""+token+"\"\n")), "", -1, ""),
	}
	cfg := keywordsAndSecrets(0)
	cfg.Rules = testkit.WithAnchors(cfg.Rules)
	run := func(budget int64) (msgs []string, flushes int) {
		t.Setenv("TMPDIR", t.TempDir())
		registry := NewRegistry()
		onSecretsStart(registry, func(state *secretRun) {
			if budget > 0 {
				state.spool.budget = budget
			}
			flush := state.spool.flush
			state.spool.flush = func(ctx context.Context, copies []spoolCopy) {
				flushes++
				flush(ctx, copies)
			}
		})
		plan, err := Compile(&cfg, registry)
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		all, _, _ := runAll(context.Background(), &model.Logger{}, plan, files, nil)
		for _, m := range all {
			if strings.Contains(m.Content, tail) {
				t.Errorf("secret value leaked into message: %s", m.Content)
			}
			if m.Check == "IsFreeOfSecrets" {
				src, _ := m.Source.(model.File)
				msgs = append(msgs, src.ArchiveName+">"+src.Name+": "+m.Content)
			}
		}
		return msgs, flushes
	}
	whole, _ := run(0)
	if len(whole) != 12 {
		t.Fatalf("want 12 findings (10 members, the docx, the plain file), got %q", whole)
	}
	batched, flushes := run(200)
	if flushes < 5 {
		t.Errorf("want many batches, got %d flushes", flushes)
	}
	if !slices.Equal(batched, whole) {
		t.Errorf("batched run differs:\ngot:  %q\nwant: %q", batched, whole)
	}
}

func TestScanFileName(t *testing.T) {
	// The name cap keeps the tail so any sequence prefix plus the name stays within NAME_MAX.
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

// The lifetime tests run whole analyses through Run with the
// in-process fake scanner and $TMPDIR in the test's own directory, and assert
// that no pc-secrets-* directory is left behind, whatever ended the run.

// lifetimeRun is one analysis set up for a lifetime test.
type lifetimeRun struct {
	tmp   string // $TMPDIR for the run
	plan  *Plan
	files []model.File
}

// newLifetimeRun compiles secretsRules (none: the secrets check off) with the fake scanner (runs end with onScan),
// over a plain file and a zip whose member is copied to the temp directory.
func newLifetimeRun(t *testing.T, secretsRules int, onScan func(ctx context.Context, run int) error) lifetimeRun {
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
		// Each its own maxFileSize, all above the files: Compile refuses two rules that bind the same parameters.
		rules = append(rules, config.RuleSpec{
			Name: "secrets-" + string(rune('a'+i)), Check: "IsFreeOfSecrets", Enabled: true,
			Params: []map[string]interface{}{{"maxFileSize": int64(1<<20 + i)}},
		})
	}
	for _, name := range testkit.Anchors {
		rules = append(rules, config.RuleSpec{Name: name, Check: name, Enabled: true})
	}
	cfg := config.Config{
		General: &config.GeneralConfig{
			MaxFileSize:     1 << 20,
			MaxUnpackedSize: 1 << 24,
		},
		Rules: rules,
	}
	fake := &goScanner{report: echoFinding, hook: onScan}
	plan, err := Compile(&cfg, fakeSecretsRegistry(fake.factory))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	files := []model.File{
		model.NewFile(plain, "", -1, ""),
		model.NewFile(archive, "", -1, ""),
	}
	return lifetimeRun{tmp: tmp, plan: plan, files: files}
}

func (r lifetimeRun) run(ctx context.Context, progress ProgressFunc) []model.Message {
	return Run(ctx, &model.Logger{}, r.plan, r.files, nil, nil, progress).Messages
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

func TestTempDirSharedByRulesThenRemoved(t *testing.T) {
	var copies []int
	var r lifetimeRun
	r = newLifetimeRun(t, 2, func(context.Context, int) error {
		copies = append(copies, copiesIn(t, r.tmp))
		return nil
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

func TestTempDirRemovedOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	copies := -1
	var r lifetimeRun
	r = newLifetimeRun(t, 1, func(context.Context, int) error {
		copies = copiesIn(t, r.tmp)
		cancel()
		return nil
	})
	r.run(ctx, nil)
	if copies != 1 {
		t.Fatalf("the fixture must have a copy on disk when it cancels, got %d", copies)
	}
	assertNoSpool(t, r.tmp)
}

func TestTempDirNotMadeWithSecretsOff(t *testing.T) {
	r := newLifetimeRun(t, 0, nil)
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
