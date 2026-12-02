package checks

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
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

// secretLines is a goScanner report: one finding for each line of the file
// at p that holds "SECRET".
func secretLines(p string) []secretFinding {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var out []secretFinding
	for i, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "SECRET") {
			out = append(out, secretFinding{Path: p, Rule: "fake", Line: i + 1})
		}
	}
	return out
}

// spoolUsage is the bytes of the copies in the spool's directory and the
// number of scan folders in it.
func spoolUsage(dir string) (used int64, folders int) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.IsDir() {
			folders++
			continue
		}
		if fi, err := e.Info(); err == nil {
			used += fi.Size()
		}
	}
	return used, folders
}

// batchFiles writes the package of the batch tests: plain files scanned where
// they are, a docx whose text is copied, a zip and a tar.gz of small members,
// every third with a secret. No copy is over 200 bytes.
func batchFiles(t *testing.T) []model.File {
	t.Helper()
	dir := t.TempDir()
	var files []model.File
	write := func(name string, data []byte) {
		p := filepath.Join(dir, name)
		testkit.WriteFile(t, p, data)
		files = append(files, model.ToFile(p, "", -1, ""))
	}
	member := func(i int) string {
		body := fmt.Sprintf("line one of %d\n", i)
		if i%3 == 0 {
			body += fmt.Sprintf("key = SECRET%d\nagain SECRET\n", i)
		}
		return body + strings.Repeat("x", 40) + "\n"
	}
	var zipped, tarred []testkit.Member
	for i := range 30 {
		zipped = append(zipped, testkit.Member{fmt.Sprintf("dir/m%02d.txt", i), member(i)})
	}
	for i := range 10 {
		tarred = append(tarred, testkit.Member{fmt.Sprintf("t%02d.txt", i), member(i)})
	}
	write("a.txt", []byte("key = SECRETa\n"))
	write("b.txt", []byte("nothing here\n"))
	write("notes.docx", testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("token SECRET in a doc")}))
	write("data.zip", testkit.Zip(t, zipped...))
	write("tree.tar.gz", testkit.TarGz(t, tarred...))
	write("c.txt", []byte("one\nSECRET two\n"))
	return files
}

// batchConfig is the keyword check, when keywords, beside the given secrets
// rules, each run by the scanner named like the rule.
func batchConfig(keywords bool, secrets ...config.RuleSpec) config.Config {
	cfg := keywordConfig([]string{"token"})
	cfg.Rules[0].Enabled = keywords
	for _, r := range secrets {
		r.Check, r.Enabled = "IsFreeOfSecrets", true
		params := map[string]interface{}{"binary": r.Name}
		for _, p := range r.Params {
			for k, v := range p {
				params[k] = v
			}
		}
		r.Params = []map[string]interface{}{params}
		cfg.Rules = append(cfg.Rules, r)
	}
	cfg.Rules = testkit.WithAnchors(cfg.Rules, AnchoredChecks())
	return cfg
}

// batchScanners is a fake whose rules each get a scanner of their own.
func batchScanners(hook func(ctx context.Context, run int) error) *goScanner {
	return &goScanner{report: secretLines, perRule: true, hook: hook}
}

// batchRun is one analysis: the secrets messages rendered in order, the
// run's session and its diagnostics.
type batchRun struct {
	secrets  []string
	keywords []model.Message
	sess     *Session
	diags    []model.Diagnostic
}

// renderSecret is one secrets message as a comparable line.
func renderSecret(m model.Message) string {
	src := "repository"
	if f, ok := m.Source.(model.File); ok {
		src = f.ArchiveName + ">" + f.Name
	}
	return fmt.Sprintf("%s | %s | skipped=%v transient=%v rules=%v", m.Content, src, m.Kind != model.Finding, m.Transient, m.Rules)
}

// runBatched runs cfg over files with the secrets scan's temporary space set
// to budget (0: the default), the rules' scanners built by fake.
func runBatched(t *testing.T, ctx context.Context, cfg config.Config, files []model.File, budget int64, fake *goScanner) batchRun {
	t.Helper()
	t.Setenv("TMPDIR", t.TempDir())
	plan, err := Compile(&cfg, fakeSecretsRegistry(fake))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	var run batchRun
	plan.onBegin = func(s *Session) {
		if budget > 0 {
			s.spool.budget = budget
		}
		run.sess = s
		for _, r := range fake.rules {
			r.spool = s.spool
		}
	}
	msgs, diags, _ := applyAllChecks(ctx, &model.Logger{}, plan, files, nil)
	run.diags = diags
	for _, m := range msgs {
		switch m.TestName {
		case "IsFreeOfSecrets":
			run.secrets = append(run.secrets, renderSecret(m))
		case "IsFreeOfKeywords":
			run.keywords = append(run.keywords, m)
		}
	}
	return run
}

// Two secrets rules that read different files: one the top-level files but
// b.txt, and the tar.gz members; two the zip members alone. A selector is
// also the rule's member filter, so they exclude rather than include.
var (
	ruleOne = config.RuleSpec{Name: "one", Exclude: []string{`^b\.txt$`, `\.zip$`}}
	ruleTwo = config.RuleSpec{Name: "two", Exclude: []string{`^[abc]\.txt$`, `\.docx$`, `\.tar\.gz$`}}
)

// TestSecretBatchesFindSameAsOneBatch pins that the split into batches changes
// nothing the secrets check reports, for every temp space size, with and without
// the keyword check sharing its extraction, and with one or two rules.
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
			for _, budget := range []int64{200, 250, 600, 2000, 1 << 20} {
				for range 3 {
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
			}
		})
	}
}

// TestSecretBatchesRulesSeeOwnFiles pins that a batch hands each rule's
// scanner only the copies that rule reads, and that the files scanned where
// they are go to each rule's last batch alone.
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

// TestSecretBatchDoneRuleScansNoMore pins that a rule whose last batch has
// run is not scanned again: a copy still kept for a later rule goes to that
// rule's batches alone.
func TestSecretBatchDoneRuleScansNoMore(t *testing.T) {
	// The selectors keep the archives out of the shared walk. one reads no
	// archive and writes no copy: the docx text both read stays in the spool
	// through one's last batch, and two flushes it walking the archives itself.
	cfg := batchConfig(true, config.RuleSpec{Name: "one", Exclude: []string{`\.zip$`, `\.gz$`}}, config.RuleSpec{Name: "two", Exclude: []string{`^b\.txt$`}})
	fake := batchScanners(nil)
	runBatched(t, context.Background(), cfg, batchFiles(t), 300, fake)
	one, two := fake.rules["one"], fake.rules["two"]
	if last := one.names[len(one.names)-1]; !slices.Contains(last, "a.txt") {
		t.Errorf("rule one was scanned after its last batch: its runs %q", one.names)
	}
	if !slices.ContainsFunc(two.names[:len(two.names)-1], func(names []string) bool { return slices.Contains(names, "notes.docx.txt") }) {
		t.Errorf("the docx text kept for rule two must go to one of its earlier batches: %q", two.names)
	}
}

// runAlone runs a secrets rule alone over files, below the registry, in a
// run whose spool keeps budget bytes; fake scans, with secretLines unless it
// reports otherwise. It returns the messages and the run's diagnostics.
func runAlone(t *testing.T, ctx context.Context, files []model.File, budget int64, timeoutSeconds int, fake *goScanner) ([]model.Message, []model.Diagnostic) {
	t.Helper()
	if fake.report == nil {
		fake.report = secretLines
	}
	logger := &model.Logger{}
	sess := testRun(t, nil)
	sess.logger = logger
	sess.spool = newSpool(budget, sess.flushBatch)
	in := scanInput{run: sess, logger: logger}
	msgs := runScan(ctx, &in, model.Repository{Files: files}, &secretAttrs{timeoutSeconds: timeoutSeconds, scanner: fake}, smallLimits, nil)
	return msgs, logger.Drain()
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
	return model.ToFile(p, "", -1, "")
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

// TestSecretBatchFailureLosesOnlyItsFiles pins a scanner failure in one
// batch: the files of that batch are reported as not scanned, Transient, and
// the batches after it still run and report their findings.
func TestSecretBatchFailureLosesOnlyItsFiles(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	archives := []model.File{zipOf(t, 4, 50), zipOf(t, 4, 50), zipOf(t, 4, 50)}
	plain := model.ToFile(testkit.WriteFile(t, filepath.Join(t.TempDir(), "p.txt"), []byte("SECRET\n")), "", -1, "")
	fake := &goScanner{hook: failRun(1)}
	// 200 bytes: one archive's four members per batch.
	msgs, _ := runAlone(t, context.Background(), append(archives, plain), 200, 60, fake)
	if fake.runs != 3 {
		t.Fatalf("want 3 scanner runs (two batches, then the last), got %d", fake.runs)
	}
	if found := secretsFound(msgs); found != 9 { // the first and third archive, and p.txt
		t.Errorf("want 9 findings, got %d: %v", found, msgs)
	}
	want := "Secrets scan skipped for 1 file: the scanner failed."
	if last := msgs[len(msgs)-1]; last.Content != want || !last.Transient {
		t.Errorf("want %q, Transient, last; got %v", want, msgs)
	}
	for _, m := range msgs {
		if f, ok := m.Source.(model.File); ok && f.Path == archives[1].Path {
			t.Errorf("the failed batch's archive must report nothing, got %v", m)
		}
	}
}

// TestSecretBatchLastBatchFailure pins a failure of the last batch after
// earlier batches ran: their findings stand, and only the last batch's files
// are counted; with no earlier batch the one note of today stays.
func TestSecretBatchLastBatchFailure(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	archive := zipOf(t, 6, 50) // the member count limit is 7
	msgs, _ := runAlone(t, context.Background(), []model.File{archive}, 200, 60, &goScanner{hook: failRun(1)})
	if found := secretsFound(msgs); found != 4 {
		t.Errorf("want the first batch's 4 findings, got %v", msgs)
	}
	if want := "Secrets scan skipped for 1 file: the scanner failed."; msgs[len(msgs)-1].Content != want {
		t.Errorf("want %q last, got %v", want, msgs)
	}
	msgs, _ = runAlone(t, context.Background(), []model.File{archive}, 0, 60, &goScanner{hook: failRun(0)})
	if len(msgs) != 1 || msgs[0].Content != "Secrets scan skipped: the scanner failed." || !msgs[0].Transient {
		t.Errorf("one batch: want only %q, got %v", "Secrets scan skipped: the scanner failed.", msgs)
	}
}

// TestSecretBatchTimeoutIsTotal pins timeoutSeconds as the time of all the rule's
// batches together: a batch that runs out is reported, and the later ones do not run.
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
		msgs, diags := runAlone(t, context.Background(), archives, 100, 1, fake)
		spent := 0
		for _, d := range diags {
			if strings.Contains(d.Message, errTimeSpent.Error()) {
				spent++
			}
		}
		if spent != 1 {
			t.Errorf("want the spent time limit logged once, for two batches; logged %d times", spent)
		}
		if fake.runs != 3 {
			t.Errorf("want 3 scanner runs, the rest after the time ran out not run; got %d", fake.runs)
		}
		if found := secretsFound(msgs); found != 4 {
			t.Errorf("want the first two batches' 4 findings, got %v", msgs)
		}
		want := "Secrets scan skipped for 3 files: the scanner took longer than timeoutSeconds (1 s)."
		if last := msgs[len(msgs)-1]; last.Content != want || !last.Transient {
			t.Errorf("want %q last, Transient; got %v", want, msgs)
		}

		// One batch that runs out of time: nothing was scanned.
		fake = &goScanner{hook: func(ctx context.Context, _ int) error { <-ctx.Done(); return ctx.Err() }}
		msgs, _ = runAlone(t, context.Background(), archives[:1], 100, 2, fake)
		want = "Secrets scan skipped: the scanner took longer than timeoutSeconds (2 s)."
		if len(msgs) != 1 || msgs[0].Content != want || !msgs[0].Transient {
			t.Errorf("one batch: want only %q, Transient; got %v", want, msgs)
		}
	})
}

// TestSecretBatchFileCountedOnce pins that a file the batches left unscanned
// for several causes is counted once, for the first of: a failed scan, a
// lost copy, a spent time limit.
func TestSecretBatchFileCountedOnce(t *testing.T) {
	t.Run("failed, then timed out", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			t.Setenv("TMPDIR", t.TempDir())
			// Two members per batch: the first batch fails, the second runs
			// out of time, the last finds the time spent.
			fake := &goScanner{hook: func(ctx context.Context, run int) error {
				if run == 0 {
					return errors.New("scanner crashed")
				}
				<-ctx.Done()
				return ctx.Err()
			}}
			msgs, _ := runAlone(t, context.Background(), []model.File{zipOf(t, 6, 50)}, 100, 1, fake)
			want := "Secrets scan skipped for 1 file: the scanner failed."
			if len(msgs) != 1 || msgs[0].Content != want {
				t.Errorf("want only %q, got %v", want, msgs)
			}
		})
	})
	t.Run("failed, then lost", func(t *testing.T) {
		t.Setenv("TMPDIR", t.TempDir())
		// The first batch fails; its copies cannot be deleted, which stops
		// the spool: the rest of the archive is lost.
		removeCopy = func(string) error { return fs.ErrPermission }
		t.Cleanup(func() { removeCopy = os.Remove })
		msgs, _ := runAlone(t, context.Background(), []model.File{zipOf(t, 6, 50)}, 100, 60, &goScanner{hook: failRun(0)})
		want := "Secrets scan skipped for 1 file: the scanner failed."
		if len(msgs) != 1 || msgs[0].Content != want {
			t.Errorf("want only %q, got %v", want, msgs)
		}
	})
	t.Run("timed out, then lost", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			t.Setenv("TMPDIR", t.TempDir())
			removeCopy = func(string) error { return fs.ErrPermission }
			t.Cleanup(func() { removeCopy = os.Remove })
			fake := &goScanner{hook: func(ctx context.Context, _ int) error {
				<-ctx.Done()
				return ctx.Err()
			}}
			msgs, _ := runAlone(t, context.Background(), []model.File{zipOf(t, 6, 50)}, 100, 1, fake)
			want := "Secrets scan skipped for 1 file: a temporary copy could not be written (retry later)."
			if len(msgs) != 1 || msgs[0].Content != want {
				t.Errorf("want only %q, got %v", want, msgs)
			}
		})
	})
}

// TestSecretBatchCancelledMidFlush pins a run cancelled while a flush scans:
// the scan ends, the writers waiting for the flush go on, and the run returns
// without a deadlock and without a failure logged.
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
		if used, _ := spoolUsage(run.sess.spool.dir); used != 0 {
			t.Errorf("the run left %d bytes of copies", used)
		}
		for _, d := range run.diags {
			if strings.Contains(d.Message, "IsFreeOfSecrets") {
				t.Errorf("a cancelled scan logged %q", d.Message)
			}
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the run did not return: deadlock")
	}
}

// TestSecretBatchRecordOfAnotherRule pins that a rule never takes over a record staged
// for the other rules only: the rule scans the file itself, as no batch did for it.
func TestSecretBatchRecordOfAnotherRule(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	small := testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("SECRET token")})
	filler := make([]string, 400)
	for i := range filler {
		filler[i] = fmt.Sprintf("%x", i*7919)
	}
	big := testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("SECRET token", strings.Join(filler, " "))})
	p := filepath.Join(dir, "notes.docx")
	testkit.WriteFile(t, p, big)
	file := model.ToFile(p, "", -1, "")
	limitB := int64(len(small)) + 1
	if int64(len(big)) <= limitB {
		t.Fatalf("the big docx (%d bytes) must be over rule B's limit (%d)", len(big), limitB)
	}
	cfg := batchConfig(true, config.RuleSpec{Name: "A"}, config.RuleSpec{Name: "B", Params: []map[string]interface{}{{"maxFileSize": limitB}}})
	fake := batchScanners(nil)
	plan, err := Compile(&cfg, fakeSecretsRegistry(fake))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	sess := plan.Begin(nil)
	t.Cleanup(sess.End)
	kw := planEntry(t, sess, "IsFreeOfKeywords", ScopeFile)
	kw.Def.RunFile(context.Background(), file, ScopeFile, kw.Batch, kw.Rules)
	// A batch scans the copy - for A, whose gate admitted the file.
	sess.spool.mu.Lock()
	sess.spool.flushBatch(context.Background())
	sess.spool.mu.Unlock()
	testkit.WriteFile(t, p, small)
	sec := planEntry(t, sess, "IsFreeOfSecrets", ScopeRepository)
	msgs := sec.Def.RunRepository(context.Background(), model.Repository{Files: []model.File{file}}, sec.Batch, sec.Rules)
	var rules []string
	for _, m := range msgs {
		if strings.HasPrefix(m.Content, "Possible secret") {
			rules = append(rules, m.Rules...)
		}
	}
	if !slices.Equal(rules, []string{"A", "B"}) {
		t.Errorf("want the finding from both rules, got %v", msgs)
	}
}

// TestSpoolBatchesConcurrentWriters pins the spool's batches under many writers: no
// batch passes the budget, no two flushes overlap, and a copy over it is refused.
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
	if _, err := s.write(context.Background(), "big", [][]byte{make([]byte, budget+1)}, nil); !errors.Is(err, errCopyTooLarge) {
		t.Errorf("a copy over the budget: want errCopyTooLarge, got %v", err)
	}
	if s.failed() {
		t.Error("a copy too large must not stop the spool")
	}
}

// TestSecretBatchStaleCopiesNotReported pins that a batch's findings on
// copies the rule does not read - those of a keyword walk that panicked,
// which the rule walks again - are not reported.
func TestSecretBatchStaleCopiesNotReported(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	archive := model.ToFile(testkit.WriteZip(t, filepath.Join(t.TempDir(), "data.zip"),
		testkit.Member{"a.txt", "SECRET abc\n"}, testkit.Member{"b.txt", "SECRET abc\n"},
		testkit.Member{"c.txt", "SECRET abc\n"}, testkit.Member{"d.txt", "SECRET abc\n"}), "", -1, "")
	fake := batchScanners(nil)
	cfg := batchConfig(true, config.RuleSpec{Name: "one"})
	plan, err := Compile(&cfg, fakeSecretsRegistry(fake))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	sess := plan.Begin(nil)
	t.Cleanup(sess.End)
	sess.spool.budget = 30 // two copies
	members := 0
	sess.stage.onMember = func() {
		if members++; members == 3 {
			panic("walk")
		}
	}
	kw := planEntry(t, sess, "IsFreeOfKeywords", ScopeArchiveMember)
	func() {
		defer func() { _ = recover() }()
		kw.Def.RunFile(context.Background(), archive, ScopeArchiveMember, kw.Batch, kw.Rules)
	}()
	sess.stage.onMember = nil
	sec := planEntry(t, sess, "IsFreeOfSecrets", ScopeRepository)
	msgs := sec.Def.RunRepository(context.Background(), model.Repository{Files: []model.File{archive}}, sec.Batch, sec.Rules)
	if secretsFound(msgs) != 4 || len(msgs) != 4 {
		t.Errorf("want the 4 members' findings once each, got %v", msgs)
	}
	if runs := fake.rules["one"].runs; runs < 3 {
		t.Errorf("want the stale copies flushed in a batch of their own, got %d runs", runs)
	}
}

// TestSecretBatchesRealBinary pins, with the real scanner, that a run in many
// small batches reports what a run in one batch reports: tokens in archive
// members, in a docx's text and in a plain file, each on its own File.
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
		model.ToFile(testkit.WriteZip(t, filepath.Join(dir, "data.zip"), members...), "", -1, ""),
		model.ToFile(testkit.WriteZip(t, filepath.Join(dir, "notes.docx"), testkit.Member{"word/document.xml", docxXML("github_token = " + token)}), "", -1, ""),
		model.ToFile(testkit.WriteFile(t, filepath.Join(dir, "plain.txt"), []byte("github_token = \""+token+"\"\n")), "", -1, ""),
	}
	cfg := keywordsAndSecrets(0)
	cfg.Rules = testkit.WithAnchors(cfg.Rules, AnchoredChecks())
	run := func(budget int64) (msgs []string, flushes int) {
		t.Setenv("TMPDIR", t.TempDir())
		plan, err := Compile(&cfg, NewRegistry())
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		plan.onBegin = func(s *Session) {
			if budget > 0 {
				s.spool.budget = budget
			}
			flush := s.spool.flush
			s.spool.flush = func(ctx context.Context, copies []spoolCopy) {
				flushes++
				flush(ctx, copies)
			}
		}
		all, _, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, files, nil)
		for _, m := range all {
			if strings.Contains(m.Content, tail) {
				t.Errorf("secret value leaked into message: %s", m.Content)
			}
			if m.TestName == "IsFreeOfSecrets" {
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
