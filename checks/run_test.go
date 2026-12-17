package checks

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/metrics"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/checks/metadata"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

func TestRunAll_NoFilesNotice(t *testing.T) {
	for name, progress := range map[string]ProgressFunc{"nil progress": nil, "non-nil progress": func(model.Progress) {}} {
		t.Run(name, func(t *testing.T) {
			plan := compileFakes(t, config.Config{}, fakeRegistry()...)
			var notices []model.Message
			for _, m := range Run(context.Background(), &model.Logger{}, plan, nil, nil, nil, progress).Messages {
				switch {
				case m.Subtype == model.AllChecks:
					notices = append(notices, m)
				case m.Check != "repo":
					t.Errorf("empty set produced %q from check %q - only the notice and the repository checks may report here", m.Content, m.Check)
				}
			}
			if len(notices) != 1 || notices[0].Kind == model.Finding || notices[0].Content == "" {
				t.Fatalf("want exactly one no-files note with a reason, got %v", notices)
			}
			if _, ok := notices[0].Source.(model.Repository); !ok {
				t.Errorf("no-files notice should be repository-scoped, got %T", notices[0].Source)
			}
		})
	}
}

// runList runs listNames, under general and rules, over files.
func runList(t *testing.T, general config.GeneralConfig, files []model.File, rules ...config.RuleSpec) []model.Message {
	t.Helper()
	plan := compileFakes(t, config.Config{General: &general, Rules: rules}, listNames)
	return Run(context.Background(), &model.Logger{}, plan, files, nil, nil, nil).Messages
}

func TestArchiveFileListChecks_WalkCapSkipsArchive(t *testing.T) {
	archive := model.File{Path: buildNamedZip(t, []string{"a.txt", "b.txt", "c.txt"}), Name: "members.zip", DisplayName: "members.zip", IsArchive: true}

	const memberLimit = 2
	msgs := runList(t, config.GeneralConfig{MaxArchiveMemberCount: memberLimit}, []model.File{archive})
	// A zip walk has no byte budget, so the note names the member cap alone, not the content pass's message.
	want := fmt.Sprintf("Member-name checks skipped: more members than maxArchiveMemberCount (%d).", memberLimit)
	if len(msgs) != 1 || msgs[0].Kind == model.Finding || msgs[0].Content != want {
		t.Fatalf("want only the note %q, got %v", want, msgs)
	}
	if src, ok := msgs[0].Source.(model.File); !ok || src.Name != archive.Name {
		t.Errorf("walk-cap message must be attributed to the archive, got %+v", msgs[0].Source)
	}

	// Same archive, limit above the member count: the member names are checked.
	if msgs = runList(t, config.GeneralConfig{MaxArchiveMemberCount: 10}, []model.File{archive}); countFindings(msgs, "names") != 3 {
		t.Fatalf("expected one finding per member, got %v", msgs)
	}

	// Sparse file with the end record after config.ZipDirectoryMax bytes: the file list is over the fixed cap.
	end := make([]byte, 22)
	binary.LittleEndian.PutUint32(end, 0x06054b50)
	binary.LittleEndian.PutUint16(end[10:], 1)
	binary.LittleEndian.PutUint32(end[12:], 46)
	big := testkit.WriteFile(t, filepath.Join(t.TempDir(), "big.zip"), nil)
	f, err := os.OpenFile(big, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteAt(end, config.ZipDirectoryMax+1)
	if cerr := f.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	msgs = runList(t, config.GeneralConfig{}, []model.File{{Path: big, Name: "big.zip", DisplayName: "big.zip", IsArchive: true}})
	if want := "Member-name checks skipped: the zip's file list is larger than 64 MiB (fixed)."; len(msgs) != 1 || msgs[0].Content != want {
		t.Errorf("want only %q, got %v", want, msgs)
	}
}

func TestArchiveFileListChecks_UnpackLimitSkipsTarGz(t *testing.T) {
	// A tar.gz listing that runs out of unpacked data is noted for the unpack limit alone.
	path := filepath.Join(t.TempDir(), "members.tar.gz")
	body := strings.Repeat("A", 4096)
	testkit.WriteTarGz(t, path, testkit.Member{"a.txt", body}, testkit.Member{"b.txt", body}, testkit.Member{"c.txt", body})
	archive := model.File{Path: path, Name: "members.tar.gz", DisplayName: "members.tar.gz", IsArchive: true}

	msgs := runList(t, config.GeneralConfig{MaxUnpackedSize: 8192}, []model.File{archive}) // the third member passes it
	want := "Member-name checks skipped: unpacked data larger than maxUnpackedSize (8 KiB)."
	if len(msgs) != 1 || msgs[0].Content != want {
		t.Fatalf("want the one unpack-limit note\n %q\ngot %v", want, msgs)
	}
}

func TestArchiveFileListSelectionReadsSubjects(t *testing.T) {
	// Nothing else in dispatch extracts the members, so a wrong subject selects nothing.
	archive := model.File{Path: buildNamedZip(t, []string{"data/report.csv", "docs/notes.csv"}), Name: "members.zip", DisplayName: "members.zip", IsArchive: true}
	const selected = "data/report.csv"

	cases := []struct {
		name    string
		subject string
		include string
	}{
		{`a "name" subject reads the member's base name`, "name", `^report`},
		{`a "path" subject reads the whole member path`, "path", `^data/`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := config.RuleSpec{Name: "reports", Check: "names", Enabled: true, Subject: tc.subject, Include: []string{tc.include}}
			msgs := runList(t, config.GeneralConfig{}, []model.File{archive}, rule)
			if len(msgs) != 1 {
				t.Fatalf("expected the one member the gate admits to be checked, got %d: %v", len(msgs), msgs)
			}
			if src, ok := msgs[0].Source.(model.File); !ok || src.Name != selected {
				t.Errorf("the finding is sourced at %+v, want member %q", msgs[0].Source, selected)
			}
		})
	}
}

// buildMetadata returns metadata whose checks all fail, so RunChecks yields a
// known, non-empty message set.
func buildMetadata() *metadata.Package {
	md := &metadata.Package{}
	md.Entity("package", "pkg-one").Field("author", nil, metadata.Required())
	md.Entity("resource", "res-one").Field("description", nil, metadata.Required())
	return md
}

func TestRun_MetadataMessagesFirst(t *testing.T) {
	md := buildMetadata()
	want := metadata.Check(md)
	if len(want) == 0 {
		t.Fatal("fixture metadata produced no messages - it no longer pins the order")
	}
	plan := compileFakes(t, config.Config{}, fakeRegistry()...)
	messages := Run(context.Background(), &model.Logger{}, plan, []model.File{{Name: "a.txt"}}, nil, md, nil).Messages

	if len(messages) <= len(want) {
		t.Fatalf("got %d messages, want more than the %d metadata ones", len(messages), len(want))
	}
	for i, m := range want {
		if messages[i].Content != m.Content || messages[i].Check != m.Check {
			t.Fatalf("message %d: got %q/%q, want the metadata message %q/%q", i, messages[i].Check, messages[i].Content, m.Check, m.Content)
		}
	}
	for i, m := range messages[len(want):] {
		if _, isMeta := m.Source.(*model.Entity); isMeta {
			t.Fatalf("metadata message %d after the file messages: %q", i+len(want), m.Content)
		}
	}
}

func TestRun_ProgressReachesEngine(t *testing.T) {
	// The callback only runs on the calling goroutine, so an unguarded slice is safe here.
	var calls []model.Progress
	plan := compileFakes(t, config.Config{}, fakeRegistry()...)
	Run(context.Background(), &model.Logger{}, plan, []model.File{{Name: "a.txt"}}, nil, nil, func(p model.Progress) {
		calls = append(calls, p)
	})
	if len(calls) == 0 {
		t.Fatal("progress callback never fired - Run did not hand it to runAll")
	}
	last := calls[len(calls)-1]
	if last.Total == 0 || last.Current != last.Total || last.Phase != model.PhaseFinalizing {
		t.Fatalf("progress did not finish in the finalizing phase: %+v", last)
	}
}

func TestRun_DrainsDiagnosticsAndNotesCarryTheError(t *testing.T) {
	var logger model.Logger
	logger.Warn("planted before the run")
	broken := model.NewFile(testkit.WriteFile(t, filepath.Join(t.TempDir(), "broken.zip"), []byte("not a zip at all")), "", -1, "")

	res := Run(context.Background(), &logger, compileFakes(t, config.Config{}, listNames), []model.File{broken}, nil, nil, nil)

	if len(res.Diagnostics) != 1 || res.Diagnostics[0] != "planted before the run" {
		t.Errorf("diagnostics %v, want only the planted one", res.Diagnostics)
	}
	if buffered := logger.Drain(); len(buffered) != 0 {
		t.Errorf("Run must drain the logger, it still holds %v", buffered)
	}
	if len(res.Messages) != 1 || res.Messages[0].Kind != model.Error || res.Messages[0].Subtype != model.NameChecks {
		t.Fatalf("want one failed name-checks note on broken.zip, got %v", res.Messages)
	}
	if m := res.Messages[0]; m.Detail == "" || strings.Contains(m.Content, m.Detail) {
		t.Errorf("%q: detail %q, want the error, kept out of the sentence", m.Content, m.Detail)
	}
}

func TestRun_PDFFilesPerRun(t *testing.T) {
	// The check opens no file, so no PDF is opened: the list is taken by name.
	plan := compileFakes(t, config.Config{}, fakeCheck("silent", ScopesOf(ScopeFile), noFindings))
	for _, name := range []string{"first.pdf", "second.pdf"} {
		files := []model.File{
			{Name: name, Path: "/nowhere/" + name, Suffix: ".pdf"},
			{Name: "notes.txt", Path: "/nowhere/notes.txt", Suffix: ".txt"},
		}
		res := Run(context.Background(), &model.Logger{}, plan, files, nil, nil, nil)
		if len(res.PDFFiles) != 1 || res.PDFFiles[0].Name != name {
			t.Errorf("run over %s: PDFFiles = %+v, want [%q]", name, res.PDFFiles, name)
		}
	}
}

func TestRun_Transient(t *testing.T) {
	for _, transient := range []bool{false, true} {
		plan := compileFakes(t, config.Config{}, fakeRepositoryCheck("skipRepo", func(repo model.Repository) []model.Message {
			return []model.Message{{Content: "skipped", Source: repo, Kind: model.Warning, Transient: transient}}
		}))
		files := []model.File{{Name: "a.txt", Path: "/nowhere/a.txt"}}
		res := Run(context.Background(), &model.Logger{}, plan, files, nil, buildMetadata(), nil)
		if res.Transient != transient {
			t.Errorf("a run whose note has Transient=%v: Result.Transient = %v", transient, res.Transient)
		}
	}
}

func TestRunFileChecks_CancelledMidScan_ReturnsPromptly(t *testing.T) {
	// No files on disk: the fake check never opens them and dispatch selects on the name.
	files := make([]model.File, 0, 200)
	for i := 0; i < 200; i++ {
		name := fmt.Sprintf("file%03d.txt", i)
		files = append(files, model.File{Name: name, Path: filepath.Join("testdata-none", name)})
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel() // the mock cancels mid-scan; this covers the paths where it does not
	var run atomic.Int32
	slow := fakeCheck("slow", ScopesOf(ScopeFile), func(model.File) []model.Message {
		if run.Add(1) == 4 { // cancel once the pool is under way
			cancel()
		}
		time.Sleep(2 * time.Millisecond)
		return nil
	})
	plan := compileFakes(t, config.Config{}, slow)

	done := make(chan struct{})
	go func() {
		Run(ctx, &model.Logger{}, plan, files, nil, nil, nil)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after mid-scan cancellation")
	}
	// A return is not enough: it must be because the scan was cut short; only running items finish.
	if ran := run.Load(); ran >= int32(len(files)) {
		t.Fatalf("cancellation did not cut the scan short: %d of %d files were checked", ran, len(files))
	}
}

// messageKey canonicalises a Message for multiset comparison. Message itself
// is not a map key: Source is an interface that may hold a Repository, whose
// Files slice makes it non-comparable.
func messageKey(m model.Message) string {
	var source string
	switch s := m.Source.(type) {
	case model.File:
		source = strings.Join([]string{s.Path, s.Name, s.DisplayName, s.ArchiveName}, "\x1f")
	case model.Repository:
		source = fmt.Sprintf("repository(%d files)", len(s.Files))
	default:
		source = fmt.Sprintf("%T", m.Source)
	}
	return strings.Join([]string{m.Check, m.Content, fmt.Sprint(m.Kind != model.Finding), source}, "\x1e")
}

func messageMultiset(messages []model.Message) map[string]int {
	counts := make(map[string]int, len(messages))
	for _, m := range messages {
		counts[messageKey(m)]++
	}
	return counts
}

// progressCall records one ProgressFunc invocation.
type progressCall struct {
	current int
	total   int
}

// assertEngineParity runs plan over files without and with a progress callback; the runs must agree.
// Message order is no contract (files finish out of order), so the comparison is over multisets.
func assertEngineParity(t *testing.T, plan *Plan, files []model.File) {
	t.Helper()
	plain := Run(context.Background(), &model.Logger{}, plan, files, nil, nil, nil).Messages

	// Ticks come from the collect loop, this goroutine; ticking from a worker breaks the unguarded slice.
	var calls []progressCall
	withProgress := Run(context.Background(), &model.Logger{}, plan, files, nil, nil, func(p model.Progress) {
		calls = append(calls, progressCall{current: p.Current, total: p.Total})
	}).Messages
	if countFindings(plain, "names") == 0 {
		t.Fatal("fixture produced no file findings - it no longer exercises the file pipeline")
	}

	assertProgressAccounting(t, calls)

	want, got := messageMultiset(plain), messageMultiset(withProgress)
	var diffs []string
	for key, n := range want {
		if got[key] != n {
			diffs = append(diffs, fmt.Sprintf("progress=nil:%d progress=func:%d: %s", n, got[key], key))
		}
	}
	for key, n := range got {
		if _, seen := want[key]; !seen {
			diffs = append(diffs, fmt.Sprintf("progress=nil:0 progress=func:%d: %s", n, key))
		}
	}
	if len(diffs) > 0 {
		sort.Strings(diffs)
		t.Fatalf("progress reporting changed the messages:\n%s", strings.Join(diffs, "\n"))
	}
}

// assertProgressAccounting pins the progress contract the TUI renders: the
// counter never goes backwards, never exceeds the announced total, and ends
// exactly on it (a stuck-below-total bar is a drift symptom).
func assertProgressAccounting(t *testing.T, calls []progressCall) {
	t.Helper()
	if len(calls) == 0 {
		t.Fatal("progress callback never fired")
	}
	previous := 0
	for i, c := range calls {
		if c.current < previous {
			t.Fatalf("progress went backwards at call %d: %d after %d", i, c.current, previous)
		}
		if c.current > c.total {
			t.Fatalf("progress overran at call %d: current %d > total %d", i, c.current, c.total)
		}
		previous = c.current
	}
	last := calls[len(calls)-1]
	if last.total == 0 || last.current != last.total {
		t.Fatalf("progress did not finish: final current %d, total %d", last.current, last.total)
	}
}

func TestRunAll_ProgressParity(t *testing.T) {
	plan := compileFakes(t, config.Config{}, fakeRegistry()...)
	zipped := testkit.WriteZip(t, filepath.Join(t.TempDir(), "bundle.zip"), testkit.Member{"member.txt", "x"})
	files := []model.File{{Name: "a.txt"}, {Name: "b.txt"}, model.NewFile(zipped, "", -1, ""), tarGzFixture(t)}

	// Several files: the file phase takes its pooled branch; one file: the sequential branch.
	assertEngineParity(t, plan, files)
	assertEngineParity(t, plan, files[:1])
	// Members over the size cap: the walks note them instead.
	assertEngineParity(t, compileFakes(t, config.Config{General: &config.GeneralConfig{MaxFileSize: 1}}, fakeRegistry()...), files)
}

func TestRunAll_ProgressTotalCountsDispatchedItems(t *testing.T) {
	// A file no file-scope rule admits is not counted, or the bar stops below 100%.
	exclude := []string{`^excluded\.csv$`}
	plan, err := compileFakeRules(
		config.RuleSpec{Name: "names", Check: "names", Enabled: true, Exclude: exclude},
		config.RuleSpec{Name: "words", Check: "words", Enabled: true, Exclude: exclude})
	if err != nil {
		t.Fatal(err)
	}
	// Ticks come from the collect loop, this goroutine - see assertEngineParity.
	var calls []progressCall
	res := Run(context.Background(), &model.Logger{}, plan, []model.File{{Name: "excluded.csv"}, {Name: "a.txt"}}, nil, nil, func(p model.Progress) {
		calls = append(calls, progressCall{current: p.Current, total: p.Total})
	})
	if countFindings(res.Messages, "names") != 1 {
		t.Fatalf("the fixture must leave one file to the file phase: %v", res.Messages)
	}
	assertProgressAccounting(t, calls)
}

// progressFiles builds n files in memory. Nothing is written to disk: the fake
// check never opens them and dispatch selects on the name alone.
func progressFiles(n int) []model.File {
	files := make([]model.File, 0, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("file%04d.txt", i)
		files = append(files, model.File{Name: name, Path: filepath.Join("testdata-none", name)})
	}
	return files
}

func TestRunAll_ReportsPhasesAndFileCounts(t *testing.T) {
	files := progressFiles(6)
	plan := compileFakes(t, config.Config{}, fakeCheck("counted", ScopesOf(ScopeFile), noFindings))

	// Reports arrive on the collect loop's goroutine, this one, so an unguarded slice is safe.
	var reports []model.Progress
	Run(context.Background(), &model.Logger{}, plan, files, nil, nil, func(p model.Progress) {
		reports = append(reports, p)
	})

	opened := 0
	var ticks []int
	var tail []model.ProgressPhase
	for _, p := range reports {
		if p.Phase != model.PhaseFileChecks {
			tail = append(tail, p.Phase)
			continue
		}
		if p.Total != len(files) {
			t.Fatalf("a file phase report announced a total of %d, want the %d dispatched items", p.Total, len(files))
		}
		if p.Start {
			opened++
			if p.Current != 0 {
				t.Fatalf("the file phase opened with %d items already done", p.Current)
			}
			continue
		}
		ticks = append(ticks, p.Current)
	}

	if opened != 1 {
		t.Fatalf("the file phase must announce itself exactly once, got %d reports with nothing done", opened)
	}
	if len(ticks) == 0 {
		t.Fatal("the file phase never reported a count - a frontend cannot reconstruct one")
	}
	previous := 0
	for i, tick := range ticks {
		if tick <= previous {
			t.Fatalf("count %d did not advance: %d after %d", i, tick, previous)
		}
		previous = tick
	}
	if last := ticks[len(ticks)-1]; last != len(files) {
		t.Fatalf("the file phase ended at %d of %d dispatched items", last, len(files))
	}

	// The phases behind the file phase report once each, in dispatch order.
	want := []model.ProgressPhase{model.PhaseArchiveFileList, model.PhaseArchiveContent, model.PhaseRepository, model.PhaseFinalizing}
	if !slices.Equal(tail, want) {
		t.Fatalf("phases reported after the file phase: got %v, want %v", tail, want)
	}
}

func TestArchiveGuardPanicNotesEveryCheckOfThePass(t *testing.T) {
	// The junk test runs inside the archive listing, outside the per-check guard: only the whole-archive guard recovers it.
	broken := fakeCheck("broken", ScopesOf(ScopeArchiveFileList), noFindings)
	bind := broken.Bind
	broken.Bind = func(spec config.RuleSpec, general *config.GeneralConfig) (*BoundRule, error) {
		rule, err := bind(spec, general)
		rule.junk = func(string) bool { panic("broken junk test") }
		return rule, err
	}
	healthy := fakeCheck("healthy", ScopesOf(ScopeArchiveFileList, ScopeArchiveMember), noFindings)
	memberOnly := fakeCheck("memberOnly", ScopesOf(ScopeArchiveMember), noFindings)

	tests := []struct {
		name    string
		archive model.File
		checks  []CheckType
		want    []string
	}{
		{"file-list pass", model.File{Path: "../testdata/archives/test.zip", Name: "test.zip", IsArchive: true},
			[]CheckType{broken, healthy}, []string{"broken", "healthy"}},
		{"stream-list pass", model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", IsArchive: true},
			[]CheckType{broken, healthy, memberOnly}, []string{"broken", "healthy", "memberOnly"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			messages := Run(context.Background(), &model.Logger{}, compileFakes(t, config.Config{}, tt.checks...), []model.File{tt.archive}, nil, nil, nil).Messages

			if len(messages) != len(tt.want) {
				t.Fatalf("expected one note per distinct check %v, got %v", tt.want, messages)
			}
			for _, check := range tt.want {
				if !slices.ContainsFunc(messages, func(m model.Message) bool { return m.Check == check }) {
					t.Errorf("expected a note of %s, got %v", check, messages)
				}
			}
			for _, m := range messages {
				assertPanicNote(t, m, m.Check, tt.archive, m.Check+" failed for the archive members: internal error in the check.")
			}
		})
	}
}

func TestOversizedFileNotedOnce(t *testing.T) {
	dir := t.TempDir()
	var files []model.File
	for _, name := range []string{"data.zip", "data.tar", "data.7z", "data.tar.gz", "data.gz", "data.txt"} {
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, []byte("password"))
		files = append(files, model.NewFile(path, name, -1, ""))
	}

	cfg := planConfig([]config.RuleSpec{{
		Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "found"},
		},
	}})
	g := cfg.General
	g.MaxFileSize, g.MaxSizeZip, g.MaxSize7z, g.MaxSizeTar, g.MaxSizeTarGz = 1, 1, 1, 1, 1
	plan := compilePlan(t, cfg)

	messages := Run(context.Background(), &model.Logger{}, plan, files, nil, nil, nil).Messages

	// Only the notes count here.
	const corruptListNote = "Member-name checks failed: the archive is corrupt or not a valid archive."
	noted := map[string][]string{}
	for _, m := range messages {
		if m.Kind == model.Finding || m.Partial {
			continue
		}
		src, ok := m.Source.(model.File)
		if !ok {
			t.Fatalf("note without a file source: %+v", m)
		}
		if m.Content == corruptListNote && (m.Check != "" || m.Transient) {
			t.Errorf("%s: a corrupt archive's name-list note is a cached note without a check: %+v", src.Name, m)
		}
		noted[src.Name] = append(noted[src.Name], m.Content)
	}
	want := map[string][]string{
		"data.zip": {"Content scan skipped: the zip archives", corruptListNote},
		"data.tar": {"Content scan skipped: the tar archives", corruptListNote},
		"data.7z":  {"Content scan skipped: the 7z archives", corruptListNote},
		// Listing a tar.gz costs a decompression: it loses its name checks too.
		"data.tar.gz": {"Content scan and member-name checks skipped: the tar.gz"},
		// A bare .gz is no format the archive passes take: file scope owns it.
		"data.gz":  {"Content scan skipped:"},
		"data.txt": {"Content scan skipped:"},
	}
	for name, prefixes := range want {
		got := noted[name]
		if len(got) != len(prefixes) {
			t.Errorf("%s: %d notes, want exactly %d: %v", name, len(got), len(prefixes), got)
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
				t.Errorf("%s: noted as %q, want exactly one %q", name, got, prefix)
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
	return model.NewFile(path, "data.tar.gz", -1, "")
}

func TestArchiveTotals(t *testing.T) {
	dir := t.TempDir()
	file := func(name string, size int) model.File {
		return model.NewFile(testkit.WriteFile(t, filepath.Join(dir, name), bytes.Repeat([]byte("x"), size)), name, -1, "")
	}
	// c.zip is listed first but sorts after a and b; d.zip still fits after it.
	files := []model.File{file("c.zip", 6), file("a.zip", 6), file("b.zip", 3), file("d.zip", 1), file("e.7z", 6),
		file("f.tar.gz", 11), file("g.tar", 4), file("big.txt", 20), model.NewFile(filepath.Join(dir, "gone.zip"), "gone.zip", 0, "")}
	general := config.GeneralConfig{MaxSizeZip: 10, MaxSize7z: 5, MaxSizeTar: 3, MaxSizeTarGz: 10}
	members := fakeCheck("members", ScopesOf(ScopeArchiveMember), findingOnEach)
	refused := func(files []model.File, checks ...CheckType) []string {
		var notes, scanned []string
		for _, m := range Run(context.Background(), &model.Logger{}, compileFakes(t, config.Config{General: &general}, checks...), files, nil, nil, nil).Messages {
			src := m.Source.(model.File)
			switch {
			case strings.HasPrefix(m.Content, "Content scan"):
				notes = append(notes, src.Name+": "+m.Content)
			case m.Check == "members":
				scanned = append(scanned, src.Name)
			}
		}
		for _, note := range notes {
			if name, _, _ := strings.Cut(note, ":"); slices.Contains(scanned, name) {
				t.Errorf("%s was refused and scanned", name)
			}
		}
		return notes
	}

	want := []string{"c.zip: Content scan skipped: the zip archives of this package are larger than maxSizeZip (10 bytes) in total.",
		"e.7z: Content scan skipped: the 7z archives of this package are larger than maxSize7z (5 bytes) in total.",
		"f.tar.gz: Content scan and member-name checks skipped: the tar.gz archives of this package are larger than maxSizeTarGz (10 bytes) in total.",
		"g.tar: Content scan skipped: the tar archives of this package are larger than maxSizeTar (3 bytes) in total."}
	if got := refused(files, listNames, members); !slices.Equal(got, want) {
		t.Errorf("refused %q, want %q", got, want)
	}
	noNames := []string{want[0], want[1], "f.tar.gz: Content scan skipped: the tar.gz archives of this package are larger than maxSizeTarGz (10 bytes) in total.", want[3]}
	if got := refused(files, members); !slices.Equal(got, noNames) {
		t.Errorf("no name checks: refused %q, want %q", got, noNames)
	}
	if got := refused(files, listNames); !slices.Equal(got, want[2:3]) {
		t.Errorf("name checks alone: refused %q, want %q", got, want[2:3])
	}
	if got := refused(files, fakeCheck("files", ScopesOf(ScopeFile), noFindings)); got != nil {
		t.Errorf("nothing scheduled: refused %q, want none", got)
	}
	// Equal RelPaths: the Path decides, whatever the input order.
	dup := func(name string) model.File { f := file(name, 6); f.RelPath = "dup.zip"; return f }
	if got := refused([]model.File{dup("y.zip"), dup("x.zip")}, members); len(got) != 1 || !strings.HasPrefix(got[0], "y.zip:") {
		t.Errorf("equal RelPaths: refused %q, want only y.zip", got)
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

// runPipeline runs the whole pipeline over files and returns its messages.
func runPipeline(t *testing.T, cfg config.Config, files []model.File) []model.Message {
	t.Helper()
	return Run(context.Background(), &model.Logger{}, compilePlan(t, cfg), files, nil, nil, nil).Messages
}

func TestTarGzNamesRideTheMemberWalk(t *testing.T) {
	// The archive does not exist: a second open to list its names would note that.
	archive := model.File{Path: filepath.Join(t.TempDir(), "gone.tar.gz"), Name: "gone.tar.gz", IsArchive: true}
	walker := fakeCheck("walker", ScopesOf(ScopeArchiveMember), func(f model.File) []model.Message {
		if f.MemberNames != nil {
			f.MemberNames.Note(model.NewMember(f, "notes.txt", 1))
			f.MemberNames.Finish()
		}
		return nil
	})
	names := fakeCheck("names", ScopesOf(ScopeArchiveFileList), func(f model.File) []model.Message {
		return []model.Message{model.NewFinding(f, "checked")}
	})
	messages := Run(context.Background(), &model.Logger{}, compileFakes(t, config.Config{}, walker, names), []model.File{archive}, nil, nil, nil).Messages
	if len(messages) != 1 || messages[0].Check != "names" || messages[0].Source.(model.File).Name != "notes.txt" {
		t.Errorf("want only the name check's finding on the walked member, got %+v", messages)
	}
}

func TestTarGzAtPackageTotalIsWalked(t *testing.T) {
	archive := tarGzFixture(t)
	info, err := os.Stat(archive.Path)
	if err != nil {
		t.Fatalf("stat fixture: %v", err)
	}

	cfg := fusedWalkConfig()
	// At exactly the package total the archive is still walked; maxFileSize binds its member, not the container.
	cfg.General.MaxSizeTarGz, cfg.General.MaxFileSize = info.Size(), int64(len("a password inside"))

	messages := runPipeline(t, cfg, []model.File{archive})

	found := map[string]int{}
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		if m.Kind != model.Finding {
			t.Errorf("an archive under the cap must not be noted as skipped: %q", m.Content)
			continue
		}
		if src.Name == tarGzMember {
			found[m.Check]++
		}
	}
	// The whitespace in the member name is a file-list finding, the keyword in its body a member-scope one.
	if found["HasNoWhiteSpace"] != 1 {
		t.Errorf("expected the member name to be checked once, got %d findings: %v", found["HasNoWhiteSpace"], found)
	}
	if found["IsFreeOfKeywords"] != 1 {
		t.Errorf("expected the member body to be scanned once, got %d findings: %v", found["IsFreeOfKeywords"], found)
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
	return model.NewFile(path, "tree.tar.gz", -1, "")
}

func TestFusedWalkStoppedByUnpackLimitChecksNamesSoFar(t *testing.T) {
	const members = 20
	archive := tarGzTree(t, 0, members)

	cfg := fusedWalkConfig()
	// Each member costs ~1 KiB of tar stream: the 4 KiB limit stops the walk after a few.
	cfg.General.MaxUnpackedSize = 4096
	cfg.General.MaxFileSize = 1024

	messages := runPipeline(t, cfg, []model.File{archive})

	names := 0
	var notes []string
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		switch {
		case m.Kind != model.Finding && src.Name == archive.Name:
			notes = append(notes, m.Check+": "+m.Content)
			if m.Subtype == model.NameChecks && m.Kind != model.Warning {
				t.Errorf("a walk stopped at a limit gives a name-check warning, got kind %d", m.Kind)
			}
		case m.Check == "HasNoWhiteSpace":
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

	// A transient problem in the walk makes the list note transient too: the server must not cache it.
	reg := NewRegistry()
	keywords := registered(reg, "IsFreeOfKeywords")
	run := keywords.RunFile
	keywords.RunFile = func(ctx context.Context, f model.File, s Scope, b *Batch, r []*BoundRule) []model.Message {
		return append(run(ctx, f, s, b, r), model.Message{Kind: model.Warning, Transient: true})
	}
	cfg = withRequiredAnchors(cfg)
	plan, err := Compile(&cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	messages = Run(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil, nil, nil).Messages
	stopped := slices.IndexFunc(messages, func(m model.Message) bool { return m.Content == want[1][2:] })
	if stopped < 0 || !messages[stopped].Transient {
		t.Errorf("want %q, Transient, after a transient walk; got %+v", want[1][2:], messages)
	}
}

func TestFusedWalkStoppedByDamageChecksNamesSoFar(t *testing.T) {
	const members = 20
	archive := tarGzTree(t, 0, members)
	info, err := os.Stat(archive.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(archive.Path, info.Size()/2); err != nil {
		t.Fatal(err)
	}

	messages := runPipeline(t, fusedWalkConfig(), []model.File{archive})

	names := 0
	var notes []model.Message
	for _, m := range messages {
		switch {
		case m.Check == "HasNoWhiteSpace":
			names++
		case m.Subtype == model.NameChecks:
			notes = append(notes, m)
		}
	}
	if names == 0 || names >= members {
		t.Errorf("the names before the damage must be checked and none after it, got %d of %d", names, members)
	}
	const want = "Member-name checks incomplete: unpacking stopped before the end of the archive; later names were not checked."
	if len(notes) != 1 || notes[0].Kind != model.Error || notes[0].Content != want {
		t.Errorf("want one name-check error %q, got %+v", want, notes)
	}
}

func TestFusedWalkTruncatedMemberListChecksTheFirstNames(t *testing.T) {
	const memberCap = 4
	// Five headers over the cap, two unpack candidates under it.
	archive := tarGzTree(t, 3, 2)

	cfg := fusedWalkConfig()
	cfg.General.MaxArchiveMemberCount = memberCap

	messages := runPipeline(t, cfg, []model.File{archive})

	content, names := 0, 0
	var notes []model.Message
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		switch {
		case m.Kind != model.Finding && src.Name == archive.Name:
			notes = append(notes, m)
		case m.Check == "IsFreeOfKeywords" && src.ArchiveName != "":
			content++
		case m.Check == "HasNoWhiteSpace":
			names++
		}
	}
	if content != 2 {
		t.Errorf("the content walk counts unpack candidates, so both members must still be scanned, got %d findings", content)
	}
	// The first four headers: three folders and one member, every name with a space in it.
	if names != memberCap {
		t.Errorf("the first %d names must be checked, got %d findings", memberCap, names)
	}
	if len(notes) != 1 {
		t.Fatalf("a partial member list is noted exactly once, got %d: %v", len(notes), notes)
	}
	want := fmt.Sprintf("Member-name checks incomplete: more members than maxArchiveMemberCount (%d); later names were not checked.", memberCap)
	if notes[0].Content != want {
		t.Errorf("the note is\n %q\nwant %q", notes[0].Content, want)
	}
}

func TestUnreadableArchiveNotedOncePerPass(t *testing.T) {
	tests := []struct {
		name      string
		corrupt   bool // readable garbage instead of a locked fixture
		wantNotes int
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
			archive := model.NewFile(path, tt.name, -1, "")

			cfg := fusedWalkConfig()
			plan := compilePlan(t, cfg)
			messages := Run(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil, nil, nil).Messages

			reason := "the archive could not be read."
			if tt.corrupt {
				reason = "the archive is corrupt or not a valid archive."
			}
			wantContent := map[string]string{
				"IsFreeOfKeywords": "Content scan failed: " + reason,
				"":                 "Member-name checks failed: " + reason,
			}
			notes := map[string]int{}
			for _, m := range messages {
				if m.Kind == model.Finding {
					continue
				}
				if m.Transient == tt.corrupt {
					t.Errorf("Transient = %v, want %v (only a read failure stays uncached): %+v", m.Transient, !tt.corrupt, m)
				}
				if m.Content != wantContent[m.Check] {
					t.Errorf("%s note = %q, want %q", m.Check, m.Content, wantContent[m.Check])
				}
				notes[m.Check]++
			}
			if notes["IsFreeOfKeywords"] != tt.wantNotes || notes[""] != tt.wantNotes || len(notes) > 2 {
				t.Errorf("want %d content and %d name-list note, got %v", tt.wantNotes, tt.wantNotes, notes)
			}
		})
	}
}

func TestMissingBareGzipNotedOnce(t *testing.T) {
	archive := model.NewFile(filepath.Join(t.TempDir(), "data.csv.gz"), "data.csv.gz", -1, "")

	messages := runPipeline(t, fusedWalkConfig(), []model.File{archive})

	var notes []model.Message
	for _, m := range messages {
		if m.Kind != model.Finding {
			notes = append(notes, m)
		}
	}
	if len(notes) != 1 || !notes[0].Transient || notes[0].Content != "Content scan failed: the file could not be read." {
		t.Errorf("want one transient file read note, got %+v", notes)
	}
}

func TestCheapListArchiveFeedsPDFFilesOnlyForFileListEntries(t *testing.T) {
	// The PDF list classifies by name, so the member only needs to be named like a PDF.
	const member = "inner.pdf"
	archive := model.NewFile(buildNamedZip(t, []string{member}), "bundle.zip", -1, "")
	for _, tc := range []struct {
		name    string
		check   CheckType // the only check: nothing else walks the members
		tracked bool
	}{
		{"no list entries", fakeCheck("files", ScopesOf(ScopeFile), noFindings), false},
		{"one list entry", listNames, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tracked := Run(context.Background(), &model.Logger{}, compileFakes(t, config.Config{}, tc.check), []model.File{archive}, nil, nil, nil).PDFFiles
			got := slices.ContainsFunc(tracked, func(f model.File) bool {
				return f.ArchiveName == archive.Name && f.Name == member
			})
			if got != tc.tracked {
				t.Errorf("pdf_files holds %s > %s: %v, want %v (report: %+v)", archive.Name, member, got, tc.tracked, tracked)
			}
		})
	}
}

// The peak-memory harness: how much RAM one run takes for 40 text files of 9
// MiB each, as plain files, as one zip and as one tar.gz: the baseline a RAM
// pool (maxMemory 64 MiB and 1 GiB) would be judged against.

// peakFileCount and peakFileSize are the workload: 40 files of 9 MiB, just
// under the default maxFileSize (20 MiB).
const (
	peakFileCount = 40
	peakFileSize  = 9 << 20
)

// heapSampler records the largest heap-object total and live heap seen.
type heapSampler struct {
	done       chan struct{}
	finished   chan struct{}
	heap, live uint64
}

// startHeapSampler samples runtime/metrics every interval until stop. Reading
// runtime/metrics does not stop the world, unlike runtime.ReadMemStats.
func startHeapSampler(interval time.Duration) *heapSampler {
	s := &heapSampler{done: make(chan struct{}), finished: make(chan struct{})}
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/gc/heap/live:bytes"},
	}
	read := func() {
		metrics.Read(samples)
		s.heap = max(s.heap, samples[0].Value.Uint64())
		s.live = max(s.live, samples[1].Value.Uint64())
	}
	read()
	go func() {
		defer close(s.finished)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-s.done:
				read()
				return
			case <-ticker.C:
				read()
			}
		}
	}()
	return s
}

// stop ends the sampling and returns the peaks.
func (s *heapSampler) stop() (heap, live uint64) {
	close(s.done)
	<-s.finished
	return s.heap, s.live
}

// peakBody is one peakFileSize text: log lines whose numbers vary, so it
// compresses about as well as real measurement logs, with one keyword hit in
// the last line - a scan that stops early misses it.
func peakBody() []byte {
	var buf bytes.Buffer
	buf.Grow(peakFileSize)
	const hit = "note: password rotated last week\n"
	for i := 0; buf.Len() < peakFileSize-len(hit); i++ {
		fmt.Fprintf(&buf, "2026-08-11T09:%02d:%02dZ sensor=s%03d depth_m=%d.%d temperature_c=%d.%02d conductivity=%d status=ok\n",
			i/60%60, i%60, i%997, i%40, i%10, 4+i%17, i%100, 200+i%313)
	}
	buf.Truncate(peakFileSize - len(hit))
	buf.WriteString(hit)
	return buf.Bytes()
}

// peakMember is the name of the i-th file of the workload.
func peakMember(i int) string { return fmt.Sprintf("logs/station_%02d.txt", i) }

// writePeakArchive streams the workload into one archive at dir/name through
// add, so the 360 MiB never sit in memory at once.
func writePeakArchive(b testing.TB, dir, name string, add func(w io.Writer, body []byte) error) []model.File {
	b.Helper()
	path := filepath.Join(dir, name)
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	bw := bufio.NewWriter(f)
	if err := add(bw, peakBody()); err != nil {
		b.Fatalf("write %s: %v", name, err)
	}
	if err := bw.Flush(); err != nil {
		b.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	return []model.File{model.NewFile(path, "", -1, "")}
}

// writePeakZipOf writes the workload's files from up to to as one zip.
func writePeakZipOf(b testing.TB, dir, name string, from, to int) []model.File {
	return writePeakArchive(b, dir, name, func(w io.Writer, body []byte) error {
		zw := zip.NewWriter(w)
		zw.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) {
			return flate.NewWriter(w, flate.BestSpeed)
		})
		for i := from; i < to; i++ {
			mw, err := zw.Create(peakMember(i))
			if err != nil {
				return err
			}
			if _, err := mw.Write(body); err != nil {
				return err
			}
		}
		return zw.Close()
	})
}

// writePeakTarGzOf writes the workload's files from up to to as one tar.gz.
func writePeakTarGzOf(b testing.TB, dir, name string, from, to int) []model.File {
	return writePeakArchive(b, dir, name, func(w io.Writer, body []byte) error {
		gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
		if err != nil {
			return err
		}
		tw := tar.NewWriter(gz)
		for i := from; i < to; i++ {
			if err := tw.WriteHeader(&tar.Header{Name: peakMember(i), Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
				return err
			}
			if _, err := tw.Write(body); err != nil {
				return err
			}
		}
		if err := tw.Close(); err != nil {
			return err
		}
		return gz.Close()
	})
}

func TestPoolReachesEveryWalk(t *testing.T) {
	zip := model.NewFile(testkit.WriteFile(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Zip(t, testkit.Member{"m.txt", strings.Repeat("x", 1000)})), "", -1, "")
	for _, keywords := range []bool{true, false} {
		cfg := batchConfig(keywords, config.RuleSpec{Name: "one"})
		cfg.General.MaxMemory = 4000 // a 3000-byte pool beside the secrets spool; the member needs 4000
		r := runBatched(t, context.Background(), cfg, []model.File{zip}, 0, batchScanners(nil))
		got := fmt.Sprint(r.secrets, r.keywords)
		for _, scan := range map[bool][]string{true: {"Content", "Secrets"}, false: {"Secrets"}}[keywords] {
			if want := scan + " scan skipped: needs more memory than maxMemory allows (2.9 KiB)"; !strings.Contains(got, want) {
				t.Errorf("keywords %v: no %q in\n%s", keywords, want, got)
			}
		}
	}
}

// poolPackage is batchFiles plus PDFs at top level and in a zip: each needs
// more than half of the 96 MiB pool, so they are read one at a time.
func poolPackage(t *testing.T) []model.File {
	files, dir := batchFiles(t), t.TempDir()
	var members []testkit.Member
	for i := range 6 {
		members = append(members, testkit.Member{fmt.Sprintf("p%d.pdf", i), string(testkit.PDF(fmt.Sprintf("token SECRET %d", i)))})
		files = append(files, model.NewFile(testkit.WriteFile(t, filepath.Join(dir, fmt.Sprintf("top%d.pdf", i)), testkit.PDF("token here")), "", -1, ""))
	}
	return append(files, model.NewFile(testkit.WriteFile(t, filepath.Join(dir, "docs.zip"), testkit.Zip(t, members...)), "", -1, ""))
}

func TestPoolResultsDoNotDependOnCores(t *testing.T) {
	files := poolPackage(t)
	cfg := batchConfig(true, config.RuleSpec{Name: "one"})
	cfg.General.MaxMemory = 128 << 20
	run := func(procs int) []string {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(procs))
		r := runBatched(t, context.Background(), cfg, files, 0, batchScanners(nil))
		if got, want := r.state.sess.pool.Capacity(), int64(96<<20); got != want {
			t.Fatalf("pool capacity %d, want %d (3/4 with a secrets rule)", got, want)
		}
		if n := r.state.sess.pool.Used(); n != 0 {
			t.Fatalf("%d cores: %d bytes still reserved at the end of the run", procs, n)
		}
		out := slices.Clone(r.secrets)
		for _, m := range r.keywords {
			out = append(out, render(m))
		}
		slices.Sort(out)
		return out
	}
	one, eight := run(1), run(8)
	if len(one) < 20 {
		t.Fatalf("the fixture must find something, got %q", one)
	}
	if !slices.Equal(one, eight) {
		t.Errorf("1 core and 8 cores differ:\n1: %q\n8: %q", one, eight)
	}
}

func TestPoolBoundsPeakHeap(t *testing.T) {
	// 16 text members of 9 MiB in eight zips, then eight tar.gz; without the pool the heap passes the limit.
	if os.Getenv("PC_HEAVY_TESTS") != "1" {
		t.Skip("heavy (writes 2 x 144 MiB): set PC_HEAVY_TESTS=1")
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(16)) // eight archive workers
	const maxMemory, files = 64 << 20, 16
	rules := []config.RuleSpec{benchKeywordSpec()}
	for _, name := range benchNameChecks {
		rules = append(rules, config.RuleSpec{Name: name, Check: name, Enabled: false})
	}
	plan := compilePlan(t, config.Config{Rules: rules, General: &config.GeneralConfig{MaxUnpackedSize: 1 << 30, MaxFileSize: 1 << 30, MaxMemory: maxMemory}})
	for ext, write := range map[string]func(testing.TB, string, string, int, int) []model.File{".zip": writePeakZipOf, ".tar.gz": writePeakTarGzOf} {
		var archives []model.File
		for p := range 8 {
			archives = append(archives, write(t, t.TempDir(), fmt.Sprintf("logs%d%s", p, ext), 2*p, 2*p+2)...)
		}
		runtime.GC()
		sampler := startHeapSampler(time.Millisecond)
		res := Run(t.Context(), &model.Logger{}, plan, archives, nil, nil, nil)
		heap, _ := sampler.stop()
		if got := countFindings(res.Messages, "IsFreeOfKeywords"); got != files {
			t.Fatalf("%s: %d keyword findings, want %d", ext, got, files)
		}
		if heap > 2*maxMemory {
			t.Errorf("%s: peak heap %d MiB, want under %d MiB", ext, heap>>20, 2*maxMemory>>20)
		}
	}
}

func noFindings(model.File) []model.Message { return nil }

// buildNamedZip writes a zip whose members all carry a check-triggering name.
func buildNamedZip(t *testing.T, names []string) string {
	t.Helper()
	members := make([]testkit.Member, len(names))
	for i, name := range names {
		members[i] = testkit.Member{name, "x"}
	}
	return testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), members...)
}

// assertPanicNote fails unless m notes, for reason, that check panicked
// on source: a non-transient note, so the result is cached like any verdict.
func assertPanicNote(t *testing.T, m model.Message, check string, source model.Source, reason string) {
	t.Helper()
	if m.Kind == model.Finding || m.Transient || m.Check != check || m.Content != reason || !reflect.DeepEqual(m.Source, source) {
		t.Errorf("expected a non-transient note of %s on %+v, got %+v", check, source, m)
	}
}
