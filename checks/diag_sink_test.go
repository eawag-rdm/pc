package checks

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// TestResultValueEquivalence pins that an unreadable archive is reported to
// the run's logger, tagged with the archive.
func TestResultValueEquivalence(t *testing.T) {
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.zip")
	testkit.WriteFile(t, broken, []byte("this is not a zip file"))
	files := []model.File{{Path: broken, Name: "broken.zip", IsArchive: true}}

	entry := mockEntry("listCheck", func(model.File) []model.Message { return nil })
	sink := &diagSink{logger: &model.Logger{}}
	applyChecksFilteredByFileOnArchiveFileList(context.Background(), sink, limitsOf(config.Config{}), []PlanEntry{entry}, files)

	diags := sink.logger.Drain()
	found := false
	for _, d := range diags {
		if d.Level == model.DiagWarning && strings.Contains(d.Message, "reading archive file list") {
			found = true
			if d.Subject != "broken.zip" {
				t.Errorf("diagnostic must be tagged with the archive's display name, got %q", d.Subject)
			}
			if d.Timestamp == "" {
				t.Error("diagnostic must be stamped when emitted")
			}
		}
	}
	if !found {
		t.Fatalf("unreadable archive produced no returned diagnostic, got %v", diags)
	}
}

// TestDiagnosticsSurviveCancellation covers the one behaviour the run's
// logger actually risks: a diagnostic emitted by a worker during a run that is being
// cancelled must still come back.
//
// It does NOT pin where the drain sits: that rests on the join order (the
// deferred stop runs wg.Wait before the phase returns), not on this test.
func TestDiagnosticsSurviveCancellation(t *testing.T) {
	files := writeTempFiles(t, 8)
	ctx, cancel := context.WithCancel(context.Background())

	var once sync.Once
	panicking := mockEntry("panicking", func(model.File) []model.Message {
		// Cancel from inside the first check, so the cancellation lands while
		// the pool is running, then panic to emit a diagnostic.
		once.Do(cancel)
		panic("boom: simulated check bug")
	})

	plan := NewPlan(map[Scope][]PlanEntry{ScopeFile: {panicking}})
	_, diags, _ := applyAllChecks(ctx, &model.Logger{}, plan, files, nil)

	if len(diags) == 0 {
		t.Fatal("a cancelled run dropped the diagnostics its workers had already produced")
	}
	for _, d := range diags {
		if !strings.Contains(d.Message, "internal error") {
			t.Errorf("unexpected diagnostic: %+v", d)
		}
	}
}

// TestDiagnosticsFromParallelArchives exercises the one path where several
// goroutines report to the run's logger concurrently: two or more archives select
// applyArchiveFileListChecksParallel, and each worker reports its own
// unreadable archive. Worth running under -race; the single-archive test above
// only covers the sequential branch.
func TestDiagnosticsFromParallelArchives(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("the parallel archive branch is gated on GOMAXPROCS > 1; this run would silently take the sequential one")
	}

	dir := t.TempDir()
	var files []model.File
	const n = 4
	for i := range n {
		name := fmt.Sprintf("broken%d.zip", i)
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, []byte("not a zip file"))
		files = append(files, model.File{Path: path, Name: name, IsArchive: true})
	}

	entry := mockEntry("listCheck", func(model.File) []model.Message { return nil })
	sink := &diagSink{logger: &model.Logger{}}
	applyChecksFilteredByFileOnArchiveFileList(context.Background(), sink, limitsOf(config.Config{}), []PlanEntry{entry}, files)

	subjects := map[string]bool{}
	for _, d := range sink.logger.Drain() {
		subjects[d.Subject] = true
	}
	if len(subjects) != n {
		t.Errorf("expected one diagnostic per unreadable archive, got %d: %v", len(subjects), subjects)
	}
}

// assertPanicDiagnostic fails unless the panic notice is among diags. Asserting
// merely that SOME diagnostic came back is not enough: a broken archive fixture
// also trips the file-list phase, which would mask a member phase that reports
// nothing at all.
func assertPanicDiagnostic(t *testing.T, diags []model.Diagnostic) {
	t.Helper()
	for _, d := range diags {
		if d.Level == model.DiagError && strings.Contains(d.Message, "internal error") {
			return
		}
	}
	t.Fatalf("no panic diagnostic came back from this phase, got %v", diags)
}

// assertPanicSkip fails unless m acknowledges, for reason, that check panicked
// on source: a non-transient skip, so the result is cached like any verdict.
func assertPanicSkip(t *testing.T, m model.Message, check string, source model.Source, reason string) {
	t.Helper()
	if !m.Skipped || m.Transient || m.TestName != check || m.Content != reason || !reflect.DeepEqual(m.Source, source) {
		t.Errorf("expected a non-transient skip of %s on %+v, got %+v", check, source, m)
	}
}

// panicSkips returns the skips among messages.
func panicSkips(messages []model.Message) []model.Message {
	var skips []model.Message
	for _, m := range messages {
		if m.Skipped {
			skips = append(skips, m)
		}
	}
	return skips
}

// panickingPlan is a check that always panics, declared for one scope, so a
// phase can be driven into its recover path and asked for the diagnostic.
func panickingPlan(scope Scope) *Plan {
	entry := mockEntry("panicking", func(model.File) []model.Message {
		panic("boom: simulated check bug")
	})
	entry.Def.Scopes = ScopesOf(scope)
	return NewPlan(map[Scope][]PlanEntry{scope: {entry}})
}

// TestProgressReturnsDiagnostics pins the DEFAULT CLI/TUI path, a non-nil
// progress callback: the run must return its diagnostics there too, not only
// on the nil-progress path pinned above.
func TestProgressReturnsDiagnostics(t *testing.T) {
	files := writeTempFiles(t, 3)
	_, diags, _ := applyAllChecks(context.Background(), &model.Logger{},
		panickingPlan(ScopeFile), files, func(model.Progress) {})

	assertPanicDiagnostic(t, diags)
}

// TestRepositoryPhaseReturnsDiagnostics pins the sink threading of the
// repository phase: shadowing its sink used to leave every test green. The
// panicking check is acknowledged as skipped on the repository.
func TestRepositoryPhaseReturnsDiagnostics(t *testing.T) {
	ct := CheckType{
		Name:   "panickingRepo",
		Scopes: ScopesOf(ScopeRepository),
		RunRepository: func(context.Context, model.Repository, *Batch, []*BoundRule) []model.Message {
			panic("boom: simulated repository check bug")
		},
	}
	plan := NewPlan(map[Scope][]PlanEntry{ScopeRepository: {{
		Def:   &ct,
		Batch: &Batch{},
		Rules: []*BoundRule{{Rule: "panickingRepo"}},
	}}})

	files := writeTempFiles(t, 1)
	messages, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, files, nil)
	assertPanicDiagnostic(t, diags)
	skips := panicSkips(messages)
	if len(skips) != 1 {
		t.Fatalf("expected one skip of the panicking repository check, got %v", messages)
	}
	assertPanicSkip(t, skips[0], "panickingRepo", model.Repository{}, checkPanicReason)
}

// TestArchiveMemberPhaseReturnsDiagnostics pins the sink threading of the
// archive-member phase, unpinned for the same reason. That phase hands the
// check the archive itself, so its skip is sourced there.
func TestArchiveMemberPhaseReturnsDiagnostics(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "member.zip")
	testkit.WriteFile(t, path, []byte("not a zip"))
	files := []model.File{{Path: path, Name: "member.zip", IsArchive: true}}

	messages, diags, _ := applyAllChecks(context.Background(), &model.Logger{},
		panickingPlan(ScopeArchiveMember), files, nil)
	assertPanicDiagnostic(t, diags)
	var skips []model.Message
	for _, m := range panicSkips(messages) {
		if m.TestName == "panicking" {
			skips = append(skips, m)
		}
	}
	if len(skips) != 1 {
		t.Fatalf("expected one skip of the panicking check, got %v", messages)
	}
	assertPanicSkip(t, skips[0], "panicking", files[0], archivePanicReason)
}

// TestArchiveFileListPanicSkipsOncePerCheck pins the fold of member skips: a
// check panicking on every member of an archive is acknowledged once, on the
// archive, while its healthy sibling still runs on every member.
func TestArchiveFileListPanicSkipsOncePerCheck(t *testing.T) {
	panicking := mockEntry("panicking", func(model.File) []model.Message {
		panic("boom: simulated check bug")
	})
	healthy := mockEntry("healthy", func(file model.File) []model.Message {
		return []model.Message{{Content: "healthy ran", Source: file}}
	})
	archive := model.File{Path: "../testdata/archives/ten_valid_files.zip", Name: "ten_valid_files.zip", IsArchive: true}

	sink := &diagSink{logger: &model.Logger{}}
	messages := applyChecksFilteredByFileOnArchiveFileList(context.Background(), sink, limitsOf(config.Config{}),
		[]PlanEntry{panicking, healthy}, []model.File{archive})
	assertPanicDiagnostic(t, sink.logger.Drain())

	skips := panicSkips(messages)
	if len(skips) != 1 {
		t.Fatalf("expected one skip of the panicking check, got %v", skips)
	}
	assertPanicSkip(t, skips[0], "panicking", archive, archivePanicReason)
	healthyRan := 0
	for _, m := range messages {
		if m.Content == "healthy ran" {
			healthyRan++
		}
	}
	if healthyRan != 10 {
		t.Errorf("expected the healthy check to run on all 10 members, got %v", messages)
	}
}

// TestArchiveFileListPanicDropsOnlyThatCheck pins D9: a check that panics on
// ONE member loses its findings on every member of the archive - its note says
// it was skipped there - while every other check keeps all of its own.
func TestArchiveFileListPanicDropsOnlyThatCheck(t *testing.T) {
	calls := 0
	flaky := mockEntry("flaky", func(file model.File) []model.Message {
		if calls++; calls == 5 {
			panic("boom: simulated check bug")
		}
		return []model.Message{{Content: "flaky ran", Source: file}}
	})
	healthy := mockEntry("healthy", func(file model.File) []model.Message {
		return []model.Message{{Content: "healthy ran", Source: file}}
	})
	archive := model.File{Path: "../testdata/archives/ten_valid_files.zip", Name: "ten_valid_files.zip", IsArchive: true}

	sink := &diagSink{logger: &model.Logger{}}
	messages := applyChecksFilteredByFileOnArchiveFileList(context.Background(), sink, limitsOf(config.Config{}),
		[]PlanEntry{flaky, healthy}, []model.File{archive})
	assertPanicDiagnostic(t, sink.logger.Drain())

	count := map[string]int{}
	for _, m := range messages {
		count[m.Content]++
	}
	if count["flaky ran"] != 0 || count["healthy ran"] != 10 || count[archivePanicReason] != 1 || len(messages) != 11 {
		t.Errorf("want the healthy check on all 10 members and one note for flaky, got %v", count)
	}
}

// TestStreamListMemberPanicKeepsNameChecks is D9 on the fused tar.gz walk: the
// member check that panics gets its one note, the name checks keep theirs.
func TestStreamListMemberPanicKeepsNameChecks(t *testing.T) {
	panicking := mockEntry("panicking", func(model.File) []model.Message {
		panic("boom: simulated check bug")
	})
	healthy := mockEntry("healthy", func(file model.File) []model.Message {
		return []model.Message{{Content: "healthy ran", Source: file}}
	})
	archive := model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", IsArchive: true}

	sink := &diagSink{logger: &model.Logger{}}
	messages := applyChecksFilteredByFileOnArchive(context.Background(), sink, limitsOf(config.Config{}),
		[]PlanEntry{healthy}, []PlanEntry{panicking}, []model.File{archive})
	assertPanicDiagnostic(t, sink.logger.Drain())

	count := map[string]int{}
	for _, m := range messages {
		count[m.TestName+": "+m.Content]++
	}
	if count["healthy: healthy ran"] != 3 || count["panicking: "+archivePanicReason] != 1 || len(messages) != 4 {
		t.Errorf("want the name check on all 3 members and one note for the member check, got %v", count)
	}
}

// TestArchiveFileListPanicSkipSurvivesCancel pins that a cancel arriving with
// the panic still leaves the folded skip: the member walk stops, it does not
// drop what it has collected.
func TestArchiveFileListPanicSkipSurvivesCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	panicking := mockEntry("panicking", func(model.File) []model.Message {
		cancel()
		panic("boom: simulated check bug")
	})
	archive := model.File{Path: "../testdata/archives/ten_valid_files.zip", Name: "ten_valid_files.zip", IsArchive: true}

	messages := applyChecksFilteredByFileOnArchiveFileList(ctx, &diagSink{}, limitsOf(config.Config{}),
		[]PlanEntry{panicking}, []model.File{archive})
	if skips := panicSkips(messages); len(skips) != 1 {
		t.Fatalf("expected the panicking check's skip despite the cancel, got %v", messages)
	}
}

// TestArchiveGuardPanicSkipsEveryCheckOfThePass drives each whole-archive guard
// into its recover path. Every check of the pass is acknowledged once on the
// archive, including one listed in both entry lists of the fused walk.
func TestArchiveGuardPanicSkipsEveryCheckOfThePass(t *testing.T) {
	// A nil rule panics in (*BoundRule).Match, called by matchRules
	// while archiveFileListMemberChecks selects the checks for a member -
	// before safeRunCheck runs, so only the whole-archive guard can recover it.
	// It sits in file-list entries only: the member phase's own selection would
	// hit it outside any guard.
	broken := mockEntry("broken", nil)
	broken.Rules = []*BoundRule{nil}
	healthy := mockEntry("healthy", func(model.File) []model.Message { return nil })
	memberOnly := mockEntry("memberOnly", func(model.File) []model.Message { return nil })

	tests := []struct {
		name    string
		archive model.File
		run     func(sink *diagSink, archive model.File) []model.Message
		want    []string
	}{
		{
			name:    "file-list pass",
			archive: model.File{Path: "../testdata/archives/test.zip", Name: "test.zip", IsArchive: true},
			run: func(sink *diagSink, archive model.File) []model.Message {
				return applyChecksFilteredByFileOnArchiveFileList(context.Background(), sink, limitsOf(config.Config{}),
					[]PlanEntry{broken, healthy}, []model.File{archive})
			},
			want: []string{"broken", "healthy"},
		},
		{
			name:    "stream-list pass",
			archive: model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", IsArchive: true},
			run: func(sink *diagSink, archive model.File) []model.Message {
				return applyChecksFilteredByFileOnArchive(context.Background(), sink, limitsOf(config.Config{}),
					[]PlanEntry{broken, healthy}, []PlanEntry{healthy, memberOnly}, []model.File{archive})
			},
			want: []string{"broken", "healthy", "memberOnly"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sink := &diagSink{logger: &model.Logger{}}
			messages := tt.run(sink, tt.archive)
			assertPanicDiagnostic(t, sink.logger.Drain())

			if len(messages) != len(tt.want) {
				t.Fatalf("expected one skip per distinct check %v, got %v", tt.want, messages)
			}
			for _, check := range tt.want {
				if !slices.ContainsFunc(messages, func(m model.Message) bool { return m.TestName == check }) {
					t.Errorf("expected a skip of %s, got %v", check, messages)
				}
			}
			for _, m := range messages {
				assertPanicSkip(t, m, m.TestName, tt.archive, archivePanicReason)
			}
		})
	}
}

// TestRunItemsRejectsNilSink pins the runner's guard: without a sink the
// first recovered panic would nil-dereference inside a deferred recover, which
// no recover catches.
func TestRunItemsRejectsNilSink(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("runItems accepted a nil sink")
		}
	}()
	runItems(context.Background(), nil, nil, 1, nil)
}
