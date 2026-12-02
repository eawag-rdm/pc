package checks

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// TestDiagnosticsSurviveCancellation covers the one behaviour the run's
// logger actually risks: a diagnostic emitted by a worker during a run that
// is being cancelled must still come back.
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

// assertPanicDiagnostic fails unless the panic notice is among diags.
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

// TestArchiveGuardPanicSkipsEveryCheckOfThePass drives each whole-archive guard
// into its recover path. Every check of the pass is acknowledged once on the
// archive, including one listed in both entry lists of the fused walk.
func TestArchiveGuardPanicSkipsEveryCheckOfThePass(t *testing.T) {
	// A nil rule panics in (*BoundRule).Match, called by matchRules while
	// archiveFileListMemberChecks selects the checks for a member - before
	// safeRunCheck runs, so only the whole-archive guard can recover it.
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
