package checks

import (
	"context"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// The limits benchmarks: the workloads a RAM pool, a junk-folder test and a
// batched secrets scan would change, so a branch that adds one compares
// against the same numbers.

// benchLimitsResult keeps the engine's result live.
var benchLimitsResult Result

// benchNameChecks are the checks that only read names. A workload that
// measures the content path switches them off, so their cost does not hide it.
var benchNameChecks = []string{"IsValidName", "HasOnlyASCII", "HasNoWhiteSpace", "HasFileNameSpecialChars", "IsFileNameTooLong"}

// benchKeywordSpec is the keyword rule the limits workloads carry, in its
// default scopes (top-level files and archive members).
func benchKeywordSpec() config.RuleSpec {
	return config.RuleSpec{Name: "IsFreeOfKeywords", Check: "IsFreeOfKeywords", Enabled: true, Params: []map[string]interface{}{
		{"keywords": []string{"password"}, "info": "Possible credentials in file"},
	}}
}

// benchLimitsPlan compiles rules (plus the anchored checks) under general.
// nameChecks false declares every name check disabled.
func benchLimitsPlan(b *testing.B, general config.GeneralConfig, nameChecks bool, rules ...config.RuleSpec) *Plan {
	b.Helper()
	if !nameChecks {
		for _, name := range benchNameChecks {
			rules = append(rules, config.RuleSpec{Name: name, Check: name, Enabled: false})
		}
	}
	cfg := withRequiredAnchors(config.Config{General: &general, Rules: rules})
	return benchPipelinePlan(b, cfg)
}

// benchRun runs the engine over files once per iteration and returns the last
// result.
func benchRun(b *testing.B, plan *Plan, files []model.File) Result {
	b.Helper()
	b.ReportAllocs()
	for b.Loop() {
		benchLimitsResult = Run(context.Background(), &model.Logger{}, plan, files, nil, nil)
	}
	return benchLimitsResult
}

// countFindings counts the findings (not skips) of check in msgs.
func countFindings(msgs []model.Message, check string) int {
	n := 0
	for _, m := range msgs {
		if m.TestName == check && !m.Skipped {
			n++
		}
	}
	return n
}

// requireNoSkips fails b when the run skipped anything: an archive or file
// refused by a limit measures the refusal, not the work.
func requireNoSkips(b *testing.B, msgs []model.Message) {
	b.Helper()
	for _, m := range msgs {
		if m.Skipped {
			b.Fatalf("unexpected skip - the benchmark measures a refusal: %s", m.Content)
		}
	}
}

// BenchmarkArchiveZip1000 runs the engine over one 1000-member zip, alone (names) and
// with the keyword content walk (keywords). The name walk must reach the name checks.
func BenchmarkArchiveZip1000(b *testing.B) {
	files := []model.File{benchArchiveFile(b)}

	b.Run("names", func(b *testing.B) {
		badName := config.RuleSpec{Name: "IsValidName", Check: "IsValidName", Enabled: true, Params: []map[string]interface{}{
			{"disallowed_names": []string{"report_0007.txt"}},
		}}
		plan := benchLimitsPlan(b, config.GeneralConfig{}, true, badName)
		res := benchRun(b, plan, files)
		requireNoSkips(b, res.Messages)
		if got := countFindings(res.Messages, "IsValidName"); got != 1 {
			b.Fatalf("%d IsValidName findings, want 1 - the name checks did not see the members", got)
		}
	})
	b.Run("keywords", func(b *testing.B) {
		plan := benchLimitsPlan(b, config.GeneralConfig{}, true, benchKeywordSpec())
		res := benchRun(b, plan, files)
		requireNoSkips(b, res.Messages)
		// benchArchiveFile puts "password" in one member in five.
		if got := countFindings(res.Messages, "IsFreeOfKeywords"); got != benchArchiveMembers/5 {
			b.Fatalf("%d keyword findings, want %d - the benchmark measures the wrong thing", got, benchArchiveMembers/5)
		}
	})
}
