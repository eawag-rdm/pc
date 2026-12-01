package checks

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// The limits benchmarks: the workloads a RAM pool, a junk-folder test and a
// batched secrets scan would change, so a branch that adds one compares
// against the same numbers. Every one runs the whole engine (Run), not one check: what those
// branches add sits in the dispatch and the walks, between the checks.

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

// benchSmallBody is about 2 KiB of log lines, the size of a small data file.
func benchSmallBody() string {
	line := "2026-08-11T09:14:22Z sensor=alpha site=lake_zurich depth_m=12.5 temperature_c=8.71 status=ok\n"
	return strings.Repeat(line, 2048/len(line)+1)[:2048]
}

// BenchmarkTopLevelFiles10000 is the per-file hot path of a RAM pool: 10,000
// top-level text files of 2 KiB, each read whole for the keyword rule, so a
// pool would take one reservation per file. Name checks are off: they never touch the
// pool and would only dilute the per-file read. One file in 100 holds a hit.
func BenchmarkTopLevelFiles10000(b *testing.B) {
	const fileCount = 10000
	dir := b.TempDir()
	body := benchSmallBody()
	files := make([]model.File, 0, fileCount)
	for i := range fileCount {
		content := body
		if i%100 == 0 {
			content = "password = hunter2\n" + body[:len(body)-19]
		}
		path := testkit.WriteFile(b, filepath.Join(dir, fmt.Sprintf("file_%05d.txt", i)), []byte(content))
		files = append(files, model.ToFile(path, "", -1, ""))
	}
	plan := benchLimitsPlan(b, config.GeneralConfig{}, false, benchKeywordSpec())

	res := benchRun(b, plan, files)
	requireNoSkips(b, res.Messages)
	if got := countFindings(res.Messages, "IsFreeOfKeywords"); got != fileCount/100 {
		b.Fatalf("%d keyword findings, want %d - the benchmark measures the wrong thing", got, fileCount/100)
	}
}

// BenchmarkArchiveZip1000 runs the engine over one 1000-member zip
// (benchArchiveFile, default limits): the member-name walk a junk-folder test
// would sit in, alone (names) and with the keyword rule's content walk
// (keywords). In names, IsValidName forbids one member's name, so the walk
// must reach the name checks.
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

// benchVenvFiles is the number of files below venv/ in benchVenvZip.
const benchVenvFiles = 20000

// benchVenvZip writes a zip with 100 data files and a venv/ folder (with its
// folder entry) of benchVenvFiles small Python files: the shape the
// junk-folder test drops.
func benchVenvZip(b *testing.B) model.File {
	b.Helper()
	module := "import os\n\n\ndef main():\n    return os.environ.get(\"HOME\")\n"
	members := make([]testkit.Member, 0, 102+benchVenvFiles)
	for i := range 100 {
		members = append(members, testkit.Member{fmt.Sprintf("data/obs_%03d.csv", i), "a,b\n1,2\n"})
	}
	members = append(members, testkit.Member{"venv/", ""})
	for i := range benchVenvFiles {
		members = append(members, testkit.Member{fmt.Sprintf("venv/lib/python3.12/site-packages/pkg_%03d/mod_%04d.py", i/100, i), module})
	}
	path := testkit.WriteZip(b, filepath.Join(b.TempDir(), "project.zip"), members...)
	return model.ToFile(path, "", -1, "")
}

// BenchmarkArchiveVenvZip runs the engine over benchVenvZip with the shipped
// junk rule (IsValidName forbidding "venv") and the keyword rule.
//
//   - default: the default limits. The 20,101 entries exceed
//     maxArchiveMemberCount (1000), so names and content are refused (the
//     assertion pins both refusals); a junk-folder test that drops the venv/
//     entries first changes that.
//   - all-members: maxArchiveMemberCount raised over the entry count, so
//     every entry is walked, name-checked and content-scanned - what
//     dropping the folder would save.
func BenchmarkArchiveVenvZip(b *testing.B) {
	files := []model.File{benchVenvZip(b)}
	junk := config.RuleSpec{Name: "IsValidName", Check: "IsValidName", Enabled: true, Params: []map[string]interface{}{
		{"disallowed_names": []string{"venv", "__pycache__", ".Rhistory"}},
	}}

	b.Run("default", func(b *testing.B) {
		plan := benchLimitsPlan(b, config.GeneralConfig{}, true, junk, benchKeywordSpec())
		res := benchRun(b, plan, files)
		// Exactly the two refusals, and no finding of either rule.
		var refused []string
		for _, m := range res.Messages {
			switch {
			case m.Skipped && strings.Contains(m.Content, "member count exceeds maximum (1000)"):
				refused = append(refused, m.TestName)
			case m.Skipped:
				b.Fatalf("unexpected skip: %s", m.Content)
			case m.TestName == "IsValidName" || m.TestName == "IsFreeOfKeywords":
				b.Fatalf("unexpected %s finding: %s", m.TestName, m.Content)
			}
		}
		if want := []string{"ArchiveFileList", "IsFreeOfKeywords"}; !slices.Equal(refused, want) {
			b.Fatalf("refusals by %v, want %v", refused, want)
		}
	})
	b.Run("all-members", func(b *testing.B) {
		plan := benchLimitsPlan(b, config.GeneralConfig{MaxArchiveMemberCount: 2 * benchVenvFiles}, true, junk, benchKeywordSpec())
		res := benchRun(b, plan, files)
		requireNoSkips(b, res.Messages)
		// The venv/ entry and every file below it.
		if got, want := countFindings(res.Messages, "IsValidName"), benchVenvFiles+1; got != want {
			b.Fatalf("%d IsValidName findings, want %d - the junk rule did not see venv/", got, want)
		}
	})
}

// BenchmarkArchiveZip1000Secrets runs the engine over a 1000-member zip with
// the secrets rule and the REAL scanner (betterleaks on PATH; skipped without
// it, failed when PC_REQUIRE_TOOLS=1): the staging into the temp folder that
// the batched scan changes, plus one scanner run. One member in 100 holds a
// GitHub token.
func BenchmarkArchiveZip1000Secrets(b *testing.B) {
	scanner := testkit.Tool(b, "betterleaks")
	// Built at run time, so the token literal never appears in the source.
	token := "gh" + "p_" + "8vK2mQ7xLpZ4wT9nB6cJ3hF5dS1gY0aE7uWq"
	body := benchSmallBody()[:512]
	members := make([]testkit.Member, 0, benchArchiveMembers)
	for i := range benchArchiveMembers {
		content := body
		if i%100 == 0 {
			content += "github_token = \"" + token + "\"\n"
		}
		members = append(members, testkit.Member{fmt.Sprintf("campaign/site_%03d/report_%04d.txt", i%20, i), content})
	}
	path := testkit.WriteZip(b, filepath.Join(b.TempDir(), "campaign.zip"), members...)
	files := []model.File{model.ToFile(path, "", -1, "")}
	secrets := config.RuleSpec{Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: true, Params: []map[string]interface{}{
		{"binary": scanner},
	}}
	plan := benchLimitsPlan(b, config.GeneralConfig{}, false, secrets)

	res := benchRun(b, plan, files)
	requireNoSkips(b, res.Messages)
	if got, want := countFindings(res.Messages, "IsFreeOfSecrets"), benchArchiveMembers/100; got != want {
		b.Fatalf("%d secrets findings, want %d - the scanner did not read every member", got, want)
	}
}
