package checks

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// The rule-fanout benchmarks: one keyword parameter set versus three, over
// the three acquisition paths (text file, archive members, PDF).

var benchMsgSink int

// benchKeywordGroups are three disjoint keyword sets shaped like the shipped
// configs: literal strings, a handful each.
var benchKeywordGroups = [][]string{
	{"password", "id_rsa", "secret_token"},
	{"Q:", "/Users/", `C:\Users\`},
	{"admin", "root", "superuser"},
}

var benchKeywordInfos = []string{
	"Possible credentials in file",
	"Possible internal information in file",
	"Administrative accounts detected",
}

// benchKeywordSecondSet is a second param set on the first rule, as the shipped configs use.
// "credential" hits the same archive members as "password", so those carry two findings.
var benchKeywordSecondSet = []string{"credential", "passphrase"}

const benchKeywordSecondInfo = "Possible credential material in file"

// benchGeneral is the scan-limits config every rule below binds.
func benchGeneral() *config.GeneralConfig {
	return &config.GeneralConfig{
		MaxFileSize:           1 << 30,
		MaxUnpackedSize:       100 * 1024 * 1024,
		MaxArchiveMemberCount: 2000,
		MaxPDFPages:           10,
		MaxPDFFileSize:        1024 * 1024,
	}
}

// benchKeywordRules binds n keyword rules for one scope, one keyword group
// each - the fanout the gate is stated over. They share one acquisition per
// (file, check).
func benchKeywordRules(b *testing.B, n int, scope Scope) (CheckType, *Batch, []*BoundRule) {
	b.Helper()
	specs := make([]config.RuleSpec, 0, n)
	for i := 0; i < n; i++ {
		sets := []map[string]interface{}{
			{"keywords": benchKeywordGroups[i], "info": benchKeywordInfos[i]},
		}
		if i == 0 {
			sets = append(sets, map[string]interface{}{
				"keywords": benchKeywordSecondSet, "info": benchKeywordSecondInfo,
			})
		}
		specs = append(specs, config.RuleSpec{
			Name:    benchKeywordInfos[i],
			Check:   "IsFreeOfKeywords",
			Enabled: true,
			Params:  sets,
		})
	}
	def, rules, batch := bindTestRule(b, "IsFreeOfKeywords", config.Config{General: benchGeneral(), Rules: specs}, scope)
	if len(rules) != n {
		b.Fatalf("expected %d bound rules in scope %s, got %d", n, scope, len(rules))
	}
	return def, batch, rules
}

// benchTextBody builds ~256 KiB of realistic prose lines, seeded with exactly
// one hit for each of the three keyword groups so every set takes both the scan
// and the report path.
func benchTextBody() []byte {
	var b strings.Builder
	b.Grow(300 * 1024)
	line := "2026-08-11T09:14:22Z sensor=alpha site=lake_zurich depth_m=12.5 temperature_c=8.71 conductivity=284 status=ok\n"
	for b.Len() < 256*1024 {
		switch {
		case b.Len() > 60*1024 && b.Len() < 60*1024+len(line):
			b.WriteString("note: connect with password=hunter2 before the run\n")
		case b.Len() > 140*1024 && b.Len() < 140*1024+len(line):
			b.WriteString("note: source copied from /Users/rdm/staging/raw\n")
		case b.Len() > 210*1024 && b.Len() < 210*1024+len(line):
			b.WriteString("note: ingest performed by the admin account\n")
		}
		b.WriteString(line)
	}
	return []byte(b.String())
}

func benchTextFile(b *testing.B) model.File {
	b.Helper()
	path := filepath.Join(b.TempDir(), "measurements.txt")
	testkit.WriteFile(b, path, benchTextBody())
	return model.ToFile(path, "measurements.txt", -1, "")
}

// benchArchiveMembers is the member count the archive gates are stated against.
const benchArchiveMembers = 1000

// benchArchiveFile writes a zip of benchArchiveMembers small text members, one
// in five carrying a keyword hit.
func benchArchiveFile(b *testing.B) model.File {
	b.Helper()
	body := "station report, 240 bytes of otherwise unremarkable text about the sampling campaign and its instruments; " +
		"the numbers below are placeholders for the real series and exist only to give the scanner something to read.\n"
	members := make([]testkit.Member, 0, benchArchiveMembers)
	for i := 0; i < benchArchiveMembers; i++ {
		name := fmt.Sprintf("campaign/site_%03d/report_%04d.txt", i%20, i)
		content := body
		switch i % 5 {
		case 0:
			content += "credential note: password rotated last week\n"
		case 1:
			content += "path note: staged under /Users/rdm/incoming\n"
		case 2:
			content += "account note: uploaded by admin\n"
		}
		members = append(members, testkit.Member{name, content})
	}
	path := testkit.WriteZip(b, filepath.Join(b.TempDir(), "campaign.zip"), members...)
	return model.ToFile(path, "campaign.zip", -1, "")
}

func benchmarkIsFreeOfKeywords(b *testing.B, ruleCount int) {
	file := benchTextFile(b)
	def, batch, rules := benchKeywordRules(b, ruleCount, ScopeFile)

	b.ReportAllocs()
	for b.Loop() {
		msgs := def.RunFile(context.Background(), file, ScopeFile, batch, rules)
		if len(msgs) != ruleCount {
			b.Fatalf("expected one finding per rule, got %d for %d", len(msgs), ruleCount)
		}
		benchMsgSink += len(msgs)
	}
}

func BenchmarkIsFreeOfKeywordsRules3(b *testing.B) { benchmarkIsFreeOfKeywords(b, 3) }

// benchStreamFile writes a text file of at least size bytes, past streamChunkSize, so the
// keyword scan takes the chunked path. nonASCII plants a valid UTF-8 'ä' every ~100 KiB.
func benchStreamFile(b *testing.B, size int, nonASCII bool) model.File {
	b.Helper()
	body := benchTextBody()
	var buf bytes.Buffer
	for buf.Len() <= size {
		if !nonASCII {
			buf.Write(body)
			continue
		}
		for off := 0; off < len(body); off += 100 * 1024 {
			buf.Write(body[off:min(off+100*1024, len(body))])
			buf.WriteString("ä\n")
		}
	}
	path := filepath.Join(b.TempDir(), "series.txt")
	testkit.WriteFile(b, path, buf.Bytes())
	return model.ToFile(path, "series.txt", -1, "")
}

// benchmarkIsFreeOfKeywordsStream is the gate on the STREAMED acquisition: the
// file is read once however many rules scan it, and the per-chunk wrappers the
// rules are handed are allocated once for the whole file.
func benchmarkIsFreeOfKeywordsStream(b *testing.B, ruleCount, size int, nonASCII bool) {
	file := benchStreamFile(b, size, nonASCII)
	def, batch, rules := benchKeywordRules(b, ruleCount, ScopeFile)

	b.ReportAllocs()
	for b.Loop() {
		msgs := def.RunFile(context.Background(), file, ScopeFile, batch, rules)
		if len(msgs) != ruleCount {
			b.Fatalf("expected one deduplicated finding per rule, got %d for %d", len(msgs), ruleCount)
		}
		benchMsgSink += len(msgs)
	}
}

// The Large pair pins the size-INDEPENDENT acquisition budget: at 8 chunks
// the chunk count is ~6x the fixture above's, so a per-chunk allocation
// regression multiplies here while staying invisible at two chunks.
func BenchmarkIsFreeOfKeywordsStreamLarge(b *testing.B) {
	benchmarkIsFreeOfKeywordsStream(b, 1, 8*streamChunkSize, false)
}

func benchmarkIsArchiveFreeOfKeywords(b *testing.B, ruleCount int) {
	file := benchArchiveFile(b)
	def, batch, rules := benchKeywordRules(b, ruleCount, ScopeArchiveMember)

	// Each keyword group hits benchArchiveMembers/5 members once; the first
	// rule's second set hits the group-0 members again, so those members carry
	// two findings for one rule.
	want := (ruleCount + 1) * (benchArchiveMembers / 5)
	b.ReportAllocs()
	for b.Loop() {
		msgs := def.RunFile(context.Background(), file, ScopeArchiveMember, batch, rules)
		if len(msgs) != want {
			b.Fatalf("expected %d findings, got %d - the benchmark measures the wrong thing", want, len(msgs))
		}
		benchMsgSink += len(msgs)
	}
}

func BenchmarkIsArchiveFreeOfKeywordsRules3(b *testing.B) { benchmarkIsArchiveFreeOfKeywords(b, 3) }

// benchNameFiles is a data publication's order of magnitude, and enough
// names that one pass outweighs the timer.

// TestArchiveBudgetIndependentOfRuleCount pins that an archive is opened and walked once per
// file and check, so its member cap and unpack limit count once however many rules match.
func TestArchiveBudgetIndependentOfRuleCount(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "budget.zip"),
		testkit.Member{"small_a.txt", "password in a small member\n"},
		testkit.Member{"small_b.txt", "/Users/rdm in a small member\n"},
		testkit.Member{"big_a.txt", strings.Repeat("x", 4096)},
		testkit.Member{"big_b.txt", strings.Repeat("y", 4096)},
	)
	archive := model.ToFile(path, "budget.zip", -1, "")

	// A member cap of 1KB leaves the two big members unscanned, so the iterator
	// records one skip acknowledgement each - the per-archive budget made
	// visible.
	general := benchGeneral()
	general.MaxFileSize = 1024

	def, _ := NewRegistry().lookup("IsFreeOfKeywords")
	count := func(ruleCount int) (skips, findings int) {
		rules := make([]*BoundRule, 0, ruleCount)
		for i := 0; i < ruleCount; i++ {
			rule, err := def.Bind(config.RuleSpec{
				Name:  benchKeywordInfos[i],
				Check: "IsFreeOfKeywords",
				Params: []map[string]interface{}{
					{"keywords": benchKeywordGroups[i], "info": benchKeywordInfos[i]},
				},
			}, general)
			if err != nil {
				t.Fatalf("bind rule %d: %v", i, err)
			}
			rules = append(rules, rule)
		}
		batch := mergedBatch(t, general, rules...)
		for _, m := range def.RunFile(context.Background(), archive, ScopeArchiveMember, batch, rules) {
			if m.Skipped {
				skips++
			} else {
				findings++
			}
		}
		return skips, findings
	}

	oneSkips, oneFindings := count(1)
	if oneSkips == 0 || oneFindings == 0 {
		t.Fatalf("fixture must produce both skips and findings, got %d/%d", oneSkips, oneFindings)
	}
	threeSkips, threeFindings := count(3)
	if threeSkips != oneSkips {
		t.Errorf("skip acknowledgements must not scale with the rule count: %d with 1 rule, %d with 3", oneSkips, threeSkips)
	}
	if threeFindings <= oneFindings {
		t.Errorf("more rules must find more, got %d with 1 rule and %d with 3", oneFindings, threeFindings)
	}
}
