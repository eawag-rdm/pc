package checks

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// errAfter reports itself cancelled from the n-th Err() call on. A scan walks
// an archive in ONE goroutine, so counting the cancellation points it passes
// cuts the scan at an exact place - where a deadline would race the machine.
type errAfter struct {
	context.Context
	calls int
	limit int
}

func (c *errAfter) Err() error {
	c.calls++
	if c.calls > c.limit {
		return context.Canceled
	}
	return nil
}

// TestKeywordScanStopsOnCancellation pins the ctx exits of the keyword scan
// - the archive-member walk and the body-entry loop - through the exported
// RunFile contract.
func TestKeywordScanStopsOnCancellation(t *testing.T) {
	cfg, err := config.LoadConfig("../testdata/test_config.toml")
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}
	for i := range cfg.Rules {
		if cfg.Rules[i].Check == "IsFreeOfKeywords" {
			cfg.Rules[i].Include, cfg.Rules[i].Exclude = nil, nil
		}
	}

	// Five small members, each holding the keyword "password", so a cut between
	// members is observable as a shorter finding list.
	var members []testkit.Member
	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt", "e.txt"} {
		members = append(members, testkit.Member{name, "the password of " + name + "\n"})
	}
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "five.zip"), members...)
	archive := model.File{Path: path, Name: "five.zip", DisplayName: "five.zip", IsArchive: true}
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", *cfg, ScopeArchiveMember)

	findings := func(ctx context.Context) []string {
		var out []string
		for _, message := range def.RunFile(ctx, archive, ScopeArchiveMember, batch, rules) {
			if message.Skipped {
				continue // iterator acknowledgements are not findings
			}
			out = append(out, message.Content)
		}
		return out
	}

	full := findings(context.Background())
	if len(full) < 2 {
		t.Fatalf("fixture must yield findings from at least two members for the cut to be observable, got %v", full)
	}
	expected := make(map[string]int, len(full))
	for _, finding := range full {
		expected[finding]++
	}

	// One cancellation point per member plus one per (keyword set, body entry);
	// this bound clears the fixture's members with room for more keyword sets.
	sawStrictSubset := false
	for limit := 1; limit <= 4*len(full)+16; limit++ {
		got := findings(&errAfter{Context: context.Background(), limit: limit})
		if len(got) > len(full) {
			t.Fatalf("cut at %d produced MORE findings (%d) than the uncancelled scan (%d)", limit, len(got), len(full))
		}
		seen := make(map[string]int, len(got))
		for _, finding := range got {
			seen[finding]++
			if seen[finding] > expected[finding] {
				t.Errorf("cut at %d invented a finding absent from the full scan: %q", limit, finding)
			}
			if strings.Contains(strings.ToLower(finding), "context canceled") {
				t.Errorf("cut at %d surfaced cancellation as a finding: %q", limit, finding)
			}
		}
		if len(got) > 0 && len(got) < len(full) {
			sawStrictSubset = true
		}
	}
	if !sawStrictSubset {
		t.Fatal("no cut yielded a strict non-empty subset: the ctx.Err() exits in the archive walk and the keyword scan are unobservable, so deleting them would keep this suite green")
	}

	// The strict subset above proves the SCAN stops finding; it does not prove
	// the WALK stops, because a scan that returns nothing per member looks the
	// same from the findings.
	units := 0
	for _, rule := range rules {
		units += len(rule.units)
	}
	walkStopBudget := 3*units + 1
	cut := &errAfter{Context: context.Background(), limit: 1}
	findings(cut)
	if cut.calls > walkStopBudget {
		t.Errorf("the archive walk consulted ctx %d times after being cancelled at its first member (budget %d for %d units): it kept walking instead of breaking out", cut.calls, walkStopBudget, units)
	}
}
