package metadata

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/sources"
)

func loadResult(t *testing.T, file string) *sources.Package {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("../../testdata", file))
	if err != nil {
		t.Fatalf("read fixture %s: %v", file, err)
	}
	var doc struct{ Result *sources.Package }
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse fixture %s: %v", file, err)
	}
	if doc.Result == nil {
		t.Fatalf("fixture %s missing 'result' object", file)
	}
	return doc.Result
}

func countByTest(msgs []model.Message) map[string]int {
	out := map[string]int{}
	for _, m := range msgs {
		out[m.Check]++
	}
	return out
}

// TestPackageFixtures counts the findings per check on two real packages.
func TestPackageFixtures(t *testing.T) {
	cases := []struct {
		name     string
		file     string
		entities int // 1 package + its resources
		want     map[string]int
	}{
		{
			// First author without email; usage_contact missing (reviewed_by is set);
			// status "complete", every resource public; title "Data for: ...".
			"complete package", "test_ckan_metadata.json", 3,
			map[string]int{"AuthorFormat": 1, "Required": 1, "Equals": 0, "TitleFormat": 0},
		},
		{
			// Title without "Data for: "; status "incomplete" + 6 resources
			// "same_organization"; reviewed_by empty; first author well-formed.
			"incomplete package", "package_show_incomplete.json", 8,
			map[string]int{"TitleFormat": 1, "Equals": 7, "Required": 1, "AuthorFormat": 0},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := FromCKAN(loadResult(t, tc.file))
			if len(m.Entities) != tc.entities {
				t.Fatalf("expected %d entities, got %d", tc.entities, len(m.Entities))
			}
			by := countByTest(Check(m))
			for check, want := range tc.want {
				if by[check] != want {
					t.Errorf("expected %d %s failures, got %d", want, check, by[check])
				}
			}
		})
	}
}
