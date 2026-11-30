package output

import (
	"fmt"
	"strings"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
)

// PriorityCounts is the findings per level on one line, e.g. "Must fix 0,
// Should fix 2, Recommended to fix 0". wrap, when not nil, styles each
// level's part.
func PriorityCounts(counts []report.PriorityCount, wrap func(model.Priority, string) string) string {
	parts := make([]string, len(counts))
	for i, pc := range counts {
		parts[i] = fmt.Sprintf("%s %d", pc.Priority.Label(), pc.Findings)
		if wrap != nil {
			parts[i] = wrap(pc.Priority, parts[i])
		}
	}
	return strings.Join(parts, ", ")
}
