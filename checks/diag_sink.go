package checks

import (
	"github.com/eawag-rdm/pc/model"
)

// diagSink is the diagnostic state of one scan: the run's logger, the rule
// report and the PDF list. A sink is never nil.
type diagSink struct {
	logger *model.Logger
	rules  *ruleReport
	pdfs   fileTracker
}
