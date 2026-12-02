package checks

import (
	"context"

	"github.com/eawag-rdm/pc/model"
)

// Result is one run's output: what the checks found, and what happened to the
// scan while finding it.
type Result struct {
	// Messages are the findings, metadata checks first (see Run).
	Messages []model.Message
	// Diagnostics are the run's operator-facing notes, in the order they were
	// emitted: what the collectors reported before Run, then the scan's, then
	// the verdicts on the rule configuration.
	Diagnostics []model.Diagnostic
	// PDFFiles is the run's PDF list (applyAllChecks says in which
	// order). It belongs to this run alone: nothing carries it across runs.
	PDFFiles []model.File
	// Transient reports whether any of Messages records something the scan
	// could not read this time, which makes the result unfit for a cache.
	// A message a caller appends afterwards is not counted.
	Transient bool
}

// Run is the single entry point for the checks, shared by the CLI and the
// server. md and progress may be nil. A cancelled ctx gives a partial result
// without a marker: the caller reads ctx.Err().
func Run(ctx context.Context, logger *model.Logger, plan *Plan, files []model.File, md *CKANMetadata, progress ProgressCallback) Result {
	messages := RunMetadataChecks(md)
	fileMessages, diagnostics, pdfs := applyAllChecks(ctx, logger, plan, files, progress)
	messages = append(messages, fileMessages...)
	return Result{
		Messages:    messages,
		Diagnostics: diagnostics,
		PDFFiles:    pdfs,
		Transient:   model.AnyTransient(messages),
	}
}
