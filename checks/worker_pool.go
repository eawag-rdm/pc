package checks

import (
	"context"
	"log"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eawag-rdm/pc/model"
)

// workItem represents a unit of work to be processed: one file with the checks
// that matched it, each carrying its own matched rules.
type workItem struct {
	File   model.File
	Scope  Scope
	Checks []PlanEntry

	// Run, when non-nil, is the item's whole processing and the fields above
	// only name its subject: the runner calls it with File instead of running
	// Checks over File. An archive of the file-list phase, and a stream-list
	// archive of the member phase (one routine owning both of its scopes), enter
	// the runner this way, so its worker cap governs every extraction a phase
	// runs. One Run serves every item of a phase, so an item costs no closure.
	// It carries its own panic guard, like every other body that runs on a
	// worker goroutine.
	Run func(context.Context, model.File) []model.Message
}

// runItems is the one runner of every phase: it runs items and collects their
// messages. With fewer than two workers (or items) it runs them in order on the
// caller's goroutine; otherwise up to workers goroutines take the next item from
// a shared counter and the caller collects their messages in completion order,
// so the order varies between runs.
//
// Cancellation is checked before each item: once ctx is done no item starts,
// the items already running finish, and their messages are kept - a partial set
// by design. runItems returns only after every worker has exited, so nothing it
// started outlives it.
//
// tick, when non-nil, reports how many items have completed. It runs on the
// caller's goroutine, so it needs no synchronisation. Inline, it reports every
// item. Pooled, two gates keep it off the result path: a counter that admits
// every len/100th item (the cheap pre-filter, under 200 admissions per pass
// however large it is) and, behind it, a 50 ms wall clock - so it fires at most
// ~20 times a second however short the pass is. On a pass that runs to
// completion the last item ticks with both gates bypassed, so the caller's final
// report is exact; a cancelled pass completes fewer items, so that tick never
// fires and the last report undercounts - partial by design, like the messages.
// tick must not panic: a panic would leave the workers blocked on the result
// channel, so callers guard their callback - ApplyAllChecks does.
//
// sink must not be nil: a recovered panic reports to it from a deferred
// recover, where a nil dereference is a second panic that no recover catches.
func runItems(ctx context.Context, sink *diagSink, items []workItem, workers int, tick func(int)) []model.Message {
	if sink == nil {
		panic("checks: runItems requires a diagnostics sink")
	}
	if len(items) == 0 {
		return nil
	}
	var messages []model.Message
	if workers = min(workers, len(items)); workers < 2 {
		for i, item := range items {
			// Stop between items once the deadline fired / the caller cancelled
			// (coarse-grained: an item in progress finishes).
			if ctx.Err() != nil {
				break
			}
			messages = append(messages, runItem(ctx, sink, item)...)
			if tick != nil {
				tick(i + 1)
			}
		}
		return messages
	}

	results := make(chan []model.Message, workers)
	var next atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for {
				i := next.Add(1) - 1
				if i >= int64(len(items)) || ctx.Err() != nil {
					return
				}
				results <- runItem(ctx, sink, items[i])
			}
		})
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	collected := 0
	stride := max(1, len(items)/100) // count gate: a running counter, no per-result divide
	nextTick := stride
	var lastTick time.Time
	for result := range results {
		messages = append(messages, result...)
		collected++
		if tick == nil {
			continue
		}
		if collected == len(items) {
			tick(collected) // the final report must be exact
		} else if collected >= nextTick {
			nextTick += stride
			// Count alone fires 100-199 times regardless of duration, which on a
			// millisecond pass is thousands of redraws a second, each stalling
			// this loop and back-pressuring the workers. Rate-limit by wall clock.
			if now := time.Now(); now.Sub(lastTick) > 50*time.Millisecond {
				lastTick = now
				tick(collected)
			}
		}
	}
	return messages
}

// runItem applies all checks to a single file, or runs the item's own routine
// where it brought one. All checks of one file run in the same goroutine, one
// after the other, so they never read the same file at once.
func runItem(ctx context.Context, sink *diagSink, item workItem) []model.Message {
	if item.Run != nil {
		return item.Run(ctx, item.File)
	}

	var allMessages []model.Message
	for _, entry := range item.Checks {
		messages, _ := safeRunCheck(ctx, sink, entry, item.File, item.Scope)
		allMessages = append(allMessages, messages...)
	}
	return allMessages
}

// logPanic reports a recovered check panic. The panic value and stack go to
// stderr for the operator; the run's logger gets only a short, path-free notice -
// tagged with file (nil for none) when the failure concerns one file, so the
// server can acknowledge that file as unscanned.
func logPanic(sink *diagSink, what string, file *model.File, recovered interface{}) {
	log.Printf("%s panicked: %v\n%s", what, recovered, debug.Stack())
	sink.logger.Log(model.DiagError, file, "%s failed: internal error", what)
}

// safeRun is the canonical panic guard around check execution: it runs fn and
// converts a panic into a logged failure instead of letting it propagate. A
// panic in a pool goroutine is not covered by any request-level recover, so
// without this a single buggy check (or unreadable/crafted archive) kills the
// whole process. On a panic fn's messages are discarded and panicked is set;
// the caller acknowledges the checks that could not finish.
func safeRun(sink *diagSink, what string, file *model.File, fn func() []model.Message) (messages []model.Message, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(sink, what, file, r)
			messages, panicked = nil, true
		}
	}()
	return fn(), false
}

const (
	// checkPanicReason acknowledges a check that panicked on its subject.
	checkPanicReason = "Skipped: the check failed with an internal error."
	// archivePanicReason acknowledges a check that panicked on an archive's
	// members, telling it apart from a panic on the archive itself.
	archivePanicReason = "Skipped: the check failed with an internal error on the archive members."
)

// panicSkip acknowledges check name as skipped on source after a panic. A panic
// is treated as a verdict, not a read failure, so the skip is not Transient and
// is cached. Call it only from a panic branch.
func panicSkip(source model.Source, name, reason string) model.Message {
	skip := model.Skip(source, reason)
	skip.TestName = name
	return skip
}

// stampTestName names the check that produced messages on each of them. It is
// the one place a check's returned messages get their TestName: safeRunCheck
// and the repository phase call it on what a check returns.
func stampTestName(messages []model.Message, name string) []model.Message {
	for i := range messages {
		messages[i].TestName = name
	}
	return messages
}

// safeRunCheck is safeRun specialized for one check over one file. It returns
// the check's messages stamped with its name; a panic yields one skip of the
// check for file as passed. Its panic label and skip are built inside the
// recover branch, not handed in: building them up front costs a string and an
// allocation for every check that did NOT panic - which is every check, on
// every file.
func safeRunCheck(ctx context.Context, sink *diagSink, entry PlanEntry, file model.File, scope Scope) (messages []model.Message, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(sink, "Check "+entry.Def.Name+" on file '"+file.Name+"'", &file, r)
			messages = []model.Message{panicSkip(file, entry.Def.Name, checkPanicReason)}
			panicked = true
		}
	}()
	if !entry.Def.Scopes.Has(scope) {
		// Wrong-phase dispatch would silently swap the acquisition (a file's own
		// content for an archive's members). The guard is one bit test; safeRun's
		// recover turns it into a logged internal error rather than bad results.
		panic("check " + entry.Def.Name + " does not serve scope " + scope.String())
	}
	return stampTestName(entry.Def.RunFile(ctx, file, scope, entry.Batch, entry.Rules), entry.Def.Name), false
}
