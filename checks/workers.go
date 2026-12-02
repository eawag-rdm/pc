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

	// Run, when non-nil, is the item's whole processing; the fields above only
	// name its subject. It carries its own panic guard.
	Run func(context.Context, model.File) []model.Message
}

// runItems runs one phase's items inline or pooled; none starts once ctx is
// done, and it returns after every worker exited. tick must not panic; sink
// must not be nil (a second panic in recover is uncaught).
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

func logPanic(sink *diagSink, what string, file *model.File, recovered interface{}) {
	log.Printf("%s panicked: %v\n%s", what, recovered, debug.Stack())
	sink.logger.Log(model.DiagError, file, "%s failed: internal error", what)
}

// safeRun is the canonical panic guard around check execution: it runs fn and
// converts a panic into a logged failure instead of letting it propagate.
func safeRun(sink *diagSink, what string, file *model.File, fn func() []model.Message) (messages []model.Message, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(sink, what, file, r)
			messages, panicked = nil, true
		}
	}()
	return fn(), false
}

// panicSkip notes check name as skipped on source after a panic; members
// says it panicked on an archive's members. Not Transient: a panic is a verdict.
func panicSkip(source model.Source, name string, members bool) model.Message {
	c := model.Cause{Reason: model.ReasonInternal, Name: name}
	if members {
		c.Level = model.CauseMember
	}
	m := model.NewSkip(source, model.CheckRun, c)
	m.TestName = name
	return m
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

// safeRunCheck runs one check over one file and stamps its name on the
// messages; a panic yields one skip of the check for the file. Label and skip
// are built only on panic: up front they would allocate on every check.
func safeRunCheck(ctx context.Context, sink *diagSink, entry PlanEntry, file model.File, scope Scope) (messages []model.Message, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			logPanic(sink, "Check "+entry.Def.Name+" on file '"+file.Name+"'", &file, r)
			messages = []model.Message{panicSkip(file, entry.Def.Name, scope == ScopeArchiveMember)}
			panicked = true
		}
	}()
	if !entry.Def.Scopes.has(scope) {
		// Wrong-phase dispatch would silently swap the acquisition (a file's own
		// content for an archive's members). The guard is one bit test; safeRun's
		// recover turns it into a logged internal error rather than bad results.
		panic("check " + entry.Def.Name + " does not serve scope " + scope.String())
	}
	return stampTestName(entry.Def.RunFile(ctx, file, scope, entry.Batch, entry.Rules), entry.Def.Name), false
}
