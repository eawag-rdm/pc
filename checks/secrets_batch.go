package checks

import (
	"context"
	"errors"
	"log"
	"os"
	"runtime/debug"
	"time"

	"github.com/eawag-rdm/pc/model"
)

// The secrets scan's copies are scanned in batches: the spool keeps at most
// its budget of them, and a write that would pass it first has every rule's
// scanner run over the copies kept so far, which are then deleted (spool).
// What those batches find, and what they leave unscanned, waits in the
// rule's ruleScan for its repository phase, which scans the rest - the copies
// still kept, and the files scanned where they are - as its last batch and
// reports it all at once. The scanner judges each file on its own, so where
// the batches split changes no finding.

// defaultSpoolBudget is the temporary space of the secrets scan: a quarter of
// the default maxMemory (1 GiB). pc cannot tell whether the temp folder is
// RAM - in the container it is - so the copies always count as RAM.
const defaultSpoolBudget = (1 << 30) / 4

// spoolBudget is the most bytes of copies a run's secrets scan keeps at once.
// A method of the Plan, as the memory pool will set it from the run's limits.
func (p *Plan) spoolBudget() int64 { return defaultSpoolBudget }

// batchLoss is why a batch left a copy unscanned.
type batchLoss uint8

const (
	lossFailed   batchLoss = iota // the scanner failed
	lossTimedOut                  // the rule's time limit was spent
	lossLink                      // the copy could not be linked into the batch's folder
)

// errTimeSpent fails a scan that has none of its time limit left.
var errTimeSpent = errors.New("scanner time limit spent by the earlier batches")

// ruleScan is one secrets rule's share of the run's batches: how its scanner
// runs, and what the batches before its last one left it. Flushes run one at
// a time (spool.flushBatch), the secrets rules' repository phases one after
// another, and only once the phases before them have joined - a repository
// phase flushes too, on its own goroutine - so its fields need no lock.
type ruleScan struct {
	attrs *secretAttrs  // the rule's, by identity
	index int           // its place in the Session's scans and in a copy's wants
	own   []bool        // the wants of the copies its repository phase writes itself
	left  time.Duration // of its timeoutSeconds: what its scans have not spent
	done  bool          // its last batch has run: no flush scans for it any more
	spent bool          // errTimeSpent was logged: once is enough

	flushed  bool                 // an earlier batch held copies of it
	findings []secretFinding      // of the earlier batches, each naming the copy's path
	strays   []secretFinding      // of the earlier batches, naming a path no copy was linked at
	lost     map[string]batchLoss // the copies an earlier batch left unscanned, and why
	linkErr  error                // the first error linking a copy into an earlier batch's folder
}

// addScan adds the scan of the rule with attrs.
func (s *Session) addScan(attrs *secretAttrs) *ruleScan {
	i := len(s.scans)
	own := make([]bool, i+1)
	own[i] = true
	rs := &ruleScan{attrs: attrs, index: i, own: own, left: time.Duration(attrs.timeoutSeconds) * time.Second}
	s.scans = append(s.scans, rs)
	return rs
}

// scanFor returns the scan of the rule with attrs, or nil.
func (s *Session) scanFor(attrs *secretAttrs) *ruleScan {
	for _, rs := range s.scans {
		if rs.attrs == attrs {
			return rs
		}
	}
	return nil
}

// reads reports whether the rule rs reads a copy with wants.
func (rs *ruleScan) reads(wants []bool) bool {
	return rs.index < len(wants) && wants[rs.index]
}

// flushBatch is the spool's flush: every rule whose last batch has not run
// scans the copies of the batch it reads, in a folder of its own. A panic in
// a scan leaves the copies of that rule and of the rules after it unscanned,
// as a failure: the spool deletes them, and no scan of them must read as
// clean. It is logged and goes no further: the writer that filled the
// budget, busy with a file of its own, goes on.
func (s *Session) flushBatch(ctx context.Context, copies []spoolCopy) {
	next := 0 // the scans before it are through
	defer func() {
		if r := recover(); r != nil {
			log.Printf("IsFreeOfSecrets scan of a batch panicked: %v\n%s", r, debug.Stack())
			s.logger.Warning("IsFreeOfSecrets: the scan of a batch failed: internal error")
			for _, rs := range s.scans[next:] {
				for _, p := range rs.batchPaths(copies) {
					rs.flushed = true
					rs.lose(p, lossFailed, nil)
				}
			}
		}
	}()
	for i, rs := range s.scans {
		if paths := rs.batchPaths(copies); len(paths) > 0 {
			rs.flushed = true
			s.scanBatch(ctx, rs, paths)
		}
		next = i + 1
	}
}

// batchPaths returns the copies of the batch rs scans: none once its last
// batch has run.
func (rs *ruleScan) batchPaths(copies []spoolCopy) []string {
	if rs.done {
		return nil
	}
	var paths []string
	for _, c := range copies {
		if rs.reads(c.wants) {
			paths = append(paths, c.path)
		}
	}
	return paths
}

// scanBatch runs rs's scanner over the copies at paths, linked into a folder
// of their own, and keeps what it finds for rs's repository phase. A copy the
// scan leaves unscanned is kept in rs.lost; a cancelled scan keeps nothing,
// like every cancel path.
func (s *Session) scanBatch(ctx context.Context, rs *ruleScan, paths []string) {
	links := make(map[string]string, len(paths)) // the link -> the copy
	dir, err := s.spool.scanDir(func(dir string) {
		for _, p := range paths {
			link, err := linkInput(dir, stagedItem{path: p})
			if err != nil {
				rs.lose(p, lossLink, err)
				continue
			}
			links[link] = p
		}
	})
	if err != nil {
		for _, p := range paths {
			rs.lose(p, lossLink, err)
		}
		return
	}
	defer os.RemoveAll(dir) // the links keep the copies' space taken
	findings, timedOut, err := rs.scan(ctx, dir)
	if err != nil {
		if ctx.Err() != nil || s.spool.removed() {
			return
		}
		rs.warn(s.logger, err)
		loss := lossFailed
		if timedOut {
			loss = lossTimedOut
		}
		for _, p := range links {
			rs.lose(p, loss, nil)
		}
		return
	}
	for _, fd := range findings {
		if p, ok := links[fd.Path]; ok {
			fd.Path = p
			rs.findings = append(rs.findings, fd)
		} else {
			rs.strays = append(rs.strays, fd)
		}
	}
}

// scan runs rs's scanner over dir within what is left of its time limit, and
// takes the time it ran off it. timedOut says a failure is the time limit's.
func (rs *ruleScan) scan(ctx context.Context, dir string) (findings []secretFinding, timedOut bool, err error) {
	if rs.left <= 0 {
		return nil, true, errTimeSpent
	}
	// The scan's own timeout nests under the caller's ctx, so a cancelled
	// request also cancels a running scanner.
	scanCtx, cancel := context.WithTimeout(ctx, rs.left)
	defer cancel()
	start := time.Now()
	findings, err = rs.attrs.scanner.Scan(scanCtx, dir)
	rs.left -= time.Since(start)
	return findings, err != nil && scanCtx.Err() == context.DeadlineExceeded, err
}

// warn logs a failed scan of rs; that its time is spent, only once.
func (rs *ruleScan) warn(logger *model.Logger, err error) {
	if errors.Is(err, errTimeSpent) {
		if rs.spent {
			return
		}
		rs.spent = true
	}
	logger.Warning("IsFreeOfSecrets: %v", err)
}

// lose records that a batch left the copy at path unscanned, for why; err is
// the link error of a lossLink.
func (rs *ruleScan) lose(path string, why batchLoss, err error) {
	if rs.lost == nil {
		rs.lost = make(map[string]batchLoss)
	}
	rs.lost[path] = why
	if why == lossLink && rs.linkErr == nil {
		rs.linkErr = err
	}
}

// takeEarlier takes over what the rule's earlier batches left of the inputs:
// the findings on the copies of in.inputs, and the files whose copies they
// left unscanned. A finding on a copy the rule does not read - one staged by a
// walk that broke off, which the rule staged again - is left out.
func (in *scanInput) takeEarlier() {
	rs := in.rs
	if !rs.flushed {
		return
	}
	for _, item := range in.inputs {
		why, ok := rs.lost[item.path]
		switch {
		case !ok || item.inPlace:
		case why == lossLink:
			in.linkFailed(int(item.file), rs.linkErr)
		default:
			in.leftUnscanned(why, item.file)
		}
	}
	for _, fd := range rs.findings {
		if _, ok := in.index[fd.Path]; ok {
			in.found = append(in.found, fd)
		}
	}
	in.found = append(in.found, rs.strays...)
}

// leftUnscanned counts in.files[i] as left unscanned by a batch, for why.
func (in *scanInput) leftUnscanned(why batchLoss, i int32) {
	set := &in.failed
	if why == lossTimedOut {
		set = &in.timedOut
	}
	if *set == nil {
		*set = make(map[int32]struct{})
	}
	(*set)[i] = struct{}{}
}

// unscannedMessages acknowledges the files a batch left unscanned: one
// message for each why. A file counts once, for one cause: a failure before
// a loss (lostMessage) before a spent time limit. Transient: a retry may scan
// them.
func (in *scanInput) unscannedMessages() []model.Message {
	var msgs []model.Message
	if n := len(in.failed); n > 0 {
		msgs = append(msgs, secretsLostSkip("the scanner failed", n))
	}
	n := 0
	for i := range in.timedOut {
		_, failed := in.failed[i]
		_, lost := in.lost[i]
		if !failed && !lost {
			n++
		}
	}
	if n > 0 {
		msgs = append(msgs, secretsLostSkip("the scanner exceeded its time limit", n))
	}
	return msgs
}
