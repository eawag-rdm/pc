package checks

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/readers"
	"github.com/eawag-rdm/pc/pkg/selector"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// Defaults for the secrets check's parameter set. The scanner's default binary
// is betterleaks.go's.
const (
	defaultSecretMaxProcs = 4
	// secretMaxLinesShown caps the line numbers listed per rule in one message.
	secretMaxLinesShown = 5
)

// secretAttrs holds the operational knobs of the secrets check, read from its
// rule's parameter set and type-checked once, at load.
type secretAttrs struct {
	binary         string // "" = the scanner's default binary
	timeoutSeconds int
	maxProcs       int
	maxFileSize    int64 // the rule's own size cap; 0 = none, the [general] limits alone
}

// secretAttrsFrom reads the knobs and clamps maxProcs to general's maxCores: the
// scanner is a CHILD PROCESS, so it does not inherit this process's GOMAXPROCS
// and would otherwise be the one place that ignores [general] maxCores. The
// number is the CONFIGURED maxCores, never this process's settled runtime
// budget: reading the live runtime here would make the bind - and so all of
// config compilation - depend on the CPU cap having been applied first, an
// ordering no signature states. On a machine smaller than the configured cap
// the child is granted the configured number regardless, because the parent's
// own ceiling bounds only the parent.
func secretAttrsFrom(attrs map[string]interface{}, general *config.GeneralConfig) secretAttrs {
	a := secretAttrs{
		timeoutSeconds: config.DefaultSecretsTimeoutSeconds,
		maxProcs:       defaultSecretMaxProcs,
	}
	if v, ok := attrs["binary"].(string); ok && v != "" {
		a.binary = v
	}
	if v, ok := attrs["timeoutSeconds"].(int64); ok && v > 0 {
		a.timeoutSeconds = int(v)
	}
	if v, ok := attrs["maxProcs"].(int64); ok && v > 0 {
		a.maxProcs = int(v)
	}
	if v, ok := attrs["maxFileSize"].(int64); ok && v > 0 {
		a.maxFileSize = v
	}
	a.maxProcs = min(a.maxProcs, general.EffectiveMaxCores())
	return a
}

// bindSecrets binds the secrets scan: its attrs, and nothing else. The ONE
// selector matched at both of the scan's gates - the repository narrowing that
// picks the files, and the archive iterator that picks the members - and the
// scan bounds are HANDED IN by the dispatch, which holds the rule and its
// batch. The closure must not read them back off the rule it lives on: that
// would make a BoundRule uncopyable and force a bind per scope.
//
// Typing is strict: an unknown or wrong-typed knob is a load error, validated
// for a DISABLED rule too (Compile binds those and then leaves them out of the
// plan), so a config the scan could not honour fails at load, not on the day
// the rule is enabled; only an enabled rule has its scanner binary looked up
// on PATH. A rule carries the knobs as its ONE parameter set, where
// "enabled" is the rule's own key and refused here.
func bindSecrets(spec config.RuleSpec, general *config.GeneralConfig) (*BoundRule, error) {
	return bindSecretsWith(spec, general, newSecretScanner)
}

// scannerFactory builds the scanner a rule runs (newSecretScanner); the tests
// hand bindSecretsWith an in-process fake instead.
type scannerFactory func(binary string, maxProcs int, probe bool) (secretScanner, error)

// bindSecretsWith is bindSecrets with the scanner built by newScanner.
func bindSecretsWith(spec config.RuleSpec, general *config.GeneralConfig, newScanner scannerFactory) (*BoundRule, error) {
	if len(spec.Params) > 1 {
		return nil, fmt.Errorf("check %q takes one parameter set", spec.Check)
	}
	var table map[string]interface{}
	if len(spec.Params) == 1 {
		table = spec.Params[0]
	}
	if err := checkSecretAttrs(table); err != nil {
		return nil, err
	}
	// The child's cap comes from the CONFIG, never the live runtime - see secretAttrsFrom.
	bound := secretAttrsFrom(table, general)
	// An enabled scan without its scanner would skip every request; refuse it at load.
	scanner, err := newScanner(bound.binary, bound.maxProcs, spec.Enabled)
	if err != nil {
		return nil, err
	}
	return &BoundRule{
		Rule:    spec.Name,
		Rules:   []string{spec.Name},
		secrets: &bound,
		applyRepo: func(ctx context.Context, repository structs.Repository, batch *Batch, sel *selector.Selector) []structs.Message {
			return isFreeOfSecrets(ctx, repository, scanner, bound, batch, sel)
		},
	}, nil
}

// checkSecretAttrs type-checks the scan's knobs once, at load.
func checkSecretAttrs(attrs map[string]interface{}) error {
	keys := make([]string, 0, len(attrs))
	for key := range attrs {
		keys = append(keys, key)
	}
	sort.Strings(keys) // map order is random; the reported key must not be
	for _, key := range keys {
		v := attrs[key]
		var typeOK bool
		switch key {
		case "enabled":
			return fmt.Errorf("params: %q is the rule's own key, not a parameter", key)
		case "binary":
			s, isStr := v.(string)
			typeOK = isStr && s != ""
		case "timeoutSeconds", "maxProcs":
			n, isInt := v.(int64)
			typeOK = isInt && n > 0
		case "maxFileSize":
			// Zero is the omission - no cap of this rule's own - so only a
			// negative size is a value no gate could honour.
			n, isInt := v.(int64)
			typeOK = isInt && n >= 0
		default:
			return fmt.Errorf("unknown key %q (allowed: binary, timeoutSeconds, maxProcs, maxFileSize)", key)
		}
		if !typeOK {
			return fmt.Errorf("%q has the wrong type or an invalid value (%v)", key, v)
		}
	}
	return nil
}

// isFreeOfSecrets scans file contents for secrets with the given scanner. It is
// repository-scoped so the whole file set goes to one scanner invocation (the
// scanner's startup cost is paid once, not per file).
//
// Size gating follows pc.toml exactly, enforced by pc rather than scanner
// flags: top-level files larger than general.maxContentScanFileSize - or than
// the rule's own maxFileSize, where it sets one - are skipped, archives among
// them, and the members of the rest are extracted through the same size-gated
// iterator as the keyword checks (general.maxArchiveFileSize per member,
// general.maxTotalArchiveMemory per archive) into the run's temp directory.
// Top-level pdf/xlsx/docx files are scanned through the text pc extracts from
// them, as their archive-member twins are. The scanner itself never unpacks
// anything (--max-archive-depth 0).
//
// The copies go to the temp directory of the run's Session (batch.run), which
// removes it when the analysis ends; what the run staged already is reused.
// The check runs only inside a Session: outside one it has nowhere to write,
// and it panics - a wiring bug the engine's guard acknowledges.
func isFreeOfSecrets(ctx context.Context, repo structs.Repository, scanner secretScanner, attrs secretAttrs, batch *Batch, memberFilter *selector.Selector) []structs.Message {
	if batch.run == nil || batch.run.spool == nil {
		panic("checks: the secrets scan runs only in a Session (Plan.Begin)")
	}
	in := scanInput{run: batch.run}
	return runSecretsScan(ctx, &in, repo, scanner, attrs, batch.limits, batch.maxContentScan, memberFilter)
}

// secretSizeLimit is the size a file the secrets scan reads may have: the
// lower of the content-scan maximum and the rule's own maxFileSize, and the
// limit's name for the acknowledgement.
func secretSizeLimit(attrs secretAttrs, maxContentScan int64) (int64, string) {
	if attrs.maxFileSize > 0 && attrs.maxFileSize < maxContentScan {
		return attrs.maxFileSize, "the rule's maxFileSize"
	}
	return maxContentScan, "maximum"
}

// runSecretsScan is isFreeOfSecrets over the scanner input in.
func runSecretsScan(ctx context.Context, in *scanInput, repo structs.Repository, scanner secretScanner, attrs secretAttrs, limits readers.ArchiveLimits, maxContentScan int64, memberFilter *selector.Selector) []structs.Message {
	var messages []structs.Message

	// The files the scan reads: oversized ones are acknowledged in one
	// aggregate skip. The excluded paths are already gone - the rule's
	// selector narrowed the file set before the check ran.
	//
	// The size limit is measured on the archive CONTAINER as on any other file,
	// before anything is extracted from it.
	sizeLimit, limitName := secretSizeLimit(attrs, maxContentScan)
	in.files = repo.Files
	read := make([]int, 0, len(repo.Files)) // positions in repo.Files
	oversized := 0
	for i, f := range repo.Files {
		// A directory entry has no content of its own; handed to the scanner,
		// it would scan the folder recursively, past pc's gates.
		if f.IsDir {
			continue
		}
		size := f.Size
		if size <= 0 {
			size = structs.GetFileSize(f.Path)
		}
		if size > sizeLimit {
			oversized++
			continue
		}
		read = append(read, i)
	}
	if oversized > 0 {
		reason := fmt.Sprintf("Skipped secrets scan of %s: file size exceeds %s (%d bytes).", fileCount(oversized), limitName, sizeLimit)
		messages = append(messages, structs.Skip(structs.Repository{}, reason))
	}

	// Each file in repository order: what the run's other checks staged of it
	// already is reused; the rest is staged here - top-level files, and the
	// members of archives through the same size-gated iterator the keyword
	// check walks them with.
	in.inputs = make([]stagedItem, 0, len(read)) // archives add their members on top
	in.index = make(map[string]int, len(read))
	stage := in.run.stage
	for _, i := range read {
		// A caller that has given up must not pay for the rest of the
		// staging: the messages collected so far stand.
		if ctx.Err() != nil {
			return messages
		}
		f := repo.Files[i]
		index := stage.files
		if f.IsArchive {
			index = stage.archives
		}
		if rec := stage.staged(index, f.Path); rec != nil {
			if notes, ok := in.addStaged(i, rec); ok {
				messages = append(messages, notes...)
				continue
			}
		}
		if f.IsArchive {
			messages = append(messages, walkArchive(ctx, in, i, limits, memberFilter)...)
		} else {
			messages = append(messages, stageFile(ctx, in, i, limits)...)
		}
	}

	if in.run.spool.removed() {
		// RemoveScanTempDirs took the directory: the process is on its way
		// out. What was staged is gone, so the scanner is not run, and the
		// writes it refused are not reported.
		return messages
	}
	if m, ok := in.lostMessage(); ok {
		messages = append(messages, m)
	}

	if len(in.inputs) == 0 || ctx.Err() != nil {
		return messages
	}

	// The scan's own timeout nests under the caller's ctx, so a cancelled
	// request also cancels a running scanner; the timeout semantics stand.
	scanCtx, cancel := context.WithTimeout(ctx, time.Duration(attrs.timeoutSeconds)*time.Second)
	defer cancel()

	findings, err := scanner.Scan(scanCtx, in.paths())
	if err != nil {
		if ctx.Err() != nil {
			// The CALLER cancelled (not the scan's own timeout, which is still
			// acknowledged below): a scan the caller stopped did not fail, so
			// the messages collected so far stand, like every other ctx exit.
			return messages
		}
		// The error can carry the scanner's stderr, which names server paths:
		// it goes to the log, and the acknowledgement gets a fixed text.
		output.GlobalLogger.Warning("IsFreeOfSecrets: %v", err)
		reason := scannerFailedReason
		if scanCtx.Err() == context.DeadlineExceeded {
			reason = scannerTimedOutReason
		}
		// Transient for every failure - a timeout, a crash, a bad exit: a run
		// that scanned nothing must not be cached as clean.
		skip := structs.Skip(structs.Repository{}, reason)
		skip.Transient = true
		return append(messages, skip)
	}

	messages = append(messages, condenseSecretFindings(findings, in)...)
	return messages
}

// scannerTimedOutReason acknowledges a scan stopped by its own timeoutSeconds.
const scannerTimedOutReason = "Secrets scan did not finish: the scanner exceeded its time limit."

// scannerFailedReason acknowledges any other scanner failure (crash, bad exit, bad report).
const scannerFailedReason = "Secrets scan did not run: the scanner failed."

// fileStatFailedReason acknowledges a file the secrets scan could not stat.
// The scanner is not handed it: betterleaks reports a missing path as clean.
const fileStatFailedReason = "Skipped secrets scan of file: file could not be read."

// stageFile hands the top-level file in.files[i] to the scanner and returns
// the acknowledgements staging it produced. A pdf/xlsx/docx goes as the text
// pc extracts from it, with what the extraction could not read worded for the
// secrets scan: the scanner cannot read those formats itself. Any other file -
// and one that is not really a zip or a PDF - is scanned where it is. Only a
// regular file is handed on: a FIFO would block the read, and a directory
// would be scanned recursively, past pc's gates. A file that cannot be stat'ed
// is acknowledged instead, Transient where a retry may clear the error.
//
// Text whose copy could not be written is counted in in.lost, and its
// extraction notes are dropped: they speak of a scan that never happened. Once
// the spool has failed, a file named like a pdf/xlsx/docx is counted without
// being extracted.
func stageFile(ctx context.Context, in *scanInput, i int, limits readers.ArchiveLimits) []structs.Message {
	f := in.files[i]
	fi, err := os.Stat(f.Path)
	if err != nil {
		output.GlobalLogger.FileWarningOf(f, "IsFreeOfSecrets: cannot stat '%s': %v", f.Path, err)
		skip := structs.Skip(f, fileStatFailedReason)
		skip.Transient = readers.IsTransientReadError(err)
		return []structs.Message{skip}
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	if in.run.spool.failed() && extractsText(f.Name) {
		in.lost++
		return nil
	}
	text, skips, ok := extractFileText(ctx, f, limits)
	if !ok {
		if err := in.addFile(i); err != nil {
			output.GlobalLogger.FileWarningOf(f, "IsFreeOfSecrets: cannot resolve '%s': %v", f.Path, err)
			skip := structs.Skip(f, fileStatFailedReason)
			skip.Transient = readers.IsTransientReadError(err)
			return []structs.Message{skip}
		}
		return nil
	}
	in.run.extractions.Add(1)
	var rec stagedFile
	in.run.writeText(&rec, f, text, skips)
	msgs, _ := in.addStaged(i, &rec) // its copy is new: never in the input yet
	return msgs
}

// walkArchive hands the size-gated text members of the archive in.files[i]
// to the scanner input and returns the iterator's skip acknowledgements
// (member too large / memory budget reached), worded for the secrets scan. It
// is the scan's own walk, for an archive the keyword check's walk did not
// stage, and stages through the same archiveStage. A failed write of a
// member's copy ends the walk, and the archive counts as one file in in.lost,
// the failed member and the rest of it together. The member notes from the
// failed member on are dropped: its own, and those recorded while the walk
// read ahead past it, which speak of text never scanned or of the rest. Notes
// about the members met before it are kept. An archive met after the spool
// has failed is not walked at all and counts as one file.
//
// memberFilter is the rule's own selector, matched against the member path by
// the iterator. nil means "no filter, admit every member" - a convenience for
// callers that have no lists to honour; production callers pass the selector
// the top-level files were narrowed with.
func walkArchive(ctx context.Context, in *scanInput, i int, limits readers.ArchiveLimits, memberFilter *selector.Selector) []structs.Message {
	archive := in.files[i]
	var rec stagedFile
	if in.run.spool.failed() {
		rec.lost = true
	} else {
		in.run.walks.Add(1)
		it := readers.InitArchiveIterator(ctx, archive, limits, memberFilter)
		hasMembers := it.HasFilesToUnpack()
		a := in.run.newArchiveStage(&rec, it)
		for hasMembers && !a.stopped && it.HasNext() && ctx.Err() == nil {
			it.Next()
			a.add(it)
		}
		it.Close()
		a.end(ctx, it)
	}
	msgs, _ := in.addStaged(i, &rec) // its copies are new: never in the input yet
	return msgs
}

// dropUnscanned leaves out the member skips about the member failed and every
// member skip from index readAhead on, recorded while the walk read past it.
func dropUnscanned(skips []readers.Skip, failed string, readAhead int) []readers.Skip {
	kept := make([]readers.Skip, 0, len(skips))
	for i, s := range skips {
		if s.Level == readers.SkipMember && (s.Member == failed || i >= readAhead) {
			continue
		}
		kept = append(kept, s)
	}
	return kept
}

// condenseSecretFindings folds the scanner's per-secret findings into one
// message per file: every rule listed once with its match lines (capped at
// secretMaxLinesShown), so a file with many hits stays one readable issue.
// The messages follow the scanner's input: the files in repository order, an
// archive's members in walk order - whatever order the copies were written
// in. A finding for a path the input never held comes last.
func condenseSecretFindings(findings []secretFinding, in *scanInput) []structs.Message {
	type fileHits struct {
		pos    int // in in.inputs; len(in.inputs) for a path it never held
		path   string
		source structs.Source
		rules  map[string][]int
	}
	perFile := map[string]*fileHits{}
	for _, fd := range findings {
		hits := perFile[fd.Path]
		if hits == nil {
			hits = &fileHits{path: fd.Path, rules: map[string][]int{}}
			if pos, ok := in.index[fd.Path]; ok {
				hits.pos, hits.source = pos, in.source(pos)
			} else {
				// Never name the path: it may be a temp copy, which means
				// nothing to the reader and is gone once the run ends.
				output.GlobalLogger.Warning("IsFreeOfSecrets: finding for unexpected path '%s'", fd.Path)
				hits.pos, hits.source = len(in.inputs), structs.Repository{}
			}
			perFile[fd.Path] = hits
		}
		hits.rules[fd.Rule] = append(hits.rules[fd.Rule], fd.Line)
	}

	ordered := make([]*fileHits, 0, len(perFile))
	for _, hits := range perFile {
		ordered = append(ordered, hits)
	}
	sort.Slice(ordered, func(a, b int) bool {
		if ordered[a].pos != ordered[b].pos {
			return ordered[a].pos < ordered[b].pos
		}
		return ordered[a].path < ordered[b].path
	})

	messages := make([]structs.Message, 0, len(ordered))
	for _, hits := range ordered {
		ruleIDs := make([]string, 0, len(hits.rules))
		for r := range hits.rules {
			ruleIDs = append(ruleIDs, r)
		}
		sort.Strings(ruleIDs)

		parts := make([]string, 0, len(ruleIDs))
		found := 0
		for _, r := range ruleIDs {
			parts = append(parts, r+" ("+formatSecretLines(hits.rules[r])+")")
			found += len(hits.rules[r])
		}
		head := "Possible secrets detected: "
		if found == 1 {
			head = "Possible secret detected: "
		}
		messages = append(messages, structs.Message{
			Content: head + strings.Join(parts, "; "),
			Source:  hits.source,
		})
	}
	return messages
}

// fileCount is "1 file" or "<n> files".
func fileCount(n int) string {
	if n == 1 {
		return "1 file"
	}
	return fmt.Sprintf("%d files", n)
}

func formatSecretLines(lines []int) string {
	sort.Ints(lines)
	label := "lines "
	if len(lines) == 1 {
		label = "line "
	}
	shown := lines
	extra := 0
	if len(lines) > secretMaxLinesShown {
		shown = lines[:secretMaxLinesShown]
		extra = len(lines) - secretMaxLinesShown
	}
	strs := make([]string, len(shown))
	for i, l := range shown {
		strs[i] = fmt.Sprintf("%d", l)
	}
	out := label + strings.Join(strs, ", ")
	if extra > 0 {
		out += fmt.Sprintf(" +%d more", extra)
	}
	return out
}
