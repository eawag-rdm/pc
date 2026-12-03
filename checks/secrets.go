package checks

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// Defaults for the secrets check's parameter set. The scanner's default binary
// is secrets_scanner.go's.
const (
	defaultSecretMaxProcs = 4
)

// secretAttrs holds the operational knobs of the secrets check, read from its
// rule's parameter set and type-checked once, at load.
type secretAttrs struct {
	binary         string // "" = the scanner's default binary
	timeoutSeconds int
	maxProcs       int
	maxFileSize    int64 // the rule's own size cap; 0 = none, the [general] limits alone

	scanner secretScanner // built at bind: what the run's batches scan with
}

// secretAttrsFrom reads the knobs and clamps maxProcs to the configured
// maxCores: the scanner is a child process and does not inherit GOMAXPROCS.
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

// bindSecrets binds the secrets scan. Unknown or wrong-typed knobs are load
// errors, for a disabled rule too; only an enabled rule has its scanner looked
// up.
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
	bound.scanner = scanner
	return &BoundRule{
		Rule:    spec.Name,
		Rules:   []string{spec.Name},
		secrets: &bound,
		applyRepo: func(ctx context.Context, repository model.Repository, batch *Batch, sel *config.Selector) []model.Message {
			// &bound is the rule's secrets: the run finds the rule's batches by it.
			return isFreeOfSecrets(ctx, repository, &bound, batch, sel)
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

// isFreeOfSecrets scans copies in the Session's temp folder in batches (secrets_spool.go): pdf/xlsx/docx
// as extracted text, files over maxFileSize (or the rule's) skipped, archives over their package total
// left out, the rest's members walked as the keyword check walks them. Outside a Session it panics.
func isFreeOfSecrets(ctx context.Context, repo model.Repository, attrs *secretAttrs, batch *Batch, memberFilter *config.Selector) []model.Message {
	if batch.run == nil || batch.run.spool == nil {
		panic("checks: the secrets scan runs only in a Session (Plan.Begin)")
	}
	in := scanInput{run: batch.run, rs: batch.run.scanFor(attrs), logger: batch.logger, junk: batch.junk}
	return runSecretsScan(ctx, &in, repo, batch.limits, memberFilter)
}

// secretSizeLimit is the size a file the secrets scan reads may have: the
// lower of [general] maxFileSize and the rule's own maxFileSize, and the
// reason a note on a file over it gives.
func secretSizeLimit(attrs secretAttrs, general int64) (int64, model.Reason) {
	if attrs.maxFileSize > 0 && attrs.maxFileSize < general {
		return attrs.maxFileSize, model.ReasonRuleSize
	}
	return general, model.ReasonSize
}

// runSecretsScan is isFreeOfSecrets over the scanner input in, for the rule
// in.rs.
func runSecretsScan(ctx context.Context, in *scanInput, repo model.Repository, limits config.Limits, memberFilter *config.Selector) []model.Message {
	var messages []model.Message
	rs := in.rs
	// Its last batch runs here: no later flush scans for it.
	defer func() { rs.done = true }()

	// The files the scan reads: oversized ones get one aggregate skip, an archive
	// over its type's package total none (that step's note stands for it). The
	// rule's selector already narrowed the file set.
	sizeLimit, sizeReason := secretSizeLimit(*rs.attrs, limits.MaxFileSize)
	in.files = repo.Files
	read := make([]int, 0, len(repo.Files)) // positions in repo.Files
	oversized := 0
	for i, f := range repo.Files {
		// A directory entry has no content of its own; handed to the scanner,
		// it would scan the folder recursively, past pc's gates.
		if f.IsDir || in.run.refused[f.Path] {
			continue
		}
		// The size on disk: a CKAN File.Size is resource metadata. An archive
		// has its type's package total instead.
		if !f.IsArchive && model.FileSize(f.Path) > sizeLimit {
			oversized++
			continue
		}
		read = append(read, i)
	}
	if oversized > 0 {
		messages = append(messages, model.NewSkip(model.Repository{}, model.SecretsScan, model.Cause{Reason: sizeReason, Limit: sizeLimit, Count: oversized}))
	}

	// Each file in repository order: what the run's other checks staged of it
	// already is reused; the rest is staged here.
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
		// RemoveTempDirs took the directory: the process is on its way
		// out. What was staged is gone, so the scanner is not run, and the
		// writes it refused are not reported.
		return messages
	}
	var dir string
	if len(in.inputs) > 0 && ctx.Err() == nil {
		in.takeEarlier()
		dir = in.folder()
		if in.run.spool.removed() {
			// As above.
			return messages
		}
	}
	if dir != "" {
		defer os.RemoveAll(dir) // its links keep the copies' space taken
	}
	// lost is the note on what the temp directory left unscanned, once the
	// scans have said which files they failed: a file counts once.
	lost := func() []model.Message {
		if m, ok := in.lostMessage(); ok {
			return []model.Message{m}
		}
		return nil
	}
	if ctx.Err() != nil {
		return messages
	}

	// The last batch: what the spool still keeps, and the files scanned where
	// they are.
	var findings []secretFinding
	if dir != "" {
		var timedOut bool
		var err error
		findings, timedOut, err = rs.scan(ctx, dir)
		if err != nil {
			if ctx.Err() != nil {
				// The CALLER cancelled (not the scan's own timeout, which is
				// still acknowledged below).
				return messages
			}
			if in.run.spool.removed() {
				// RemoveTempDirs took the folder from under the scanner:
				// the process is on its way out, as above.
				return messages
			}
			// The error can carry the scanner's stderr, which names server
			// paths: it goes to the log, and the acknowledgement gets a fixed
			// text.
			rs.warn(in.logger, err)
			reason, why := model.ReasonScannerFailed, lossFailed
			if timedOut {
				reason, why = model.ReasonScanTimeout, lossTimedOut
			}
			if !rs.flushed {
				// The one batch: nothing was scanned. Transient for every
				// failure - a timeout, a crash, a bad exit: a run that
				// scanned nothing must not be cached as clean.
				return append(append(messages, lost()...), model.NewSkip(model.Repository{}, model.SecretsScan, model.Cause{Reason: reason, Limit: int64(rs.attrs.timeoutSeconds), Transient: true}))
			}
			findings = nil
			for _, pos := range in.links {
				in.leftUnscanned(why, in.inputs[pos].file)
			}
		}
	}

	messages = append(messages, lost()...)
	messages = append(messages, condenseSecretFindings(append(in.found, findings...), in)...)
	return append(messages, in.unscannedMessages()...)
}

// stageFile hands the top-level file in.files[i] to the scanner and returns the
// acknowledgements: a pdf/xlsx/docx (a PDF also by content) as extracted text,
// any other regular file where it is.
func stageFile(ctx context.Context, in *scanInput, i int, limits config.Limits) []model.Message {
	f := in.files[i]
	fi, err := os.Stat(f.Path)
	if err != nil {
		in.logger.WarnFile(f, "IsFreeOfSecrets: cannot stat '%s': %v", f.Path, err)
		return []model.Message{model.NewSkip(f, model.SecretsScan, model.Cause{Reason: model.ReasonUnreadable, Transient: model.IsTransientRead(err)})}
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	if in.run.spool.failed() && parsers.ExtractsText(f.Name) {
		in.markLost(i)
		return nil
	}
	text, held, skips, ok := parsers.ExtractText(ctx, in.logger, f, limits, in.run.pool)
	if !ok && !parsers.ExtractsText(f.Name) && !in.run.spool.failed() {
		// Named like no container, it may still be a PDF by its content.
		isText, sample, err := isTextFile(f.Path, f.Name)
		if err != nil {
			in.logger.WarnFile(f, "IsFreeOfSecrets: cannot read '%s': %v", f.Path, err)
			return []model.Message{model.NewSkip(f, model.SecretsScan, model.Cause{Reason: model.ReasonUnreadable, Transient: model.IsTransientRead(err)})}
		}
		if !isText {
			text, held, skips, ok = parsers.ExtractPDF(ctx, in.logger, f, limits, in.run.pool, sample)
		}
	}
	defer held.Release()
	if !ok {
		if err := in.addFile(i); err != nil {
			in.logger.WarnFile(f, "IsFreeOfSecrets: cannot resolve '%s': %v", f.Path, err)
			return []model.Message{model.NewSkip(f, model.SecretsScan, model.Cause{Reason: model.ReasonUnreadable, Transient: model.IsTransientRead(err)})}
		}
		return nil
	}
	in.run.extractions.Add(1)
	rec := stagedFile{wants: in.rs.own}
	in.run.writeText(ctx, &rec, f, text, skips)
	msgs, _ := in.addStaged(i, &rec) // its copy is new: never in the input yet
	return msgs
}

// walkArchive hands the text members of the archive in.files[i] to the scanner
// and returns the walk's skip acknowledgements. A failed copy write ends the
// walk; the archive then counts as lost.
func walkArchive(ctx context.Context, in *scanInput, i int, limits config.Limits, memberFilter *config.Selector) []model.Message {
	archive := in.files[i]
	rec := stagedFile{wants: in.rs.own}
	if in.run.spool.failed() {
		rec.lost = true
	} else {
		in.run.walks.Add(1)
		a := in.run.newArchiveStage(&rec)
		skips := parsers.WalkArchive(ctx, in.logger, archive, parsers.WalkRequest{Limits: limits, Admit: memberFilter, Junk: in.junk.walkTest(archive), Pool: in.run.pool}, func(m parsers.Member) bool {
			if ctx.Err() != nil {
				return false
			}
			a.add(ctx, m)
			return !a.stopped
		})
		a.end(ctx, skips)
	}
	msgs, _ := in.addStaged(i, &rec) // its copies are new: never in the input yet
	return msgs
}

// dropUnscanned leaves out the member skips about the member failed, and
// those about binary members.
func dropUnscanned(skips []model.Cause, failed string) []model.Cause {
	kept := make([]model.Cause, 0, len(skips))
	for _, s := range skips {
		if s.Level == model.CauseMember && s.Member == failed || isBinarySkip(s) {
			continue
		}
		kept = append(kept, s)
	}
	return kept
}

// isBinarySkip reports a binary member's skip, which the secrets scan leaves
// out (see archiveStage.end).
func isBinarySkip(s model.Cause) bool { return s.Reason == model.ReasonBinary }

// condenseSecretFindings folds the scanner's per-secret findings into one
// message per file: every rule listed once with its match lines (capped at
// config.SecretLinesShown), so a file with many hits stays one readable issue.
func condenseSecretFindings(findings []secretFinding, in *scanInput) []model.Message {
	type fileHits struct {
		pos    int // in in.inputs; len(in.inputs) for a path it never held
		path   string
		source model.Source
		rules  map[string][]int
	}
	perFile := map[string]*fileHits{}
	for _, fd := range findings {
		hits := perFile[fd.Path]
		if hits == nil {
			hits = &fileHits{path: fd.Path, rules: map[string][]int{}}
			if pos, ok := in.links[fd.Path]; ok {
				hits.pos, hits.source = pos, in.source(pos)
			} else if pos, ok := in.index[fd.Path]; ok {
				// A copy an earlier batch scanned, named by its own path.
				hits.pos, hits.source = pos, in.source(pos)
			} else {
				// Never name the path: it may be a temp copy, which means
				// nothing to the reader and is gone once the run ends.
				in.logger.Warn("IsFreeOfSecrets: finding for unexpected path '%s'", fd.Path)
				hits.pos, hits.source = len(in.inputs), model.Repository{}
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

	messages := make([]model.Message, 0, len(ordered))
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
		messages = append(messages, model.NewFinding(hits.source, head+strings.Join(parts, "; ")))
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
	if len(lines) > config.SecretLinesShown {
		shown = lines[:config.SecretLinesShown]
		extra = len(lines) - config.SecretLinesShown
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
