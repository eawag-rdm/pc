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

	scanner secretScanner // built at bind: what the run's batches scan with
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
// picks the files, and the archive walk that picks the members - and the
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

// isFreeOfSecrets scans file contents for secrets with the rule's scanner. It is
// repository-scoped so the file set goes to few scanner invocations (the
// scanner's startup cost is paid once per batch, not per file): the copies
// are scanned in batches that fit the run's temporary space, the rest in
// this rule's last batch (secrets_batch.go).
//
// Size gating follows pc.toml exactly, enforced by pc rather than scanner
// flags: top-level files larger than general.maxFileSize - or than
// the rule's own maxFileSize, where it sets one - are skipped. Archives over
// their type's package total are left out (Session.refused); the members of
// the rest are extracted through the same size-gated
// walk as the keyword checks (general.maxFileSize per member,
// general.maxUnpackedSize per archive) into the run's temp directory.
// Top-level pdf/xlsx/docx files are scanned through the text pc extracts from
// them, as their archive-member twins are. The scanner itself never unpacks
// anything (--max-archive-depth 0).
//
// The copies go to the temp directory of the run's Session (batch.run), which
// removes it when the analysis ends; what the run staged already is reused.
// The check runs only inside a Session: outside one it has nowhere to write,
// and it panics - a wiring bug the engine's guard acknowledges.
func isFreeOfSecrets(ctx context.Context, repo model.Repository, attrs *secretAttrs, batch *Batch, memberFilter *config.Selector) []model.Message {
	if batch.run == nil || batch.run.spool == nil {
		panic("checks: the secrets scan runs only in a Session (Plan.Begin)")
	}
	in := scanInput{run: batch.run, rs: batch.run.scanFor(attrs), logger: batch.logger, junk: batch.junk}
	return runSecretsScan(ctx, &in, repo, batch.limits, memberFilter)
}

// secretSizeLimit is the size a file the secrets scan reads may have: the
// lower of [general] maxFileSize and the rule's own maxFileSize, and the
// limit's name for the acknowledgement.
func secretSizeLimit(attrs secretAttrs, general int64) (int64, string) {
	if attrs.maxFileSize > 0 && attrs.maxFileSize < general {
		return attrs.maxFileSize, "the rule's maxFileSize"
	}
	return general, "maxFileSize"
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
	sizeLimit, limitName := secretSizeLimit(*rs.attrs, limits.MaxFileSize)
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
		if (!f.IsArchive || !parsers.IsSupportedArchive(f.Name)) && model.FileSize(f.Path) > sizeLimit {
			oversized++
			continue
		}
		read = append(read, i)
	}
	if oversized > 0 {
		messages = append(messages, secretsOversizeSkip(oversized, limitName, sizeLimit))
	}

	// Each file in repository order: what the run's other checks staged of it
	// already is reused; the rest is staged here - top-level files, and the
	// members of archives through the same size-gated walk the keyword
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
		// Only a format the walk opens is walked; a bare .gz is a plain file.
		walk := f.IsArchive && parsers.IsSupportedArchive(f.Name)
		index := stage.files
		if walk {
			index = stage.archives
		}
		if rec := stage.staged(index, f.Path); rec != nil {
			if notes, ok := in.addStaged(i, rec); ok {
				messages = append(messages, notes...)
				continue
			}
		}
		if walk {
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
				// still acknowledged below): a scan the caller stopped did not
				// fail, so the messages collected so far stand, like every
				// other ctx exit.
				return messages
			}
			if in.run.spool.removed() {
				// RemoveScanTempDirs took the folder from under the scanner:
				// the process is on its way out, as above.
				return messages
			}
			// The error can carry the scanner's stderr, which names server
			// paths: it goes to the log, and the acknowledgement gets a fixed
			// text.
			rs.warn(in.logger, err)
			reason, why := scannerFailedReason, lossFailed
			if timedOut {
				reason, why = scannerTimedOutReason, lossTimedOut
			}
			if !rs.flushed {
				// The one batch: nothing was scanned. Transient for every
				// failure - a timeout, a crash, a bad exit: a run that
				// scanned nothing must not be cached as clean.
				return append(append(messages, lost()...), unreadableSkip(model.Repository{}, reason, true))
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
func stageFile(ctx context.Context, in *scanInput, i int, limits config.Limits) []model.Message {
	f := in.files[i]
	fi, err := os.Stat(f.Path)
	if err != nil {
		in.logger.FileWarningOf(f, "IsFreeOfSecrets: cannot stat '%s': %v", f.Path, err)
		skip := model.Skip(f, fileStatFailedReason)
		skip.Transient = parsers.IsTransientReadError(err)
		return []model.Message{skip}
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	if in.run.spool.failed() && parsers.ExtractsText(f.Name) {
		in.markLost(i)
		return nil
	}
	text, held, skips, ok := parsers.ExtractText(ctx, in.logger, f, limits, in.run.pool)
	defer held.Release()
	if !ok {
		if err := in.addFile(i); err != nil {
			in.logger.FileWarningOf(f, "IsFreeOfSecrets: cannot resolve '%s': %v", f.Path, err)
			skip := model.Skip(f, fileStatFailedReason)
			skip.Transient = parsers.IsTransientReadError(err)
			return []model.Message{skip}
		}
		return nil
	}
	in.run.extractions.Add(1)
	rec := stagedFile{wants: in.rs.own}
	in.run.writeText(ctx, &rec, f, text, skips)
	msgs, _ := in.addStaged(i, &rec) // its copy is new: never in the input yet
	return msgs
}

// walkArchive hands the size-gated text members of the archive in.files[i]
// to the scanner input and returns the walk's skip acknowledgements
// (member too large / unpack limit reached), worded for the secrets scan. It
// is the scan's own walk, for an archive the keyword check's walk did not
// stage, and stages through the same archiveStage. A failed write of a
// member's copy ends the walk, and the archive counts as one file in in.lost,
// the failed member and the rest of it together. The member notes from the
// failed member on are dropped: its own, and any the walk records after it,
// which speak of text never scanned or of the rest. Notes about the members
// met before it are kept. An archive met after the spool has failed is not
// walked at all and counts as one file.
//
// memberFilter is the rule's own selector, matched against the member path by
// the walk. nil means "no filter, admit every member" - a convenience for
// callers that have no lists to honour; production callers pass the selector
// the top-level files were narrowed with.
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
func dropUnscanned(skips []parsers.Skip, failed string) []parsers.Skip {
	kept := make([]parsers.Skip, 0, len(skips))
	for _, s := range skips {
		if s.Level == parsers.SkipMember && s.Member == failed || isBinarySkip(s) {
			continue
		}
		kept = append(kept, s)
	}
	return kept
}

// isBinarySkip reports a binary member's skip, which the secrets scan leaves
// out (see archiveStage.end).
func isBinarySkip(s parsers.Skip) bool { return s.Kind == parsers.SkipBinary }

// condenseSecretFindings folds the scanner's per-secret findings into one
// message per file: every rule listed once with its match lines (capped at
// secretMaxLinesShown), so a file with many hits stays one readable issue.
// The messages follow the scanner's input: the files in repository order, an
// archive's members in walk order - whatever order the copies were written
// in. A finding for a path the input never held comes last.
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
				in.logger.Warning("IsFreeOfSecrets: finding for unexpected path '%s'", fd.Path)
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
		messages = append(messages, model.Message{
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
