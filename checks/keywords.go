package checks

import (
	"bytes"
	"context"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// streamChunks reads a file too large to hold in one piece and hands each chunk
// to scan together with its lowercase copy.
func streamChunks(ctx context.Context, filePath string, size int64, scan func(chunk, lowered []byte)) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	file := io.LimitReader(f, size)

	buffer := make([]byte, config.StreamChunk)
	var overlapBuf [config.StreamOverlap]byte // Dedicated tail copy so the combined buffer can be reused
	overlap := overlapBuf[:0]
	// Reused across chunks: rebuilding and re-lowering combined per chunk
	// allocated ~2MB of garbage per 1MB read.
	combined := make([]byte, 0, config.StreamChunk+len(overlapBuf))
	lowerScratch := make([]byte, 0, config.StreamChunk+len(overlapBuf))

	for {
		if ctx.Err() != nil {
			return nil // partial scan: the messages collected so far stand
		}
		n, err := file.Read(buffer)
		if n == 0 {
			if err != nil && err != io.EOF {
				return err
			}
			break
		}

		combined = append(append(combined[:0], overlap...), buffer[:n]...)
		lowerScratch = lowerInto(lowerScratch, combined)
		scan(combined, lowerScratch)

		// Keep the last StreamOverlap bytes for the next chunk to ensure patterns spanning chunks are caught
		overlapSize := len(overlapBuf)
		if n < overlapSize {
			overlapSize = n
		}
		// overlapSize <= n <= len(combined), so the tail slice is always valid.
		overlap = overlapBuf[:overlapSize]
		copy(overlap, combined[len(combined)-overlapSize:])

		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// lowerInto lowercases src into dst's backing array (reused across chunks,
// grown by append only when the output outgrows it) and returns the result,
// byte-identical to bytes.ToLower.
func lowerInto(dst, src []byte) []byte {
	dst = dst[:0]
	for i := 0; i < len(src); {
		if src[i] < utf8.RuneSelf {
			// Bulk-copy the ASCII run, then lower it in place.
			j := i + 1
			for j < len(src) && src[j] < utf8.RuneSelf {
				j++
			}
			mark := len(dst)
			dst = append(dst, src[i:j]...)
			run := dst[mark:]
			for k, c := range run {
				if 'A' <= c && c <= 'Z' {
					run[k] = c + ('a' - 'A')
				}
			}
			i = j
			continue
		}
		// Mirrors bytes.Map(unicode.ToLower, src): utf8.DecodeRune yields one
		// RuneError of width 1 per invalid byte.
		r, wid := utf8.DecodeRune(src[i:])
		dst = utf8.AppendRune(dst, unicode.ToLower(r))
		i += wid
	}
	return dst
}

// isTextFile reports whether a file is text, by the one rule top-level files
// and archive members share (parsers.IsText). sample: the bytes it read, if any.
func isTextFile(filePath, name string) (isText bool, sample []byte, err error) {
	isText, err = parsers.IsText(name, func() ([]byte, error) {
		file, err := os.Open(filePath)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		buf := make([]byte, config.TextSniff)
		n, err := io.ReadFull(file, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return nil, err
		}
		sample = buf[:n]
		return sample, nil
	})
	return isText, sample, err
}

// keywordSet is one bound keyword parameter set: the matcher built at load and
// the info string every finding of the set is reported with.
type keywordSet struct {
	matcher *fastMatcher
	info    string
}

// keywordKey is a keyword set's dedup key: its keyword list, NUL-joined so
// ["a|b"] and ["a", "b"] stay apart, and its info string. Two rules that bound
// the same set are one unit.
type keywordKey struct{ keywords, info string }

// bindKeywords binds one keyword rule: its matchers, built here and never
// looked up again. The scan bounds are the batch's, not the rule's - one
// acquisition serves every rule.
func bindKeywords(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
	sets, err := ruleSets(spec, "keywords", "info")
	if err != nil {
		return nil, err
	}
	units := make([]unit, 0, len(sets))
	for i, set := range sets {
		keywords, err := stringList(set, "keywords", i)
		if err != nil {
			return nil, err
		}
		info, err := stringParam(set, "info", i)
		if err != nil {
			return nil, err
		}
		if len(keywords) == 0 {
			continue // an empty list matched nothing before and matches nothing now
		}
		bound := keywordSet{matcher: newMatcher(keywords), info: info}
		units = append(units, unit{
			scan: func(ctx context.Context, _ model.File, body, lowered [][]byte) []model.Message {
				return scanKeywords(ctx, bound, body, lowered)
			},
			key:      unitKeyOf(keywordKey{strings.Join(keywords, "\x00"), info}),
			keywords: bound,
		})
	}
	return &BoundRule{
		Rule:  spec.Name,
		Rules: []string{spec.Name},
		units: units,
	}, nil
}

// scanKeywords matches one bound set against every body entry and reports one
// finding per entry, naming every keyword found in it. ctx is observed per body
// entry - never inside the byte scan.
func scanKeywords(ctx context.Context, set keywordSet, body, lowered [][]byte) []model.Message {
	var messages []model.Message
	for idx, entry := range body {
		if ctx.Err() != nil {
			return messages
		}
		if len(entry) == 0 {
			continue
		}
		if matches := set.matcher.find(entry, lowered[idx]); len(matches) > 0 {
			messages = append(messages, set.finding(matches))
		}
	}
	return messages
}

// finding words the keywords one subject matched, sorted: one message for the
// set, however many of its keywords were found.
func (set keywordSet) finding(matches []string) model.Message {
	return model.NewFinding(nil, set.info+" '"+joinMatches(matches)+"'")
}

// sourceAll stamps the file one acquisition scanned onto its findings, boxing
// it at most once per acquisition however many rules reported.
func sourceAll(src *model.Source, file model.File, found []model.Message) []model.Message {
	if len(found) == 0 {
		return found
	}
	if *src == nil {
		*src = file
	}
	for i := range found {
		found[i].Source = *src
	}
	return found
}

// joinMatches deduplicates the findings of one entry and formats them the way a
// message lists them.
func joinMatches(matches []string) string {
	keywordSet := make(map[string]struct{})
	var foundKeywordsStr string
	for _, match := range matches {
		if _, exists := keywordSet[match]; !exists {
			if foundKeywordsStr != "" {
				foundKeywordsStr += "', '"
			}
			foundKeywordsStr += match
			keywordSet[match] = struct{}{}
		}
	}
	return foundKeywordsStr
}

// runKeywords is RunFile for the keyword check: the file's own content at file
// scope, its members at archive-member scope. Either way the content is
// acquired ONCE here and handed to every rule that matched.
func runKeywords(ctx context.Context, file model.File, scope Scope, batch *Batch, rules []*BoundRule) []model.Message {
	if scope == ScopeArchiveMember {
		return keywordsInArchive(ctx, file, batch, rules)
	}
	return keywordsInFile(ctx, file, batch, rules)
}

// fileReadSkip notes a file whose content could not be read; an archive is
// left to the archive pass.
func fileReadSkip(file model.File, err error) []model.Message {
	if file.IsArchive {
		return nil
	}
	return []model.Message{model.NewSkip(file, model.ContentScan, model.Cause{Reason: model.ReasonUnreadable, Transient: model.IsTransientRead(err)})}
}

func keywordsInArchive(ctx context.Context, file model.File, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message

	// Its size is no gate here: the package totals decided before the walk.
	if _, err := os.Stat(file.Path); err != nil {
		batch.logger.WarnFile(file, "Error getting file info '%s': %v", file.Path, err)
		// One of a format this pass does not handle is acknowledged at file scope.
		if !file.IsArchive {
			return messages
		}
		return append(messages, model.NewSkip(file, model.ContentScan, model.Cause{Reason: model.ReasonUnreadable, Level: model.CauseArchive, Transient: model.IsTransientRead(err)}))
	}

	// The run's secrets scan, when it shares this walk, stages every member the
	// walk yields; nil otherwise.
	staging := batch.run.stageArchive(batch, file)

	// Whether the per-rule member gates still have to run is a property of what
	// the walk was given (batch.admit), which Compile decided over the whole
	// plan - never of how many rules this archive happened to match.
	perRule := batch.perRule
	// The entry's rules folded into one pass over deduplicated units: a member
	// two rules of one check both admit is scanned once and reported once,
	// naming both.
	merged := batch.merged
	var active uint64
	if !perRule {
		active = merged.active(rules)
	}
	// One body per archive, not per member: a scan reads it and never retains it.
	// memberLower is kept between members only up to config.KeptLowerMax.
	body, lowered := make([][]byte, 1), make([][]byte, 1)
	var memberLower []byte
	var pathScratch, nameScratch config.Scratch // a Scratch belongs to one goroutine
	// scanned: some member reached a rule of this check.
	scanned := false

	// Dispatch's hand-off, file.MemberNames: the walk notes the member names it
	// passes so the name checks need no second decompression. Nil for every
	// caller but the one dispatch routine that fuses the two walks.
	skips := parsers.WalkArchive(ctx, batch.logger, file, parsers.WalkRequest{Limits: batch.limits, Admit: batch.admit, Names: file.MemberNames, Junk: batch.junk.walkTest(file), Pool: batch.pool}, func(m parsers.Member) bool {
		// Cancellation is observed per MEMBER: the member in progress finishes,
		// the walk stops, and the messages (plus the walk's acknowledgements
		// below) stand as partial results.
		if ctx.Err() != nil {
			return false
		}
		staging.add(ctx, m) // before any rule's gate: the scan wants every member
		fileName, fileContent := m.Name, m.Content

		// The rules whose own gate admits THIS member: a unit runs when one of
		// them contributed it, and its finding names exactly those of them that
		// did.
		if perRule {
			pathScratch.Set(fileName)
			nameScratch.Set(path.Base(fileName))
			active = 0
			for _, rule := range rules {
				if rule.matchMember(&pathScratch, &nameScratch) {
					active |= rule.bit
				}
			}
			if active == 0 {
				return true
			}
		}

		scanned = true
		// Lower once per member, into a scratch reused across members; every
		// rule and every keyword set scans the shared copy.
		memberLower = lowerInto(memberLower, fileContent)
		body[0], lowered[0] = fileContent, memberLower

		// The member's File is built only when a unit actually reports.
		var archivedFile model.File
		var src model.Source // boxed once per member, shared by all findings
		built := false

		for i := range merged.units {
			u := &merged.units[i]
			hit := u.mask & active
			if hit == 0 {
				continue
			}
			found := u.scan(ctx, model.File{}, body, lowered)
			if len(found) == 0 {
				continue
			}
			if !built {
				archivedFile = model.NewMember(file, fileName, int64(len(fileContent)))
				src = archivedFile
				built = true
			}
			for j := range found {
				found[j].Source = src
			}
			messages = append(messages, tag(u.attribution(hit), found)...)
		}
		// The member's reservation ends with this call: keep neither its bytes
		// nor a lowercase copy over config.KeptLowerMax while the walk waits for the next.
		body[0], lowered[0] = nil, nil
		if cap(memberLower) > config.KeptLowerMax {
			memberLower = nil
		}
		return true
	})

	// Thread out the skip acknowledgements the walk collected, a walk that
	// found no scannable member included.
	staging.end(ctx, skips)
	if perRule && len(skips) > 0 {
		// The walk admitted the union of the rules' filters: a member's skip
		// stands, as its finding would, only where one rule's own filter
		// admits the member. The secrets scan above keeps them all.
		skips = slices.DeleteFunc(slices.Clone(skips), func(s model.Cause) bool {
			if s.Level != model.CauseMember {
				return false
			}
			pathScratch.Set(s.Member)
			nameScratch.Set(path.Base(s.Member))
			return !slices.ContainsFunc(rules, func(rule *BoundRule) bool { return rule.matchMember(&pathScratch, &nameScratch) })
		})
	}
	if !scanned {
		skips = unscanned(skips)
	}
	messages = append(messages, model.CauseNotes(model.ContentScan, file, skips)...)
	return messages
}

// unscanned marks the archive causes of a walk that gave the check nothing to
// scan, so their notes are skips; skips itself is not changed.
func unscanned(skips []model.Cause) []model.Cause {
	var out []model.Cause
	for i := range skips {
		if skips[i].Level == model.CauseArchive {
			if out == nil {
				out = slices.Clone(skips)
			}
			out[i].Unscanned = true
		}
	}
	if out == nil {
		return skips
	}
	return out
}

func keywordsInFile(ctx context.Context, file model.File, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message

	fileInfo, err := os.Stat(file.Path)
	if err != nil {
		batch.logger.WarnFile(file, "Error getting file info '%s': %v", file.Path, err)
		return append(messages, fileReadSkip(file, err)...)
	}
	// Collectors list directories and special files too; only a regular file has
	// content to scan, and a FIFO would block the read.
	if !fileInfo.Mode().IsRegular() {
		return messages
	}

	// A file over maxFileSize is acknowledged. An archive is silent here: the
	// archive pass reads it under the package totals. Under the cap, file scope
	// still content-sniffs an archive.
	if fileInfo.Size() > batch.limits.MaxFileSize {
		if file.IsArchive {
			return messages
		}
		return append(messages, model.NewSkip(file, model.ContentScan, model.Cause{Reason: model.ReasonSize, Limit: batch.limits.MaxFileSize}))
	}

	// Top-level OOXML and PDF containers are scanned through their extracted
	// text: by name before the text sniff, a PDF by content after it.
	text, held, skips, ok := parsers.ExtractText(ctx, batch.logger, file, batch.limits, batch.pool)
	defer held.Release()
	if ok {
		return scanExtracted(ctx, file, batch, rules, text, skips)
	}

	isText, sample, err := isTextFile(file.Path, file.Name)
	if err != nil {
		batch.logger.WarnFile(file, "Error reading file '%s': %v", file.Path, err)
		return append(messages, fileReadSkip(file, err)...)
	}

	if isText {
		// Whole or streamed, a text file holds at most config.TextFileReserve.
		held, skips, ok := parsers.ReserveFile(ctx, batch.pool, config.TextFileReserve)
		if !ok { // a pool under 5 MiB (tests only), or cancelled
			return append(messages, model.CauseNotes(model.ContentScan, file, skips)...)
		}
		defer held.Release()
		if fileInfo.Size() > config.StreamChunk {
			return append(messages, streamKeywords(ctx, file, fileInfo.Size(), batch, rules)...)
		}
		content, err := os.ReadFile(file.Path)
		if err != nil {
			batch.logger.WarnFile(file, "Error reading file '%s': %v", file.Path, err)
			return append(messages, fileReadSkip(file, err)...)
		}
		body := [][]byte{content}
		lowered := lowerAll(body)
		var src model.Source // the file boxed once, shared by every finding
		messages = scanUnits(ctx, messages, file, batch, rules, body, lowered, &src)
	} else if !file.IsArchive {
		// A PDF by its content is extracted; any other binary file is not
		// scanned, and an archive is left to the archive pass.
		text, held, skips, ok := parsers.ExtractPDF(ctx, batch.logger, file, batch.limits, batch.pool, sample)
		defer held.Release()
		if ok {
			return scanExtracted(ctx, file, batch, rules, text, skips)
		}
		messages = append(messages, model.NewSkip(file, model.ContentScan, model.Cause{Reason: model.ReasonBinary}))
	}
	return messages
}

// scanExtracted scans the text extracted from a top-level xlsx, docx or PDF,
// and offers it to the secrets scan.
func scanExtracted(ctx context.Context, file model.File, batch *Batch, rules []*BoundRule, text [][]byte, skips []model.Cause) []model.Message {
	batch.run.offerText(ctx, batch, file, text, skips)
	notes := model.CauseNotes(model.ContentScan, file, skips)
	if len(text) == 0 {
		return notes
	}
	// An xlsx, docx or PDF reports like a text file: its blocks or pages
	// are one body, joined as an archive member's are, so a rule reports
	// once per file and not once per block or page.
	body := [][]byte{bytes.Join(text, []byte("\n"))}
	lowered := lowerAll(body)
	var src model.Source // the file boxed once, shared by every finding
	return scanUnits(ctx, notes, file, batch, rules, body, lowered, &src)
}

// streamUnit is one keyword unit of a streamed file's walk, resolved before the
// first chunk: which units run, and the names their findings carry, are
// properties of the FILE.
type streamUnit struct {
	set   keywordSet
	names []string
	found []string
	seen  map[string]struct{}
}

// streamKeywords scans a text file too large to hold: it is read ONCE, chunk by
// chunk, and every unit sees every chunk.
func streamKeywords(ctx context.Context, file model.File, size int64, batch *Batch, rules []*BoundRule) []model.Message {
	merged := batch.merged
	active := merged.active(rules)
	scans := make([]streamUnit, 0, len(merged.units))
	for i := range merged.units {
		u := &merged.units[i]
		hit := u.mask & active
		if hit == 0 {
			continue
		}
		scans = append(scans, streamUnit{set: u.keywords, names: u.attribution(hit)})
	}
	err := streamChunks(ctx, file.Path, size, func(chunk, lowered []byte) {
		for i := range scans {
			s := &scans[i]
			if len(s.found) == len(s.set.matcher.patterns) {
				continue // every keyword of the set is found: later chunks add nothing
			}
			for _, match := range s.set.matcher.find(chunk, lowered) {
				// Keyed on the LOWERED match: "Admin" in one chunk and "ADMIN"
				// in a later one are one keyword, kept as first found - the
				// spelling the whole-file scan quotes.
				key := strings.ToLower(match)
				if _, dup := s.seen[key]; dup {
					continue
				}
				if s.seen == nil {
					s.seen = make(map[string]struct{})
				}
				s.seen[key] = struct{}{}
				s.found = append(s.found, match)
			}
		}
	})
	var messages []model.Message
	var src model.Source // the file boxed once, shared by every finding
	for _, s := range scans {
		if len(s.found) == 0 {
			continue
		}
		slices.Sort(s.found)
		found := sourceAll(&src, file, []model.Message{s.set.finding(s.found)})
		messages = append(messages, tag(s.names, found)...)
	}
	if err != nil {
		batch.logger.WarnFile(file, "Error streaming file '%s': %v", file.Path, err)
		messages = append(messages, fileReadSkip(file, err)...)
	}
	return messages
}

// lowerAll lowercases each body entry once so every keyword set scans the
// shared copies instead of re-lowering per set.
func lowerAll(body [][]byte) [][]byte {
	lowered := make([][]byte, len(body))
	for i, entry := range body {
		lowered[i] = bytes.ToLower(entry)
	}
	return lowered
}
