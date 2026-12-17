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

// streamChunks hands each chunk of a file too large to hold, as UTF-8, with its lowercase copy, to scan.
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
	// Reused across chunks: rebuilding and re-lowering per chunk allocated ~2MB of garbage per 1MB read.
	combined := make([]byte, 0, config.StreamChunk+len(overlapBuf))
	lowerScratch := make([]byte, 0, config.StreamChunk+len(overlapBuf))

	var utf16Decoded io.Reader
	for first := true; ; first = false {
		if ctx.Err() != nil {
			return nil // partial scan: the messages collected so far stand
		}
		var n int
		if utf16Decoded == nil {
			n, err = file.Read(buffer)
		} else if n, err = io.ReadFull(utf16Decoded, buffer); err == io.ErrUnexpectedEOF {
			err = io.EOF
		}
		if first && parsers.StartsUTF16(buffer[:n]) {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			utf16Decoded = parsers.UTF16Decoder(io.LimitReader(f, size))
			continue
		}
		if n == 0 {
			if err != nil && err != io.EOF {
				return err
			}
			break
		}

		combined = append(append(combined[:0], overlap...), buffer[:n]...)
		lowerScratch = lowerInto(lowerScratch, combined)
		scan(combined, lowerScratch)

		// Keep the last StreamOverlap bytes so patterns spanning two chunks are caught.
		overlapSize := len(overlapBuf)
		if n < overlapSize {
			overlapSize = n
		}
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

// lowerInto lowercases src into dst's backing array, byte-identical to bytes.ToLower.
// dst is sized for src once: it regrows only where the lowercase text is longer than src.
func lowerInto(dst, src []byte) []byte {
	dst = slices.Grow(dst[:0], len(src))
	for i := 0; i < len(src); {
		if src[i] < utf8.RuneSelf {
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
		// Like bytes.Map(unicode.ToLower): each invalid UTF-8 byte becomes one RuneError of width 1.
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

// fileReadNote notes a file whose content could not be read; an archive is
// left to the archive pass.
func fileReadNote(file model.File, err error) []model.Message {
	if file.IsArchive {
		return nil
	}
	return []model.Message{model.NewNote(file, model.ContentScan, model.Cause{Reason: model.ReasonUnreadable, Transient: model.IsTransientRead(err), Err: err})}
}

// keywordsInArchive scans an archive's members in one walk. Its size is no gate here: the
// package totals decided before the walk. Cancellation is observed per member: the member in
// progress finishes, and what was found so far, with the walk's notes, stands as partial.
func keywordsInArchive(ctx context.Context, file model.File, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message

	if _, err := os.Stat(file.Path); err != nil {
		return append(messages, model.NewNote(file, model.ContentScan, model.Cause{Reason: model.ReasonUnreadable, Level: model.CauseArchive, Transient: model.IsTransientRead(err), Err: err}))
	}

	staging := secretsOf(batch).stageArchive(batch, file)
	perRule := batch.perRule
	merged := batch.merged
	var active uint64
	if !perRule {
		active = merged.active(rules)
	}
	body, lowered := make([][]byte, 1), make([][]byte, 1)
	var lowerScratch []byte
	var pathScratch, nameScratch config.Scratch // a Scratch belongs to one goroutine
	reachedRule := false

	causes := parsers.WalkArchive(ctx, batch.logger, file, parsers.WalkRequest{Limits: batch.limits, Admit: batch.admit, Names: file.MemberNames, Junk: batch.junk.walkTest(file), Pool: batch.pool}, func(m parsers.Member) bool {
		if ctx.Err() != nil {
			return false
		}
		staging.add(ctx, m) // before any rule's gate: the scan wants every member
		fileName, fileContent := m.Name, m.Content

		if perRule {
			if active = memberRules(rules, fileName, &pathScratch, &nameScratch); active == 0 {
				return true
			}
		}

		reachedRule = true
		lowerScratch = lowerInto(lowerScratch, fileContent)
		body[0], lowered[0] = fileContent, lowerScratch

		var archivedFile model.File
		var src model.Source // boxed once per member, shared by all findings
		fileBuilt := false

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
			if !fileBuilt {
				archivedFile = model.NewMember(file, fileName, int64(len(fileContent)))
				src = archivedFile
				fileBuilt = true
			}
			for j := range found {
				found[j].Source = src
			}
			messages = append(messages, tag(u.attribution(hit), found)...)
		}
		lowerScratch = dropMemberRefs(body, lowered, lowerScratch)
		return true
	})

	staging.end(ctx, causes)
	if perRule && len(causes) > 0 {
		causes = causesRulesAdmit(causes, rules, &pathScratch, &nameScratch)
	}
	if !reachedRule {
		causes = unscanned(causes)
	}
	messages = append(messages, model.CauseNotes(model.ContentScan, file, causes)...)
	return messages
}

// memberRules is the mask of the rules whose own gate admits this member: a unit runs when one
// of them contributed it, and its finding names exactly those that did. Only batch.perRule asks,
// which Compile decided over the whole plan, never by how many rules this archive matched.
func memberRules(rules []*BoundRule, name string, pathScratch, nameScratch *config.Scratch) uint64 {
	pathScratch.Set(name)
	nameScratch.Set(path.Base(name))
	var active uint64
	for _, rule := range rules {
		if rule.matchMember(pathScratch, nameScratch) {
			active |= rule.bit
		}
	}
	return active
}

// dropMemberRefs empties the one body every member shares (a scan never retains it): the
// member's pool reservation ends with the walk's callback, so neither its bytes nor a
// lowercase copy over config.KeptLowerMax stay while the walk waits for the next.
func dropMemberRefs(body, lowered [][]byte, lowerScratch []byte) []byte {
	body[0], lowered[0] = nil, nil
	if cap(lowerScratch) > config.KeptLowerMax {
		return nil
	}
	return lowerScratch
}

// causesRulesAdmit keeps the walk's causes as its findings would stand: the walk admitted the
// union of the rules' filters, so a member's cause stays only where one rule's own filter
// admits the member. The secrets scan has kept them all already; causes itself is not changed.
func causesRulesAdmit(causes []model.Cause, rules []*BoundRule, pathScratch, nameScratch *config.Scratch) []model.Cause {
	return slices.DeleteFunc(slices.Clone(causes), func(c model.Cause) bool {
		if c.Level != model.CauseMember {
			return false
		}
		pathScratch.Set(c.Member)
		nameScratch.Set(path.Base(c.Member))
		return !slices.ContainsFunc(rules, func(rule *BoundRule) bool { return rule.matchMember(pathScratch, nameScratch) })
	})
}

// unscanned marks the archive causes of a walk that gave the check nothing to
// scan, so their notes are not partial; causes itself is not changed.
func unscanned(causes []model.Cause) []model.Cause {
	var out []model.Cause
	for i := range causes {
		if causes[i].Level == model.CauseArchive {
			if out == nil {
				out = slices.Clone(causes)
			}
			out[i].Unscanned = true
		}
	}
	if out == nil {
		return causes
	}
	return out
}

// keywordsInFile scans a regular file's content (a FIFO would block the read). A file over
// maxFileSize gets a note; an archive is left to the archive pass, but under the cap file scope
// still content-sniffs it. OOXML and PDF named so go through their text before the sniff.
func keywordsInFile(ctx context.Context, file model.File, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message

	fileInfo, err := os.Stat(file.Path)
	if err != nil {
		return append(messages, fileReadNote(file, err)...)
	}
	if !fileInfo.Mode().IsRegular() {
		return messages
	}

	if fileInfo.Size() > batch.limits.MaxFileSize {
		if file.IsArchive {
			return messages
		}
		return append(messages, model.NewNote(file, model.ContentScan, model.Cause{Reason: model.ReasonSize, Limit: batch.limits.MaxFileSize}))
	}

	text, held, causes, ok := parsers.ExtractText(ctx, batch.logger, file, batch.limits, batch.pool)
	defer held.Release()
	if ok {
		return scanExtracted(ctx, file, batch, rules, text, causes)
	}

	isText, sample, err := isTextFile(file.Path, file.Name)
	if err != nil {
		return append(messages, fileReadNote(file, err)...)
	}

	if isText {
		messages = textKeywords(ctx, file, fileInfo.Size(), batch, rules)
	} else if !file.IsArchive {
		messages = binaryKeywords(ctx, file, sample, batch, rules)
	}
	return messages
}

// textKeywords scans a text file, whole or streamed; either way it holds at most
// config.TextFileReserve.
func textKeywords(ctx context.Context, file model.File, size int64, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message
	held, causes, ok := parsers.ReserveFile(ctx, batch.pool, config.TextFileReserve)
	if !ok { // a pool under 5 MiB (tests only), or cancelled
		return append(messages, model.CauseNotes(model.ContentScan, file, causes)...)
	}
	defer held.Release()
	if size > config.StreamChunk {
		return append(messages, streamKeywords(ctx, file, size, batch, rules)...)
	}
	// Not parsers.ReadText: it would reserve again what TextFileReserve already holds.
	content, err := os.ReadFile(file.Path)
	if err != nil {
		return append(messages, fileReadNote(file, err)...)
	}
	body := [][]byte{parsers.UTF8Text(content)}
	lowered := lowerAll(body)
	var src model.Source // the file boxed once, shared by every finding
	return scanUnits(ctx, messages, file, batch, rules, body, lowered, &src)
}

// binaryKeywords extracts a PDF by its content, after the text sniff; any other binary
// file is noted as not scanned.
func binaryKeywords(ctx context.Context, file model.File, sample []byte, batch *Batch, rules []*BoundRule) []model.Message {
	text, held, causes, ok := parsers.ExtractPDF(ctx, batch.logger, file, batch.limits, batch.pool, sample)
	defer held.Release()
	if ok {
		return scanExtracted(ctx, file, batch, rules, text, causes)
	}
	return []model.Message{model.NewNote(file, model.ContentScan, model.Cause{Reason: model.ReasonBinary})}
}

// scanExtracted scans text extracted from a top-level xlsx, docx or PDF and offers it to the secrets scan.
func scanExtracted(ctx context.Context, file model.File, batch *Batch, rules []*BoundRule, text [][]byte, causes []model.Cause) []model.Message {
	secretsOf(batch).offerText(ctx, batch, file, text, causes)
	notes := model.CauseNotes(model.ContentScan, file, causes)
	if len(text) == 0 {
		return notes
	}
	// Blocks or pages are one body, as for an archive member, so a rule reports once per file.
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

// streamKeywords scans a text file too large to hold: one read, every unit sees every chunk.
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
				// Keyed on the lowered match; the first spelling found is kept, as the whole-file scan quotes it.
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
		messages = append(messages, fileReadNote(file, err)...)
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
