package checks

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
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

var invalidFileNameChars [256]bool

func init() {
	// Control chars (0x00–0x1F)
	for c := byte(0); c < 32; c++ {
		invalidFileNameChars[c] = true
	}
	// Your full set of special chars:
	//  ~ ! @ # $ % ^ & * ( ) ` ; < > ? , [ ] { } ' "
	for _, c := range []byte{
		'~', '!', '@', '#', '$', '%', '^', '&', '*',
		'(', ')', '`', ';', '<', '>', '?', ',',
		'[', ']', '{', '}', '\'', '"',
	} {
		invalidFileNameChars[c] = true
	}
}

// hasFileNameSpecialChars returns a non-empty slice if file.Name contains
// any invalid/special characters.
func hasFileNameSpecialChars(file model.File) []model.Message {
	for i := 0; i < len(file.Name); i++ {
		if invalidFileNameChars[file.Name[i]] {
			return []model.Message{{
				Content: fmt.Sprintf("File name contains invalid character: %q", file.Name[i]),
				Source:  file,
			}}
		}
	}
	return []model.Message{}
}

// isFileNameTooLong measures the last path component of file.Name, cut at the
// last separator of either kind.
func isFileNameTooLong(file model.File, maxLength int) []model.Message {
	name := folderName(file.Name)
	if len(name[strings.LastIndexAny(name, "/\\")+1:]) > maxLength {
		return []model.Message{{Content: "File name is too long.", Source: file}}
	}
	return []model.Message{}
}

// folderName drops a folder member's one trailing separator, "/" or "\" (a
// zip made on Windows), so that a name check reads the folder's own name
// instead of the empty text after it.
func folderName(name string) string {
	if n := len(name); n > 0 && (name[n-1] == '/' || name[n-1] == '\\') {
		return name[:n-1]
	}
	return name
}

// defaultMaxFileNameLength is the name-length limit, in bytes, of a rule that
// sets no maxLength.
const defaultMaxFileNameLength = 64

// bindFileNameTooLong binds the name-length rule: its limit, type-checked here
// and closed over, so a scan compares and does nothing else. A rule carries the
// limit as its one parameter set; a rule without one takes the default.
func bindFileNameTooLong(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
	sets, err := ruleSets(spec, "maxLength")
	if err != nil {
		return nil, err
	}
	if len(sets) > 1 {
		return nil, fmt.Errorf("check %q takes one parameter set", spec.Check)
	}
	maxLength := defaultMaxFileNameLength
	if len(sets) == 1 {
		if v, present := sets[0]["maxLength"]; present {
			n, isInt := v.(int64)
			if !isInt || n <= 0 || n > math.MaxInt {
				return nil, fmt.Errorf("%q has the wrong type or an invalid value (%#v)", "maxLength", v)
			}
			maxLength = int(n)
		}
	}
	return &BoundRule{
		Rule:  spec.Name,
		Rules: []string{spec.Name},
		units: []unit{{
			scan: func(_ context.Context, file model.File, _, _ [][]byte) []model.Message {
				return isFileNameTooLong(file, maxLength)
			},
			// Two rules with the same limit are one scan.
			key: unitKeyOf(maxLength),
		}},
	}, nil
}

// streamChunkSize is both the streamed read size and the streaming threshold:
// files strictly larger than one chunk are streamed, smaller ones are read
// whole. 1MB chunks (increased for better performance).
const streamChunkSize = 1024 * 1024

// streamChunks reads a file too large to hold in one piece and hands each chunk
// to scan together with its lowercase copy.
func streamChunks(ctx context.Context, filePath string, size int64, scan func(chunk, lowered []byte)) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	file := io.LimitReader(f, size)

	buffer := make([]byte, streamChunkSize)
	var overlapBuf [2048]byte // Dedicated tail copy so the combined buffer can be reused
	overlap := overlapBuf[:0]
	// Reused across chunks: rebuilding and re-lowering combined per chunk
	// allocated ~2MB of garbage per 1MB read.
	combined := make([]byte, 0, streamChunkSize+len(overlapBuf))
	lowerScratch := make([]byte, 0, streamChunkSize+len(overlapBuf))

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

		// Keep last 2KB as overlap for next chunk to ensure patterns spanning chunks are caught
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

func hasOnlyASCII(file model.File) []model.Message {
	var nonASCII string
	for _, r := range file.Name {
		if r > unicode.MaxASCII {
			nonASCII += string(r)
		}
	}
	if nonASCII != "" {
		return []model.Message{{Content: "File name contains non-ASCII character: " + nonASCII, Source: file}}
	}
	return []model.Message{}
}

// Return true if c is a space character; otherwise, return false.
func hasNoWhiteSpace(file model.File) []model.Message {
	for i := 0; i < len(file.Name); i++ {
		if file.Name[i] == ' ' {
			return []model.Message{{Content: "File name contains spaces.", Source: file}}
		}
	}
	return []model.Message{}
}

// isTextFile reports whether a file is text, by the one rule top-level files
// and archive members share (parsers.IsText).
func isTextFile(filePath, name string) (bool, error) {
	return parsers.IsText(name, func() ([]byte, error) {
		file, err := os.Open(filePath)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		sample := make([]byte, 8192)
		n, err := io.ReadFull(file, sample)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return nil, err
		}
		return sample[:n], nil
	})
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
	return model.Message{Content: set.info + " '" + joinMatches(matches) + "'"}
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

// fileReadSkip is unreadableSkip at file scope.
func fileReadSkip(file model.File, err error) []model.Message {
	if file.IsArchive && parsers.IsSupportedArchive(file.Name) {
		return nil
	}
	return []model.Message{unreadableSkip(file, fileUnreadableReason, parsers.IsTransientReadError(err))}
}

func keywordsInArchive(ctx context.Context, file model.File, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message

	// Its size is no gate here: the package totals decided before the walk.
	if _, err := os.Stat(file.Path); err != nil {
		batch.logger.FileWarningOf(file, "Error getting file info '%s': %v", file.Path, err)
		// One of a format this pass does not handle is acknowledged at file scope.
		if !parsers.IsSupportedArchive(file.Name) {
			return messages
		}
		return append(messages, unreadableSkip(file, archiveUnreadableReason, parsers.IsTransientReadError(err)))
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
	// memberLower is kept between members only up to maxKeptLower.
	body, lowered := make([][]byte, 1), make([][]byte, 1)
	var memberLower []byte
	var pathScratch, nameScratch config.Scratch // a Scratch belongs to one goroutine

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
		// nor a lowercase copy over maxKeptLower while the walk waits for the next.
		body[0], lowered[0] = nil, nil
		if cap(memberLower) > maxKeptLower {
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
		skips = slices.DeleteFunc(slices.Clone(skips), func(s parsers.Skip) bool {
			if s.Level != parsers.SkipMember {
				return false
			}
			pathScratch.Set(s.Member)
			nameScratch.Set(path.Base(s.Member))
			return !slices.ContainsFunc(rules, func(rule *BoundRule) bool { return rule.matchMember(&pathScratch, &nameScratch) })
		})
	}
	messages = append(messages, acks(contentScan, file, skips)...)
	return messages
}

// textFileReserve is what a top-level text file reserves in the run's RAM
// pool: a file read whole (<= streamChunkSize) or the streamed buffers, each
// with a lowercase copy up to 3x (an invalid byte becomes U+FFFD).
const textFileReserve = 5 << 20

// maxKeptLower caps the lowercase buffer kept between archive members: what
// a larger member needs is covered by its own reservation and dropped with it.
const maxKeptLower = 1 << 20

func keywordsInFile(ctx context.Context, file model.File, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message

	fileInfo, err := os.Stat(file.Path)
	if err != nil {
		batch.logger.FileWarningOf(file, "Error getting file info '%s': %v", file.Path, err)
		return append(messages, fileReadSkip(file, err)...)
	}
	// Collectors list directories and special files too; only a regular file has
	// content to scan, and a FIFO would block the read.
	if !fileInfo.Mode().IsRegular() {
		return messages
	}

	// A file over maxFileSize is acknowledged. An archive is silent here: the
	// archive pass reads it under the package totals; a bare .gz is acknowledged
	// here. Under the cap, file scope still content-sniffs an archive.
	if fileInfo.Size() > batch.limits.MaxFileSize {
		if file.IsArchive && parsers.IsSupportedArchive(file.Name) {
			return messages
		}
		return append(messages, oversizeSkip(file, batch.limits.MaxFileSize))
	}

	// Top-level OOXML and PDF containers are scanned through their extracted
	// text, before the text sniff.
	text, held, skips, ok := parsers.ExtractText(ctx, batch.logger, file, batch.limits, batch.pool)
	defer held.Release()
	batch.run.offerText(ctx, batch, file, text, skips, ok)
	if ok {
		notes := acks(contentScan, file, skips)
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

	isText, err := isTextFile(file.Path, file.Name)
	if err != nil {
		batch.logger.FileWarningOf(file, "Error reading file '%s': %v", file.Path, err)
		return append(messages, fileReadSkip(file, err)...)
	}

	if isText {
		// Whole or streamed, a text file holds at most textFileReserve.
		held, skips, ok := parsers.ReserveFile(ctx, batch.pool, textFileReserve)
		if !ok { // a pool under 5 MiB (tests only), or cancelled
			return append(messages, acks(contentScan, file, skips)...)
		}
		defer held.Release()
		if fileInfo.Size() > streamChunkSize {
			return append(messages, streamKeywords(ctx, file, fileInfo.Size(), batch, rules)...)
		}
		content, err := os.ReadFile(file.Path)
		if err != nil {
			batch.logger.FileWarningOf(file, "Error reading file '%s': %v", file.Path, err)
			return append(messages, fileReadSkip(file, err)...)
		}
		body := [][]byte{content}
		lowered := lowerAll(body)
		var src model.Source // the file boxed once, shared by every finding
		messages = scanUnits(ctx, messages, file, batch, rules, body, lowered, &src)
	} else if !parsers.IsSupportedArchive(file.Name) {
		// A binary file is not scanned; an archive is left to the archive pass.
		messages = append(messages, acks(contentScan, file, []parsers.Skip{{Kind: parsers.SkipBinary}})...)
	}
	return messages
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
		batch.logger.FileWarningOf(file, "Error streaming file '%s': %v", file.Path, err)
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

// bindValidName binds one name rule: one unit per parameter set, over the
// disallowed-name list type-checked here and never asserted again.
func bindValidName(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
	sets, err := ruleSets(spec, "disallowed_names")
	if err != nil {
		return nil, err
	}
	units := make([]unit, 0, len(sets))
	var junkNames []string
	for i, set := range sets {
		disallowed, err := stringList(set, "disallowed_names", i)
		if err != nil {
			return nil, err
		}
		if slices.Contains(disallowed, "") {
			return nil, fmt.Errorf("parameter set %d: %q holds an empty name, which every file and folder name ends with", i+1, "disallowed_names")
		}
		junkNames = append(junkNames, disallowed...)
		units = append(units, unit{
			scan: func(_ context.Context, file model.File, _, _ [][]byte) []model.Message {
				return isValidNameCore(file, disallowed)
			},
			// The list itself, quoted at load: two rules forbidding the same
			// names are one unit. Quoting is what keeps that faithful - a
			// separator alone spells ["a,b"] and ["a", "b"] the same way.
			key: unitKeyOf(fmt.Sprintf("%q", disallowed)),
		})
	}
	return &BoundRule{
		Rule:      spec.Name,
		Rules:     []string{spec.Name},
		units:     units,
		junkNames: junkNames,
	}, nil
}

// isValidNameCore judges a file or a folder by its own name, the last element
// of its path; the folders above it are the junk test's (junk.go).
func isValidNameCore(file model.File, invalidFileNames []string) []model.Message {
	name := ownName(file.Name)
	if file.IsDir || len(folderName(file.Name)) < len(file.Name) {
		if !disallowedName(name, invalidFileNames) {
			return nil
		}
		return []model.Message{{Content: "Folder has an invalid name: " + file.Name + ". Its contents were not checked.", Source: file}}
	}
	var messages []model.Message
	for _, invalidFileName := range invalidFileNames {
		// Check 'exact' match, then the suffix; both ignore case
		if strings.EqualFold(name, invalidFileName) {
			messages = append(messages, model.Message{Content: "File or Folder has an invalid name: " + file.Name, Source: file})
		} else if parsers.HasSuffixFold(name, invalidFileName) {
			messages = append(messages, model.Message{Content: "File has an invalid suffix: " + file.Name, Source: file})
		}
	}
	return messages
}
