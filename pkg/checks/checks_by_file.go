package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/optimization"
	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/readers"
	"github.com/eawag-rdm/pc/pkg/selector"
	"github.com/eawag-rdm/pc/pkg/structs"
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
func hasFileNameSpecialChars(file structs.File) []structs.Message {
	for i := 0; i < len(file.Name); i++ {
		if invalidFileNameChars[file.Name[i]] {
			return []structs.Message{{
				Content: fmt.Sprintf("File name contains invalid character: %q", file.Name[i]),
				Source:  file,
			}}
		}
	}
	return []structs.Message{}
}

// isFileNameTooLong measures the last path component of file.Name, cut at the
// last separator of either kind: at archive-file-list scope the name is the
// whole member path, and a member buried deep in an archive does not have a
// long name. A local file's name is that component already; a CKAN resource
// name is whatever the depositor typed and is measured the same way. The
// character checks deliberately read every component instead - an invalid
// character is invalid wherever in the path it sits.
func isFileNameTooLong(file structs.File, maxLength int) []structs.Message {
	if len(file.Name[strings.LastIndexAny(file.Name, "/\\")+1:]) > maxLength {
		return []structs.Message{{Content: "File name is too long.", Source: file}}
	}
	return []structs.Message{}
}

// defaultMaxFileNameLength is the name-length limit, in bytes, of a rule that
// sets no maxLength.
const defaultMaxFileNameLength = 64

// bindFileNameTooLong binds the name-length rule: its limit, type-checked here
// and closed over, so a scan compares and does nothing else. A rule carries the
// limit as its ONE parameter set; a rule without one takes the default.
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
			scan: func(_ context.Context, file structs.File, _, _ [][]byte, _ reporting) []structs.Message {
				return isFileNameTooLong(file, maxLength)
			},
			// Two rules with the same limit are one scan. The loader's
			// sibling-params refusal compares params as written, so a rule
			// without params and one with an explicit maxLength = 64 at the
			// same scope both load and merge here.
			key: unitKeyOf(maxLength),
		}},
	}, nil
}

// streamChunkSize is both the streamed read size and the streaming threshold:
// files strictly larger than one chunk are streamed, smaller ones are read
// whole. 1MB chunks (increased for better performance).
const streamChunkSize = 1024 * 1024

// maxStreamFileSize bounds a streamed read whatever the content-scan gate allows.
const maxStreamFileSize = 2 * 1024 * 1024 * 1024

// errStreamTooLarge is streamChunks' refusal of a file past maxStreamFileSize:
// a size verdict, acknowledged as oversize rather than as a failed read.
var errStreamTooLarge = errors.New("file too large")

// streamChunks reads a file too large to hold in one piece and hands each chunk
// to scan together with its lowercase copy. Chunks overlap by 2KB so a keyword
// spanning a boundary is still found. The file is read ONCE however many rules
// scan it. ctx is observed between chunks: a fired ctx stops the read and the
// chunks scanned so far stand.
func streamChunks(ctx context.Context, filePath string, scan func(chunk, lowered []byte)) error {
	file, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer file.Close()

	// Check file size
	fileInfo, err := file.Stat()
	if err != nil {
		return err
	}
	if fileInfo.Size() > maxStreamFileSize {
		return fmt.Errorf("%w: %d bytes (max %d)", errStreamTooLarge, fileInfo.Size(), maxStreamFileSize)
	}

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

		// Combine overlap with new data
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
// byte-identical to bytes.ToLower: ASCII runs are bulk-copied and lowered
// byte-wise; non-ASCII runes are mapped through unicode.ToLower, and each
// invalid UTF-8 byte becomes one U+FFFD (so the output can be longer than the
// input). The caller must not retain the result past the next call, and dst
// and src must not share a backing array.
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

func hasOnlyASCII(file structs.File) []structs.Message {
	var nonASCII string
	for _, r := range file.Name {
		if r > unicode.MaxASCII {
			nonASCII += string(r)
		}
	}
	if nonASCII != "" {
		return []structs.Message{{Content: "File name contains non-ASCII character: " + nonASCII, Source: file}}
	}
	return []structs.Message{}
}

// Return true if c is a space character; otherwise, return false.
func hasNoWhiteSpace(file structs.File) []structs.Message {
	for i := 0; i < len(file.Name); i++ {
		if file.Name[i] == ' ' {
			return []structs.Message{{Content: "File name contains spaces.", Source: file}}
		}
	}
	return []structs.Message{}
}

// Common text file extensions
var textExtensions = map[string]bool{
	".txt": true, ".log": true, ".md": true, ".csv": true, ".json": true,
	".xml": true, ".html": true, ".css": true, ".js": true, ".py": true,
	".go": true, ".java": true, ".cpp": true, ".c": true, ".h": true,
	".sql": true, ".yml": true, ".yaml": true, ".toml": true, ".ini": true,
	".conf": true, ".config": true, ".properties": true, ".sh": true,
	".bat": true, ".ps1": true, ".rb": true, ".php": true, ".pl": true,
}

// isTextFile reports whether a file is text: by the extension of name (a CKAN
// FileStore path has none), else by sniffing the first 8 KB read from filePath.
func isTextFile(filePath, name string) (bool, error) {
	ext := strings.ToLower(filepath.Ext(name))
	if textExtensions[ext] {
		return true, nil
	}

	// Open the file for reading
	file, err := os.Open(filePath)
	if err != nil {
		return false, err
	}
	defer file.Close()

	// Read a larger sample for better detection
	const sampleSize = 8192 // Increased from 512 to 8KB
	buffer := make([]byte, sampleSize)
	n, err := file.Read(buffer)
	if err != nil && err != io.EOF {
		return false, err
	}

	if n == 0 {
		return true, nil // Empty files are considered text
	}

	// Check for null bytes (common in binary files)
	for i := 0; i < n; i++ {
		if buffer[i] == 0 {
			return false, nil // Binary file likely
		}
	}

	// Use HTTP detection as secondary check
	filetype := http.DetectContentType(buffer[:n])
	if strings.HasPrefix(filetype, "text/") {
		return true, nil
	}

	// Additional heuristic: check if most bytes are printable ASCII or common UTF-8
	printableCount := 0
	for i := 0; i < n; i++ {
		b := buffer[i]
		if (b >= 32 && b <= 126) || b == '\t' || b == '\n' || b == '\r' || b >= 128 {
			printableCount++
		}
	}

	// If more than 95% of sampled bytes are printable, consider it text
	textRatio := float64(printableCount) / float64(n)
	return textRatio >= 0.95, nil
}

// keywordSet is one bound keyword parameter set: the matcher built at load and
// the info string every finding of the set is reported with. Keyword lists are
// never merged into one automaton - each match must stay attributable to its
// own info string - so there is one matcher per set, not per rule.
//
// It doubles as that set's dedup key: optimization.GetMatcher interns matchers
// by keyword list, so two sets with the same keywords hold the same pointer and
// two rules that bound the same set are one unit.
type keywordSet struct {
	matcher *optimization.FastMatcher
	info    string
}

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
		bound := keywordSet{matcher: optimization.GetMatcher(keywords), info: info}
		units = append(units, unit{
			scan: func(ctx context.Context, _ structs.File, body, lowered [][]byte, report reporting) []structs.Message {
				return scanKeywords(ctx, bound, body, lowered, report)
			},
			key: unitKeyOf(bound),
		})
	}
	return &BoundRule{
		Rule:  spec.Name,
		Rules: []string{spec.Name},
		units: units,
	}, nil
}

// scanKeywords matches one bound set against every body entry and reports each
// finding the way the acquisition demands. ctx is observed per body entry
// (OOXML blocks, PDF pages) - never inside the byte scan - and a fired ctx
// returns the findings collected so far.
//
// The findings carry NO Source: boxing a File into one costs an allocation, so
// the caller stamps it through sourceAll and the acquisition pays for one box
// however many units report on it.
func scanKeywords(ctx context.Context, set keywordSet, body, lowered [][]byte, report reporting) []structs.Message {
	var messages []structs.Message
	for idx, entry := range body {
		if ctx.Err() != nil {
			return messages
		}
		if len(entry) == 0 {
			continue
		}
		matches := set.matcher.FindMatchesWithOriginalCaseLowered(entry, lowered[idx])
		if len(matches) == 0 {
			continue
		}
		if report == reportEach {
			for _, match := range matches {
				messages = append(messages, structs.Message{Content: set.info + " '" + match + "'"})
			}
			continue
		}
		found := joinMatches(matches)
		switch report {
		case reportIndexed:
			messages = append(messages, structs.Message{Content: set.info + " '" + found + "' in sheet/paragraph/table " + fmt.Sprintf("%d", idx)})
		case reportPaged:
			messages = append(messages, structs.Message{Content: fmt.Sprintf("%s '%s' (page %d)", set.info, found, idx+1)})
		default:
			messages = append(messages, structs.Message{Content: set.info + " '" + found + "'"})
		}
	}
	return messages
}

// sourceAll stamps the file one acquisition scanned onto its findings, boxing
// it at most once per acquisition however many rules reported: src carries the
// box across the calls of one acquisition, and is boxed on the first finding
// rather than eagerly, so a clean file allocates nothing.
func sourceAll(src *structs.Source, file structs.File, found []structs.Message) []structs.Message {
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
func runKeywords(ctx context.Context, file structs.File, scope Scope, batch *Batch, rules []*BoundRule) []structs.Message {
	if scope == ScopeArchiveMember {
		return keywordsInArchive(ctx, file, batch, rules)
	}
	return keywordsInFile(ctx, file, batch, rules)
}

// oversizeSkip acknowledges content the whole-file gate refuses, so every
// output surfaces that it was not scanned.
func oversizeSkip(file structs.File, subject string, size, limit int64) structs.Message {
	reason := fmt.Sprintf("Skipped content scan of %s: file size (%d bytes) exceeds maximum (%d bytes).", subject, size, limit)
	return structs.Skip(file, reason)
}

// fileUnreadableReason acknowledges a file whose content could not be read.
const fileUnreadableReason = "Skipped content scan of file: file could not be read."

// archiveUnreadableReason acknowledges an archive whose file could not be read.
const archiveUnreadableReason = "Skipped content scan of archive: archive could not be read."

// unreadableSkip acknowledges content that could not be read, so it never reads
// as scanned and clean; transient keeps it uncached.
func unreadableSkip(file structs.File, reason string, transient bool) structs.Message {
	skip := structs.Skip(file, reason)
	skip.Transient = transient
	return skip
}

// fileReadSkip is unreadableSkip at file scope. An archive of a format the
// archive pass handles is silent, as at the oversize gate: that pass reads the
// same file and owns the acknowledgement. A keyword rule scoped to file only
// therefore leaves an unreadable archive unacknowledged - accepted. One of a
// format that pass does not handle (a bare .gz) is acknowledged here.
func fileReadSkip(file structs.File, err error) []structs.Message {
	if file.IsArchive && readers.IsSupportedArchive(file.Name) {
		return nil
	}
	return []structs.Message{unreadableSkip(file, fileUnreadableReason, readers.IsTransientReadError(err))}
}

func keywordsInArchive(ctx context.Context, file structs.File, batch *Batch, rules []*BoundRule) []structs.Message {
	var messages []structs.Message

	// Check if the archive file itself exceeds the configured maximum size for content scanning
	// This prevents conflicting behavior where archive is listed as "skipped" but contents still scanned
	fileInfo, err := os.Stat(file.Path)
	if err != nil {
		output.GlobalLogger.FileWarningOf(file, "Error getting file info '%s': %v", file.Path, err)
		// One of a format this pass does not handle is acknowledged at file scope.
		if !readers.IsSupportedArchive(file.Name) {
			return messages
		}
		return append(messages, unreadableSkip(file, archiveUnreadableReason, readers.IsTransientReadError(err)))
	}

	// The acquisition reads its bounds from the batch: they belong to the whole
	// (check, scope) entry, not to whichever rule happens to be first.
	if fileInfo.Size() > batch.maxContentScan {
		return append(messages, oversizeSkip(file, "archive", fileInfo.Size(), batch.maxContentScan))
	}

	archiveIterator := readers.InitArchiveIterator(ctx, file, batch.limits, batch.admit)
	defer archiveIterator.Close()
	// Dispatch's hand-off: the walk below notes the member names it passes so the
	// name checks need no second decompression. Nil for every caller but the one
	// dispatch routine that fuses the two walks.
	archiveIterator.MemberNames = file.MemberNames
	hasMembers := archiveIterator.HasFilesToUnpack()
	// The run's secrets scan, when it shares this walk, stages every member the
	// walk yields; nil otherwise.
	staging := batch.run.beginArchive(batch, file, archiveIterator)
	if !hasMembers {
		batch.run.endArchive(ctx, staging, archiveIterator)
		// Even with no scannable members, the iterator may have skipped members
		// (too large / over memory budget). Surface those acknowledgements.
		messages = append(messages, acks(contentScan, file, archiveIterator.Skips())...)
		return messages
	}

	// Whether the per-rule member gates still have to run is a property of what
	// the iterator was given (batch.admit), which Compile decided over the whole
	// plan - never of how many rules this archive happened to match.
	perRule := batch.perRule
	// The entry's rules folded into ONE pass over deduplicated units: a member
	// two rules of one check both admit is scanned once and reported once,
	// naming both. The gates are skipped only where the entry's single rule
	// handed the iterator its own filter (memberAdmission), and that rule
	// contributes to every member, so its mask is resolved here for the whole
	// archive.
	merged := batch.merged
	var active uint64
	if !perRule {
		active = merged.active(rules)
	}
	// One body per archive, not per member: a scan reads it and never retains it.
	body, lowered := make([][]byte, 1), make([][]byte, 1)
	var memberLower []byte
	var pathScratch, nameScratch selector.Scratch // a Scratch belongs to one goroutine

	for archiveIterator.HasNext() {
		// Cancellation is observed per MEMBER: the member in progress finishes,
		// the walk stops, and the messages (plus the iterator's
		// acknowledgements below) stand as partial results.
		if ctx.Err() != nil {
			break
		}
		archiveIterator.Next()
		batch.run.addMember(staging, archiveIterator) // before any rule's gate: the scan wants every member
		fileName, fileContent, fileSize := archiveIterator.UnpackedFile()

		// The rules whose own gate admits THIS member: a unit runs when one of
		// them contributed it, and its finding names exactly those of them that
		// did. It decides ahead of the lowercasing below, so a member no gate
		// admits costs nothing per byte.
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
				continue
			}
		}

		// Lower once per member, into a scratch reused across members; every
		// rule and every keyword set scans the shared copy.
		memberLower = lowerInto(memberLower, fileContent)
		body[0], lowered[0] = fileContent, memberLower

		// The member's File is built only when a unit actually reports: it costs
		// more than scanning a small member, and no unit here reads the file it
		// is handed (the member gate matched the member path directly), so the
		// scans are given the zero File. The scan leaves Source unset, so this
		// stamp is what attributes the finding to the member it was found in.
		var archivedFile structs.File
		var src structs.Source // boxed once per member, shared by all findings
		built := false

		for i := range merged.units {
			u := &merged.units[i]
			hit := u.mask & active
			if hit == 0 {
				continue
			}
			found := u.scan(ctx, structs.File{}, body, lowered, reportJoined)
			if len(found) == 0 {
				continue
			}
			if !built {
				archivedFile = structs.NewMember(file, fileName, int64(fileSize))
				src = archivedFile
				built = true
			}
			for j := range found {
				found[j].Source = src
			}
			messages = append(messages, tag(u.attribution(hit), found)...)
		}
	}

	// Thread out skip acknowledgements collected while iterating archive members.
	batch.run.endArchive(ctx, staging, archiveIterator)
	messages = append(messages, acks(contentScan, file, archiveIterator.Skips())...)
	return messages
}

func keywordsInFile(ctx context.Context, file structs.File, batch *Batch, rules []*BoundRule) []structs.Message {
	var messages []structs.Message

	// Large file warning removed - processing continues without notification

	// Check file size limit for content scanning
	fileInfo, err := os.Stat(file.Path)
	if err != nil {
		output.GlobalLogger.FileWarningOf(file, "Error getting file info '%s': %v", file.Path, err)
		return append(messages, fileReadSkip(file, err)...)
	}
	// Collectors list directories and special files too; only a regular file has
	// content to scan, and a FIFO would block the read.
	if !fileInfo.Mode().IsRegular() {
		return messages
	}

	// Check if file exceeds the configured maximum size for content scanning.
	// Emit a skip acknowledgement Message so every output (CLI plain, TUI, JSON)
	// surfaces that the file's content was not scanned. An archive is silent
	// here: dispatch routes it to the archive pass, whose size gate owns the
	// acknowledgement. A keyword rule scoped to file only therefore leaves an
	// over-cap archive unacknowledged - accepted; under the cap, file scope
	// still content-sniffs it (mislabelled text is scanned, a bare .gz acks as
	// binary).
	if fileInfo.Size() > batch.maxContentScan {
		if file.IsArchive {
			return messages
		}
		return append(messages, oversizeSkip(file, "file", fileInfo.Size(), batch.maxContentScan))
	}

	// Top-level OOXML and PDF containers are scanned through their extracted
	// text, BEFORE the text sniff. One that is not really a zip or a PDF falls
	// through (ok = false), so a text file misnamed .xlsx keeps being scanned as
	// text below. The run's secrets scan, if any, is handed the same text.
	text, skips, ok := extractFileText(ctx, file, batch.limits)
	batch.run.offerText(ctx, batch, file, text, skips, ok)
	if ok {
		notes := acks(contentScan, file, skips)
		if len(text.units) == 0 {
			return notes
		}
		report := reportIndexed
		if text.paged {
			report = reportPaged
		}
		lowered := lowerAll(text.units)
		var src structs.Source // the file boxed once, shared by every finding
		return scanUnits(ctx, notes, file, batch, rules, text.units, lowered, report, &src)
	}

	isText, err := isTextFile(file.Path, file.Name)
	if err != nil {
		output.GlobalLogger.FileWarningOf(file, "Error reading file '%s': %v", file.Path, err)
		return append(messages, fileReadSkip(file, err)...)
	}

	if isText {
		// Stream files larger than one chunk (reduced threshold for better performance)
		if fileInfo.Size() > streamChunkSize {
			return append(messages, streamKeywords(ctx, file, fileInfo.Size(), batch, rules)...)
		}
		// Use regular reading for smaller files
		content, err := os.ReadFile(file.Path)
		if err != nil {
			output.GlobalLogger.FileWarningOf(file, "Error reading file '%s': %v", file.Path, err)
			return append(messages, fileReadSkip(file, err)...)
		}
		body := [][]byte{content}
		lowered := lowerAll(body)
		var src structs.Source // the file boxed once, shared by every finding
		messages = scanUnits(ctx, messages, file, batch, rules, body, lowered, reportJoined, &src)
	} else {
		// Handle binary files
		body, skipMsg := tryReadBinary(file)
		if skipMsg != nil {
			messages = append(messages, *skipMsg)
		}
		lowered := lowerAll(body)
		// tryReadBinary hands over an empty body, so no unit can report here and
		// there is nothing to stamp.
		messages = scanUnits(ctx, messages, file, batch, rules, body, lowered, reportIndexed, nil)
	}
	return messages
}

// streamKey identifies one finding of a streamed file across its chunks: the
// unit that reported it - its position in this file's walk - and its lowered
// content. The pair IS the key, as a comparable struct - joining the two into
// one string allocated per finding per chunk, and every chunk re-finds what the
// chunks before it already reported. Keying on the unit keeps two units'
// verdicts on one file two findings, the way every acquisition that does not
// deduplicate at all reports them; two rules that bound the SAME unit report
// once, naming both.
type streamKey struct {
	unit    int
	content string
}

// keepNew appends the findings one unit reported that the chunks before it did
// not already carry.
func keepNew(messages []structs.Message, seen map[streamKey]struct{}, unit int, found []structs.Message) []structs.Message {
	for _, message := range found {
		// The content half is the LOWERED message: findings carry the original
		// case of the chunk they were found in, so "Admin" in one chunk and
		// "ADMIN" in another are one finding, once.
		key := streamKey{unit: unit, content: strings.ToLower(message.Content)}
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		messages = append(messages, message)
	}
	return messages
}

// streamUnit is one unit of a streamed file's walk, resolved before the first
// chunk: which units run, and the names their findings carry, are properties of
// the FILE - and a partially matched unit's names are BUILT, so resolving them
// per chunk would rebuild them for every chunk of a multi-gigabyte file.
type streamUnit struct {
	unit  *unit
	names []string
}

// streamKeywords scans a text file too large to hold: it is read ONCE, chunk by
// chunk, and every unit sees every chunk. Findings are deduplicated across
// chunks, so a keyword on every line is still reported once. It walks the units
// itself rather than through scanUnits, because the dedup happens per message.
func streamKeywords(ctx context.Context, file structs.File, size int64, batch *Batch, rules []*BoundRule) []structs.Message {
	var messages []structs.Message
	var src structs.Source // the file boxed once, shared by every finding
	seen := make(map[streamKey]struct{})
	// One wrapper pair for the whole file, not one per chunk: a scan borrows
	// both and never retains them.
	body, loweredBody := make([][]byte, 1), make([][]byte, 1)
	merged := batch.merged
	active := merged.active(rules)
	scans := make([]streamUnit, 0, len(merged.units))
	for i := range merged.units {
		u := &merged.units[i]
		hit := u.mask & active
		if hit == 0 {
			continue
		}
		scans = append(scans, streamUnit{unit: u, names: u.attribution(hit)})
	}
	err := streamChunks(ctx, file.Path, func(chunk, lowered []byte) {
		body[0], loweredBody[0] = chunk, lowered
		for i, s := range scans {
			found := sourceAll(&src, file, s.unit.scan(ctx, file, body, loweredBody, reportEach))
			messages = keepNew(messages, seen, i, tag(s.names, found))
		}
	})
	if err != nil {
		output.GlobalLogger.FileWarningOf(file, "Error streaming file '%s': %v", file.Path, err)
		if errors.Is(err, errStreamTooLarge) {
			// As at the content-scan gate: an archive is left to the archive pass.
			if file.IsArchive {
				return messages
			}
			return append(messages, oversizeSkip(file, "file", size, maxStreamFileSize))
		}
		messages = append(messages, fileReadSkip(file, err)...)
	}
	return messages
}

// archiveLimits packs the config-derived effective limits into the readers
// struct (readers stays config-free, so the tuple crosses here).
func archiveLimits(general *config.GeneralConfig) readers.ArchiveLimits {
	memberSize, totalMemory, memberCount := general.ArchiveLimits()
	return readers.ArchiveLimits{
		MaxMemberSize:  memberSize,
		MaxTotalMemory: totalMemory,
		MaxMemberCount: memberCount,
		MaxPDFPages:    general.EffectiveMaxPDFPages(),
		MaxPDFFileSize: general.EffectiveMaxPDFFileSize(),
	}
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

// tryReadBinary acknowledges genuine binary files (not archives - those go
// through the archive checks). OOXML containers are routed before the text
// sniff and never reach this point.
func tryReadBinary(file structs.File) ([][]byte, *structs.Message) {
	if !readers.IsSupportedArchive(file.Name) {
		skip := structs.Skip(file, "Binary file detected")
		return [][]byte{}, &skip
	}
	return [][]byte{}, nil
}

// bindValidName binds one name rule: one unit per parameter set, over the
// disallowed-name list type-checked here and never asserted again.
func bindValidName(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
	sets, err := ruleSets(spec, "disallowed_names")
	if err != nil {
		return nil, err
	}
	units := make([]unit, 0, len(sets))
	for i, set := range sets {
		disallowed, err := stringList(set, "disallowed_names", i)
		if err != nil {
			return nil, err
		}
		units = append(units, unit{
			scan: func(_ context.Context, file structs.File, _, _ [][]byte, _ reporting) []structs.Message {
				return isValidNameCore(file, disallowed)
			},
			// The list itself, quoted at load: two rules forbidding the same
			// names are one unit. Quoting is what keeps that faithful - a
			// separator alone spells [] and [""] the same way, and they are
			// opposites, "" being a suffix of every name.
			key: unitKeyOf(fmt.Sprintf("%q", disallowed)),
		})
	}
	return &BoundRule{
		Rule:  spec.Name,
		Rules: []string{spec.Name},
		units: units,
	}, nil
}

func isValidNameCore(file structs.File, invalidFileNames []string) []structs.Message {

	var folders []string
	var name string
	var messages []structs.Message

	name = file.Name
	// Check if the file name is a path and if it is, split it on either
	// separator: an archive written on Windows may use '\'.
	if strings.ContainsAny(file.Name, "/\\") {
		folders = strings.Split(strings.ReplaceAll(file.Name, "\\", "/"), "/")
		name = folders[len(folders)-1]
		// remove the file name from the path
		folders = folders[:len(folders)-1]
	}

	for _, invalidFileName := range invalidFileNames {
		// Check 'exact' match, then the suffix; both ignore case
		if strings.EqualFold(name, invalidFileName) {
			messages = append(messages, structs.Message{Content: "File or Folder has an invalid name: " + file.Name, Source: file})
		} else if hasSuffixFold(name, invalidFileName) {
			messages = append(messages, structs.Message{Content: "File has an invalid suffix: " + file.Name, Source: file})
		}
		if len(folders) > 0 {
			for _, folder := range folders {
				if strings.EqualFold(folder, invalidFileName) {
					messages = append(messages, structs.Message{Content: "File or Folder has an invalid name: " + file.Name, Source: file})
				}
			}
		}
	}
	return messages
}

// hasSuffixFold reports whether s ends in suffix, ignoring case.
func hasSuffixFold(s, suffix string) bool {
	return len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}
