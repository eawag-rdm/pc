package checks

import (
	"fmt"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// This file words every skip pc reports: what the parsers could not read
// (acks), what the checks and the engine skip themselves, and the server's
// acknowledgement of a file a diagnostic names (UnscannedSkip).

// The scans an acknowledgement names: what was skipped, stopped or
// incomplete. Each content check words its own coverage: the keyword check
// the content scan, the secrets check the secrets scan.
const (
	contentScan = "content scan"
	secretsScan = "secrets scan"
)

// acks words what the parsers could not read in full of src - a top-level
// file, or an archive and its members - as acknowledgements of the named scan.
// It is the one place a parsers.Skip becomes a Message. The caller's dispatch
// stamps the check name.
func acks(noun string, src model.File, skips []parsers.Skip) []model.Message {
	if len(skips) == 0 {
		return nil
	}
	out := make([]model.Message, 0, len(skips))
	for _, s := range skips {
		// The file and the archive are src itself, and a member points back
		// to it as a finding's member does: by its display name. A member
		// without a name has nothing to be named by, so it stays on src.
		subject := src
		if s.Level == parsers.SkipMember && s.Member != "" {
			subject = model.NewMember(src, s.Member, s.Size)
		}
		m := model.Skip(subject, ackText(noun, s))
		m.Transient = s.Transient
		out = append(out, m)
	}
	return out
}

// ackText words one skip. A sentence is "Skipped", "Stopped" or "...
// incomplete" as the scan did not run, ran in part, or read all but some parts.
func ackText(noun string, s parsers.Skip) string {
	what := s.Level.String() // file, archive or member
	of := what
	if s.Level == parsers.SkipMember {
		of = "archive member"
	}
	skipped := func(tail string) string { return "Skipped " + noun + " of " + of + ": " + tail }
	stopped := func(tail string) string { return "Stopped " + noun + " of " + of + ": " + tail }
	incomplete := func(part string) string {
		return strings.ToUpper(noun[:1]) + noun[1:] + " of " + of + " incomplete: parts of the " + part + " could not be read; scanned the rest."
	}
	switch s.Kind {
	case parsers.SkipUnreadable:
		return skipped(what + " could not be read.")
	case parsers.SkipBinary:
		return skipped(what + " is binary.")
	case parsers.SkipCorrupt:
		return skipped("archive is corrupt or not a valid archive.")
	case parsers.SkipDamaged:
		return stopped("archive is corrupt or truncated; scanned only the members before the damage.")
	case parsers.SkipDeclaredSize:
		return skipped("the declared size of its members " + walkBudget(s.Limit) + ".")
	case parsers.SkipWalkCap:
		return stopped("decompressed data " + walkBudget(s.Limit) + "; members after that point were not scanned.")
	case parsers.SkipOOXMLBudget:
		return fmt.Sprintf("Stopped %s of OOXML members in archive: they exceed their budget of %d bytes (%dx the total archive memory limit); the remaining OOXML members were not scanned.", noun, s.Limit, config.DecompressionBudgetFactor)
	case parsers.SkipMemberCount:
		// The maximum, not the count: for the tar family the exact total is
		// unknowable without decompressing the whole stream.
		return skipped(fmt.Sprintf("scannable member count exceeds maximum (%d).", s.Limit))
	case parsers.SkipPDFTime:
		return fmt.Sprintf("Stopped PDF extraction for archive: cumulative PDF extraction time exceeds %s; remaining PDF members not scanned.", parsers.MaxArchivePDFTime)
	case parsers.SkipPDFEngine:
		if s.Level == parsers.SkipArchive {
			return "Stopped PDF extraction for archive: PDF engine unavailable; PDF members not scanned."
		}
		return skipped("PDF engine unavailable.")
	case parsers.SkipSize:
		return skipped(fmt.Sprintf("size (%d bytes) exceeds maximum archive member size (%d bytes).", s.Size, s.Limit))
	case parsers.SkipMemory:
		return skipped(fmt.Sprintf("would exceed total archive memory limit (%d bytes).", s.Limit))
	case parsers.SkipOverrun:
		return skipped(fmt.Sprintf("content exceeds declared size (%d bytes).", s.Size))
	case parsers.SkipNameless:
		return skipped("member has no name.")
	case parsers.SkipOOXMLDeclared:
		return skipped(fmt.Sprintf("container declares more data than allowed (member limit %d bytes, total limit %d bytes).", s.Limit, s.Limit2))
	case parsers.SkipOOXMLUnparsable:
		return skipped("container could not be parsed.")
	case parsers.SkipWorkbookIncomplete:
		return incomplete("workbook")
	case parsers.SkipDocumentIncomplete:
		return incomplete("document")
	case parsers.SkipTextTruncated:
		return stopped(fmt.Sprintf("extracted text exceeds %d bytes; scanned the first part only.", s.Limit))
	case parsers.SkipPDFTooLarge:
		return skipped(fmt.Sprintf("PDF exceeds the maximum PDF size (%d bytes).", s.Limit))
	case parsers.SkipPDFPages:
		return skipped(fmt.Sprintf("PDF exceeds the maximum page count (%d).", s.Limit))
	case parsers.SkipPDFTimeout:
		return skipped("PDF extraction timed out.")
	case parsers.SkipPDFCrashed:
		return skipped("PDF worker crashed on the document.")
	case parsers.SkipPDFUnparsable:
		return skipped("PDF could not be parsed.")
	case parsers.SkipPDFNoText:
		return skipped("PDF contains no extractable text.")
	case parsers.SkipPDFTruncated:
		return stopped(fmt.Sprintf("PDF exceeds %d pages or %d extracted bytes; scanned the first part only.", s.Limit, s.Limit2))
	}
	return skipped("not read.")
}

// walkBudget words what bounds the decompression of one archive, the same for
// every format: the declared sizes of a 7z, the data a tar.gz unpacks. budget
// is config.Limits.DecompressionBudget, as the skip carries it.
func walkBudget(budget int64) string {
	return fmt.Sprintf("exceeds the archive's decompression budget of %d bytes (%dx the total archive memory limit)", budget, config.DecompressionBudgetFactor)
}

// The check names of the skips no check reports: the engine's, about an
// archive's member list or an empty file set, and the server's.
const (
	archiveFileListCheck = "ArchiveFileList"
	filesPresentCheck    = "FilesPresent"
	readabilityCheck     = "Readability"
)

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

// archiveWalkSkipMessage acknowledges an archive whose member list busts the
// walk bound stop names: the member count, the same words for every archive
// type, or the decompression budget of a tar.gz, in the content scan's words.
// It must be a Message, not a logger warning: warnings collapse into the
// generic unscanned acknowledgement in server responses, hiding the reason.
func archiveWalkSkipMessage(archiveFile model.File, stop parsers.SkipKind, lim config.Limits) model.Message {
	reason := fmt.Sprintf("Skipped name checks of archive members: member count exceeds maximum (%d).", lim.MaxArchiveMemberCount)
	if stop == parsers.SkipWalkCap {
		reason = "Skipped name checks of archive members: decompressed data " + walkBudget(lim.DecompressionBudget()) + "."
	}
	skip := model.Skip(archiveFile, reason)
	skip.TestName = archiveFileListCheck
	return skip
}

// archiveStopSkipMessage acknowledges the names a tar.gz walk did not reach:
// it stopped early, and its member list holds the names before that point.
// Why it stopped is the content scan's note on the same archive; transient
// when that was a read a retry may clear, so the result is not cached.
func archiveStopSkipMessage(archiveFile model.File, transient bool) model.Message {
	skip := model.Skip(archiveFile, "Stopped name checks of archive members: unpacking stopped before the end of the archive; the names after that point were not checked.")
	skip.TestName = archiveFileListCheck
	skip.Transient = transient
	return skip
}

// archiveCountStopMessage acknowledges the names a tar.gz walk did not keep: it
// saw more members than the cap, and its member list holds the first ones.
// The member count reads as it does for every archive type.
func archiveCountStopMessage(archiveFile model.File, maxMembers int) model.Message {
	reason := fmt.Sprintf("Stopped name checks of archive members: member count exceeds maximum (%d); the names after that point were not checked.", maxMembers)
	skip := model.Skip(archiveFile, reason)
	skip.TestName = archiveFileListCheck
	return skip
}

// archiveReadSkipMessage acknowledges an archive whose member list could not be
// read, whether opening it or listing it part-way failed, so its member names
// never read as checked and clean. A read error a retry may clear is marked
// Transient (uncached); any other error a retry cannot clear is acknowledged as
// a corrupt archive.
func archiveReadSkipMessage(archiveFile model.File, err error) model.Message {
	transient := parsers.IsTransientReadError(err)
	reason := "Skipped name checks of archive members: archive is corrupt or not a valid archive."
	if transient {
		reason = "Skipped name checks of archive members: archive could not be read."
	}
	skip := model.Skip(archiveFile, reason)
	skip.TestName = archiveFileListCheck
	skip.Transient = transient
	return skip
}

// archiveSizeSkipMessage acknowledges the name checks of a stream-list archive
// over the content-scan cap, whose member list cannot be had without
// decompressing it. The content scan's note beside it is the one every
// archive over the cap gets (oversizeSkip). It shares archiveWalkSkipMessage's
// TestName: both are dispatch's word about one archive's member list, and
// renderers group by it.
func archiveSizeSkipMessage(archiveFile model.File, size, limit int64) model.Message {
	reason := fmt.Sprintf("Skipped name checks of archive members: file size (%d bytes) exceeds maximum (%d bytes).", size, limit)
	skip := model.Skip(archiveFile, reason)
	skip.TestName = archiveFileListCheck
	return skip
}

// noFilesNotice returns a skip-style acknowledgement that no files were found to
// analyse. applyAllChecks appends it whenever the collected file set is empty,
// so every output (CLI plain/TUI/JSON and the server) surfaces the same clear,
// non-issue message - rather than the CLI erroring or the server returning a
// silent empty result. It is modelled on a per-file skip but is
// repository-scoped.
func noFilesNotice() model.Message {
	skip := model.Skip(model.Repository{}, "No files were found to analyse.")
	skip.TestName = filesPresentCheck
	return skip
}

// oversizeSkip acknowledges content the whole-file gate refuses, so every
// output surfaces that it was not scanned.
func oversizeSkip(file model.File, subject string, size, limit int64) model.Message {
	reason := fmt.Sprintf("Skipped content scan of %s: file size (%d bytes) exceeds maximum (%d bytes).", subject, size, limit)
	return model.Skip(file, reason)
}

// fileUnreadableReason acknowledges a file whose content could not be read.
const fileUnreadableReason = "Skipped content scan of file: file could not be read."

// archiveUnreadableReason acknowledges an archive whose file could not be read.
const archiveUnreadableReason = "Skipped content scan of archive: archive could not be read."

// unreadableSkip acknowledges content that could not be read, so it never reads
// as scanned and clean; transient keeps it uncached.
func unreadableSkip(src model.Source, reason string, transient bool) model.Message {
	skip := model.Skip(src, reason)
	skip.Transient = transient
	return skip
}

// scannerTimedOutReason acknowledges a scan stopped by its own timeoutSeconds.
const scannerTimedOutReason = "Secrets scan did not finish: the scanner exceeded its time limit."

// scannerFailedReason acknowledges any other scanner failure (crash, bad exit, bad report).
const scannerFailedReason = "Secrets scan did not run: the scanner failed."

// fileStatFailedReason acknowledges a file the secrets scan could not stat.
// The scanner does not read it: betterleaks reports a missing file as clean.
const fileStatFailedReason = "Skipped secrets scan of file: file could not be read."

// secretsOversizeSkip acknowledges the n files the secrets scan leaves out for
// their size, over limit, the limit named limitName.
func secretsOversizeSkip(n int, limitName string, limit int64) model.Message {
	reason := fmt.Sprintf("Skipped secrets scan of %s: file size exceeds %s (%d bytes).", fileCount(n), limitName, limit)
	return model.Skip(model.Repository{}, reason)
}

// secretsLostSkip acknowledges the lost files whose copy for the secrets scan
// could not be written, for cause. Transient: a retry may find the disk
// writable again.
func secretsLostSkip(cause string, lost int) model.Message {
	verb := "were"
	if lost == 1 {
		verb = "was"
	}
	m := model.Skip(model.Repository{}, fmt.Sprintf("Secrets scan incomplete: %s; %s %s not scanned.", cause, fileCount(lost), verb))
	m.Transient = true
	return m
}

// secretsCopyTooLargeSkip acknowledges the top-level file f, or its archive
// member when member is not "", whose copy for the secrets scan, size bytes,
// exceeds the scan's temporary space, budget bytes: it was not written, so
// not scanned. A verdict on the size alone, so not Transient.
func secretsCopyTooLargeSkip(f model.File, member string, size, budget int64) model.Message {
	subject, of := f, "file"
	if member != "" {
		subject, of = model.NewMember(f, member, size), "archive member"
	}
	return model.Skip(subject, fmt.Sprintf("Skipped secrets scan of %s: its copy (%d bytes) exceeds the temporary space of the secrets scan (%d bytes).", of, size, budget))
}

// tocOversizeSkip acknowledges a readme the table-of-contents check does not
// read for its size, over limit.
func tocOversizeSkip(readme model.File, size, limit int64) model.Message {
	reason := fmt.Sprintf("Skipped table-of-contents check: ReadMe file size (%d bytes) exceeds maximum (%d bytes).", size, limit)
	return model.Skip(readme, reason)
}

// tocUnreadableReason acknowledges a readme the table-of-contents check could
// not read.
const tocUnreadableReason = "Skipped table-of-contents check: the ReadMe could not be read."

// unscannedReason is the soft, user-facing acknowledgement the server shows
// for a file whose content could not be fully scanned - read error, unreadable
// archive, or an internal check failure. The technical cause stays in the
// server log, keyed by request_id.
const unscannedReason = "The file could not be fully scanned."

// UnscannedSkip is the server's one acknowledgement of a file a diagnostic
// names, in place of the diagnostic itself.
func UnscannedSkip(file model.File) model.Message {
	skip := model.Skip(file, unscannedReason)
	skip.TestName = readabilityCheck
	return skip
}
