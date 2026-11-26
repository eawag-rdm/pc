package checks

import (
	"fmt"
	"os"
	"strings"

	"github.com/eawag-rdm/pc/pkg/readers"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// The scans an acknowledgement names: what was skipped, stopped or
// incomplete. Each content check words its own coverage: the keyword check
// the content scan, the secrets check the secrets scan.
const (
	contentScan = "content scan"
	secretsScan = "secrets scan"
)

// acks words what the readers could not read in full of src - a top-level
// file, or an archive and its members - as acknowledgements of the named scan.
// It is the one place a readers.Skip becomes a Message. The caller's dispatch
// stamps the check name.
func acks(noun string, src structs.File, skips []readers.Skip) []structs.Message {
	if len(skips) == 0 {
		return nil
	}
	out := make([]structs.Message, 0, len(skips))
	for _, s := range skips {
		subject := src
		switch s.Level {
		case readers.SkipArchive:
			// The archive by its Name, size read from disk, as before; using
			// src itself would change the output, so that is a later step.
			var size int64
			if fi, err := os.Stat(src.Path); err == nil {
				size = fi.Size()
			}
			subject = structs.ToFileWithDisplay(src.Path, src.Name, src.Name, size, "", "")
		case readers.SkipMember:
			// A member points back to the archive by its Name, not by a
			// display name.
			subject = structs.NewMember(structs.File{Path: src.Path, Name: src.Name}, s.Member, s.Size)
		}
		m := structs.Skip(subject, ackText(noun, s))
		m.Transient = s.Transient
		out = append(out, m)
	}
	return out
}

// ackText words one skip. A sentence is "Skipped", "Stopped" or "...
// incomplete" as the scan did not run, ran in part, or read all but some parts.
func ackText(noun string, s readers.Skip) string {
	what := s.Level.String() // file, archive or member
	of := what
	if s.Level == readers.SkipMember {
		of = "archive member"
	}
	skipped := func(tail string) string { return "Skipped " + noun + " of " + of + ": " + tail }
	stopped := func(tail string) string { return "Stopped " + noun + " of " + of + ": " + tail }
	incomplete := func(part string) string {
		return strings.ToUpper(noun[:1]) + noun[1:] + " of " + of + " incomplete: parts of the " + part + " could not be read; scanned the rest."
	}
	budget := readers.DeclaredSizeBudgetMultiple

	switch s.Kind {
	case readers.SkipUnreadable:
		return skipped(what + " could not be read.")
	case readers.SkipCorrupt:
		return skipped("archive is corrupt or not a valid archive.")
	case readers.SkipDamaged:
		return stopped("archive is corrupt or truncated; scanned only the members before the damage.")
	case readers.Skip7zDictionary, readers.Skip7zEncrypted, readers.Skip7zHeader:
		return skipped(SevenZipSkipText(s.Kind, s.Level, s.Limit))
	case readers.SkipDeclaredSize:
		return skipped(fmt.Sprintf("total declared uncompressed size exceeds %dx the total archive memory limit (%d bytes).", budget, s.Limit))
	case readers.SkipWalkCap:
		return stopped(fmt.Sprintf("decompressed data exceeds %dx the total archive memory limit (%d bytes).", budget, s.Limit))
	case readers.SkipOOXMLBudget:
		return fmt.Sprintf("Stopped %s of OOXML members in archive: they exceed the per-archive budget (%dx the total archive memory limit, %d bytes); the remaining OOXML members were not scanned.", noun, budget, s.Limit)
	case readers.SkipMemberCount:
		// The maximum, not the count: for the tar family the exact total is
		// unknowable without decompressing the whole stream.
		return skipped(fmt.Sprintf("scannable member count exceeds maximum (%d).", s.Limit))
	case readers.SkipPDFTime:
		return fmt.Sprintf("Stopped PDF extraction for archive: cumulative PDF extraction time exceeds %s; remaining PDF members not scanned.", readers.MaxArchivePDFTime)
	case readers.SkipPDFEngine:
		if s.Level == readers.SkipArchive {
			return "Stopped PDF extraction for archive: PDF engine unavailable; PDF members not scanned."
		}
		return skipped("PDF engine unavailable.")
	case readers.SkipSize:
		return skipped(fmt.Sprintf("size (%d bytes) exceeds maximum archive member size (%d bytes).", s.Size, s.Limit))
	case readers.SkipMemory:
		return skipped(fmt.Sprintf("would exceed total archive memory limit (%d bytes).", s.Limit))
	case readers.SkipOverrun:
		return skipped(fmt.Sprintf("content exceeds declared size (%d bytes).", s.Size))
	case readers.SkipOOXMLDeclared:
		return skipped(fmt.Sprintf("container declares more data than allowed (member limit %d bytes, total limit %d bytes).", s.Limit, s.Limit2))
	case readers.SkipOOXMLUnparsable:
		return skipped("container could not be parsed.")
	case readers.SkipWorkbookIncomplete:
		return incomplete("workbook")
	case readers.SkipDocumentIncomplete:
		return incomplete("document")
	case readers.SkipTextTruncated:
		return stopped(fmt.Sprintf("extracted text exceeds %d bytes; scanned the first part only.", s.Limit))
	case readers.SkipPDFTooLarge:
		return skipped(fmt.Sprintf("PDF exceeds the maximum PDF size (%d bytes).", s.Limit))
	case readers.SkipPDFPages:
		return skipped(fmt.Sprintf("PDF exceeds the maximum page count (%d).", s.Limit))
	case readers.SkipPDFPassword:
		return skipped("PDF is password-protected.")
	case readers.SkipPDFTimeout:
		return skipped("PDF extraction timed out.")
	case readers.SkipPDFCrashed:
		return skipped("PDF worker crashed on the document.")
	case readers.SkipPDFUnparsable:
		return skipped("PDF could not be parsed.")
	case readers.SkipPDFNoText:
		return skipped("PDF contains no extractable text.")
	case readers.SkipPDFTruncated:
		return stopped(fmt.Sprintf("PDF exceeds %d pages or %d extracted bytes; scanned the first part only.", s.Limit, s.Limit2))
	}
	return skipped("not read.")
}

// SevenZipSkipText words a 7z kind (readers.SevenZipSkipKind) as the end of
// an acknowledgement, after the caller's "Skipped ...: " prefix. limit is the
// total archive memory limit, which is the dictionary limit.
func SevenZipSkipText(k readers.SkipKind, level readers.SkipLevel, limit int64) string {
	switch k {
	case readers.Skip7zDictionary:
		return fmt.Sprintf("7z dictionary exceeds the total archive memory limit (%d bytes).", limit)
	case readers.Skip7zEncrypted:
		return level.String() + " is encrypted."
	case readers.Skip7zHeader:
		return "7z header exceeds the parser's limits."
	}
	return ""
}
