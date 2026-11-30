package checks

import (
	"fmt"
	"strings"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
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
	budget := parsers.DeclaredSizeBudgetMultiple

	switch s.Kind {
	case parsers.SkipUnreadable:
		return skipped(what + " could not be read.")
	case parsers.SkipCorrupt:
		return skipped("archive is corrupt or not a valid archive.")
	case parsers.SkipDamaged:
		return stopped("archive is corrupt or truncated; scanned only the members before the damage.")
	case parsers.SkipDeclaredSize:
		return skipped(fmt.Sprintf("total declared uncompressed size exceeds %dx the total archive memory limit (%d bytes).", budget, s.Limit))
	case parsers.SkipWalkCap:
		return stopped(fmt.Sprintf("decompressed data exceeds %dx the total archive memory limit (%d bytes).", budget, s.Limit))
	case parsers.SkipOOXMLBudget:
		return fmt.Sprintf("Stopped %s of OOXML members in archive: they exceed the per-archive budget (%dx the total archive memory limit, %d bytes); the remaining OOXML members were not scanned.", noun, budget, s.Limit)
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
