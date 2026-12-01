package config

import "math"

// Default scan limits of [general]. Limits is the only place they apply.
const (
	defaultMaxContentScanFileSize = 20 * 1024 * 1024  // whole-file content scan gate (bytes)
	defaultMaxArchiveFileSize     = 10 * 1024 * 1024  // per archive member (bytes)
	defaultMaxTotalArchiveMemory  = 100 * 1024 * 1024 // per archive (bytes)
	defaultMaxArchiveMemberCount  = 1000              // unpack candidates per archive
	defaultMaxPDFFileSize         = 1024 * 1024       // PDF admission gate (bytes); larger PDFs are not read at all
	defaultMaxPDFPages            = 10                // page ceiling per PDF; a longer document is skipped WHOLE, not truncated
)

// DecompressionBudgetFactor is how many times MaxTotalArchiveMemory one archive
// may decompress: the 7z declared-size gate, the tar.gz walk cap and the OOXML
// member budget all read it through DecompressionBudget.
const DecompressionBudgetFactor = 4

// Limits is the scan limits of [general], every default applied. Checks and
// parsers read these, never the raw GeneralConfig fields. A limit applies
// verbatim and fails closed: a non-positive one admits nothing, never
// "unlimited" (the zero Limits{} scans nothing).
type Limits struct {
	MaxContentScanFileSize int64 // largest file, or archive, whose content is read (bytes)
	MaxArchiveFileSize     int64 // largest archive member whose content is read (bytes)
	MaxTotalArchiveMemory  int64 // content read from one archive, all members (bytes)
	MaxArchiveMemberCount  int   // members per archive: unpack candidates for content, all entries for names
	MaxPDFFileSize         int64 // largest PDF that is read (bytes)
	MaxPDFPages            int   // longest PDF that is read (pages)
}

// Limits returns the scan limits with the documented defaults applied to every
// non-positive value: 0 means the default, never "unlimited". It is the one
// place the defaults apply, for parsed configs and GeneralConfig values built
// in code alike.
func (g *GeneralConfig) Limits() Limits {
	return Limits{
		MaxContentScanFileSize: orDefault(g.MaxContentScanFileSize, defaultMaxContentScanFileSize),
		MaxArchiveFileSize:     orDefault(g.MaxArchiveFileSize, defaultMaxArchiveFileSize),
		MaxTotalArchiveMemory:  orDefault(g.MaxTotalArchiveMemory, defaultMaxTotalArchiveMemory),
		MaxArchiveMemberCount:  orDefault(g.MaxArchiveMemberCount, defaultMaxArchiveMemberCount),
		MaxPDFFileSize:         orDefault(g.MaxPDFFileSize, defaultMaxPDFFileSize),
		MaxPDFPages:            orDefault(g.MaxPDFPages, defaultMaxPDFPages),
	}
}

// DecompressionBudget is the most one archive may decompress:
// DecompressionBudgetFactor x MaxTotalArchiveMemory. It saturates instead of
// wrapping for a huge limit, and a non-positive limit gives 0 (fail closed).
func (l Limits) DecompressionBudget() int64 {
	switch {
	case l.MaxTotalArchiveMemory <= 0:
		return 0
	case l.MaxTotalArchiveMemory > math.MaxInt64/DecompressionBudgetFactor:
		return math.MaxInt64
	}
	return DecompressionBudgetFactor * l.MaxTotalArchiveMemory
}

// orDefault is v, or def when v is not positive.
func orDefault[T int | int64](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}
