package config

import "fmt"

// Default scan limits of [general]. Limits is the only place they apply.
const (
	defaultMaxFileSize           = 20 << 20    // largest file or member whose content is read (bytes)
	defaultMaxUnpackedSize       = 2 << 30     // per archive (bytes)
	defaultMaxMemory             = 1 << 30     // RAM pool for file content, whole run (bytes)
	minMaxMemory                 = 64 << 20    // smallest maxMemory accepted (bytes)
	defaultMaxArchiveMemberCount = 1000        // unpack candidates per archive
	defaultMaxPDFFileSize        = 1024 * 1024 // PDF admission gate (bytes); larger PDFs are not read at all
	defaultMaxPDFPages           = 10          // page ceiling per PDF; a longer document is skipped WHOLE, not truncated

	defaultMaxSizeZip, defaultMaxSize7z    = 5 << 30, 1 << 30 // package totals per archive type (bytes)
	defaultMaxSizeTar, defaultMaxSizeTarGz = 5 << 30, 500 << 20
)

// Limits is the scan limits of [general], every default applied. Checks and
// parsers read these, never the raw GeneralConfig fields. A limit applies
// verbatim and fails closed: a non-positive one admits nothing, never
// "unlimited" (the zero Limits{} scans nothing).
type Limits struct {
	MaxFileSize           int64 // largest file or member whose content is read (bytes)
	MaxUnpackedSize       int64 // data unpacked from one archive (bytes)
	MaxMemory             int64 // RAM pool for file content held at once, whole run (bytes)
	MaxArchiveMemberCount int   // members per archive: unpack candidates for content, all entries for names
	MaxPDFFileSize        int64 // largest PDF that is read (bytes)
	MaxPDFPages           int   // longest PDF that is read (pages)

	// Package totals: on-disk size of the archives of one type whose content is scanned (bytes).
	MaxSizeZip, MaxSize7z, MaxSizeTar, MaxSizeTarGz int64
}

// Limits returns the scan limits with the documented defaults applied to every
// non-positive value: 0 means the default, never "unlimited". It is the one
// place the defaults apply, for parsed configs and GeneralConfig values built
// in code alike.
func (g *GeneralConfig) Limits() Limits {
	return Limits{
		MaxFileSize:           orDefault(g.MaxFileSize, defaultMaxFileSize),
		MaxUnpackedSize:       orDefault(g.MaxUnpackedSize, defaultMaxUnpackedSize),
		MaxMemory:             orDefault(g.MaxMemory, defaultMaxMemory),
		MaxArchiveMemberCount: orDefault(g.MaxArchiveMemberCount, defaultMaxArchiveMemberCount),
		MaxPDFFileSize:        orDefault(g.MaxPDFFileSize, defaultMaxPDFFileSize),
		MaxPDFPages:           orDefault(g.MaxPDFPages, defaultMaxPDFPages),
		MaxSizeZip:            orDefault(g.MaxSizeZip, defaultMaxSizeZip),
		MaxSize7z:             orDefault(g.MaxSize7z, defaultMaxSize7z),
		MaxSizeTar:            orDefault(g.MaxSizeTar, defaultMaxSizeTar),
		MaxSizeTarGz:          orDefault(g.MaxSizeTarGz, defaultMaxSizeTarGz),
	}
}

// SpoolBudget is the temporary space of the secrets scan: a quarter of MaxMemory.
func (l Limits) SpoolBudget() int64 { return l.MaxMemory / 4 }

// ContainerBudget bounds one docx/xlsx: a quarter of MaxMemory. One whose parts declare
// more than a third of it is skipped; an archived one reserves it for its text.
func (l Limits) ContainerBudget() int64 { return l.MaxMemory / 4 }

// PDFTextCap caps the text extracted from one PDF, and each copy of it the pool
// reserves: 1 MiB per allowed page.
func (l Limits) PDFTextCap() int64 { return int64(l.MaxPDFPages) << 20 }

// PDFNeed is the pool reservation of one PDF: raw bytes plus pages, joined and lowercase text.
func (l Limits) PDFNeed(size int64) int64 { return size + 3*l.PDFTextCap() }

// PoolCapacity is the run's RAM pool: MaxMemory, less SpoolBudget when a
// secrets rule is enabled (its temp copies count as RAM).
func (l Limits) PoolCapacity(secrets bool) int64 {
	if secrets {
		return l.MaxMemory - l.SpoolBudget()
	}
	return l.MaxMemory
}

// validateMemory checks maxMemory against its floor and the largest PDF,
// which must fit the pool the run will have.
func (l Limits) validateMemory(secrets bool) error {
	if l.MaxMemory < minMaxMemory {
		return fmt.Errorf("[general] maxMemory must be at least %d bytes (64 MiB), got %d", minMaxMemory, l.MaxMemory)
	}
	pool := l.PoolCapacity(secrets)
	if int64(l.MaxPDFPages) > pool/(3<<20) { // also keeps PDFNeed from overflowing
		return fmt.Errorf("[general] maxPDFPages (%d) is too large: each page reserves 3 MiB of the memory pool (%d bytes)", l.MaxPDFPages, pool)
	}
	if need := l.PDFNeed(l.MaxPDFFileSize); l.MaxPDFFileSize > pool-3*l.PDFTextCap() {
		return fmt.Errorf("[general] maxMemory (%d bytes) is too small for maxPDFFileSize and maxPDFPages: one PDF needs up to %d bytes, the memory pool has %d", l.MaxMemory, need, pool)
	}
	return nil
}

// secretsEnabled reports whether an enabled rule runs the secrets scan.
func secretsEnabled(rules []RuleSpec) bool {
	for _, r := range rules {
		if r.Enabled && r.Check == "IsFreeOfSecrets" {
			return true
		}
	}
	return false
}

// orDefault is v, or def when v is not positive.
func orDefault[T int | int64](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}
