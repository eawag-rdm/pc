package config

import (
	"fmt"
	"math"
)

// Default scan limits of [general]. Limits is the only place they apply.
const (
	defaultMaxFileSize           = 20 << 20    // largest file or member whose content is read (bytes)
	defaultMaxUnpackedSize       = 2 << 30     // per archive (bytes)
	defaultMaxMemory             = 1 << 30     // RAM pool for file content, whole run (bytes)
	defaultMaxArchiveMemberCount = 1000        // unpack candidates per archive
	defaultMaxPDFFileSize        = 1024 * 1024 // PDF admission gate (bytes); larger PDFs are not read at all
	defaultMaxPDFPages           = 10          // page ceiling per PDF; a longer document is skipped whole, not truncated

	defaultMaxSizeZip, defaultMaxSize7z    = 5 << 30, 1 << 30 // package totals per archive type (bytes)
	defaultMaxSizeTar, defaultMaxSizeTarGz = 5 << 30, 500 << 20
)

// Limits is the scan limits of [general], every default applied. Checks and
// parsers read these, never the raw GeneralConfig fields.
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
// non-positive value: 0 means the default, never "unlimited".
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

// SpoolBudget is the temporary space of the secrets scan: MaxMemory / SpoolDivisor.
func (l Limits) SpoolBudget() int64 { return l.MaxMemory / SpoolDivisor }

// ContainerBudget bounds one docx/xlsx: MaxMemory / ContainerDivisor. One whose parts declare
// more than budget / OOXMLCopies is skipped; an archived one reserves it for its text.
func (l Limits) ContainerBudget() int64 { return l.MaxMemory / ContainerDivisor }

// PDFTextCap bounds the text extracted from one PDF, and each copy of it the
// pool reserves: PDFPageText per allowed page.
func (l Limits) PDFTextCap() int64 { return int64(l.MaxPDFPages) * PDFPageText }

// PDFNeed is the pool reservation of one PDF: raw bytes, pages, joined and
// lowercase text, and the helper process that reads it.
func (l Limits) PDFNeed(size int64) int64 {
	pages := int64(l.MaxPDFPages)
	return size + PDFTextCopies*l.PDFTextCap() + PDFWorkerBase + PDFWorkerFactor*size + pages*PDFWorkerPage
}

// PoolCapacity is the run's RAM pool: MaxMemory, less SpoolBudget when a
// secrets rule is enabled (its temp copies count as RAM).
func (l Limits) PoolCapacity(secrets bool) int64 {
	if secrets {
		return l.MaxMemory - l.SpoolBudget()
	}
	return l.MaxMemory
}

// validateMemory checks that one PDF of maxPDFFileSize and maxPDFPages, with
// its helper process, fits the pool the run will have. No product here can overflow.
func (l Limits) validateMemory(secrets bool) error {
	pool := l.PoolCapacity(secrets)
	perPage := int64(PDFTextCopies*PDFPageText + PDFWorkerPage)
	if int64(l.MaxPDFPages) > pool/perPage {
		return fmt.Errorf("[general] maxPDFPages (%d) is too large for the memory pool (%d bytes): each page needs %d bytes", l.MaxPDFPages, pool, perPage)
	}
	if rest := pool - int64(l.MaxPDFPages)*perPage - PDFWorkerBase; l.MaxPDFFileSize > rest/(1+PDFWorkerFactor) {
		need := int64(math.MaxInt64) // a maxPDFFileSize whose need would overflow
		if l.MaxPDFFileSize <= (math.MaxInt64-int64(l.MaxPDFPages)*perPage-PDFWorkerBase)/(1+PDFWorkerFactor) {
			need = l.PDFNeed(l.MaxPDFFileSize)
		}
		return fmt.Errorf("[general] maxMemory (%d bytes) is too small for maxPDFFileSize and maxPDFPages: one PDF and its PDF worker need up to %d bytes, the memory pool has %d", l.MaxMemory, need, pool)
	}
	return nil
}

func secretsEnabled(rules []RuleSpec) bool {
	for _, r := range rules {
		if r.Enabled && r.Check == SecretsCheck {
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
