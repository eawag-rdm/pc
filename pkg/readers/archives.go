package readers

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"path"
	"strings"
	"sync/atomic"

	"github.com/eawag-rdm/pc/pkg/structs"

	"github.com/bodgit/sevenzip"
)

// walkByteBudget is the decompressed-byte budget of a tar.gz file-list walk.
// It saturates: DeclaredSizeBudgetMultiple * maxTotalMemory wraps negative for
// a huge configured budget, which would truncate every archive. Non-positive
// input stays fail-closed.
func walkByteBudget(maxTotalMemory int64) int64 {
	if maxTotalMemory <= 0 {
		return 0
	}
	if maxTotalMemory > math.MaxInt64/DeclaredSizeBudgetMultiple {
		return math.MaxInt64
	}
	return DeclaredSizeBudgetMultiple * maxTotalMemory
}

// tarGzStreamOpens counts how often a gzip reader was built over a tar.gz
// archive stream, in the file-list walk and in the content walk alike. Test
// instrumentation: dispatch tests pin the single-walk invariant by counting
// opens. One atomic add per archive open, nothing per member.
var tarGzStreamOpens atomic.Int64

// TarGzStreamOpens reports how many tar.gz streams this process has opened for
// reading. Test instrumentation; see tarGzStreamOpens. The counter is
// process-wide and only ever grows, so a test reads it as a DELTA around the
// run it measures - and must not run in parallel with anything else that walks
// an archive.
func TarGzStreamOpens() int64 {
	return tarGzStreamOpens.Load()
}

// ReadZipFileListWithDisplayName reads the file list with archive display name
func ReadZipFileListWithDisplayName(filePath string, archiveDisplayName string, maxMembers int) ([]structs.File, bool, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	// The end record's count first: archive/zip reads the whole central
	// directory, O(entries) in memory, before len(reader.File) is known.
	if n, ok := zipDeclaredEntries(f, info.Size()); ok && (maxMembers < 0 || n > uint64(maxMembers)) {
		return nil, true, nil
	}
	reader, err := zip.NewReader(f, info.Size())
	if err != nil {
		return nil, false, err
	}

	// Use archive filename if display name not provided
	if archiveDisplayName == "" {
		archiveDisplayName = path.Base(filePath)
	}

	// Still needed: the end record's count is only a lower bound (it may
	// hold just the low 16 bits of the real count).
	if len(reader.File) > maxMembers {
		return nil, true, nil
	}

	// Read the file list from the zip file
	container := structs.File{Path: filePath, DisplayName: archiveDisplayName}
	fileList := make([]structs.File, 0, len(reader.File))
	for _, file := range reader.File {
		fileList = append(fileList, structs.NewMember(container, file.Name, file.FileInfo().Size()))
	}
	return fileList, false, nil

}

// zipDeclaredEntries reads a zip's total entry count from its end of central
// directory record, or from the zip64 one it points to, without reading the
// central directory. It locates the records as archive/zip does. ok is false
// when no record is found or the count does not fit the directory size (a
// record is at least 46 bytes): archive/zip then gives its own verdict.
func zipDeclaredEntries(r io.ReaderAt, size int64) (n uint64, ok bool) {
	const (
		endLen   = 22 // end of central directory record, without comment
		locLen   = 20 // zip64 end of central directory locator
		end64Len = 56 // zip64 end of central directory record
		minEntry = 46 // central directory record, without name
	)
	le := binary.LittleEndian
	var buf []byte
	var end int64 // offset of the end record
	for i, bLen := range []int64{1024, 65 * 1024} {
		bLen = min(bLen, size)
		if bLen < endLen {
			return 0, false
		}
		buf = make([]byte, bLen)
		if _, err := r.ReadAt(buf, size-bLen); err != nil && err != io.EOF {
			return 0, false
		}
		p := -1
		for j := len(buf) - endLen; j >= 0; j-- {
			if le.Uint32(buf[j:]) == 0x06054b50 {
				if j+endLen+int(le.Uint16(buf[j+20:])) <= len(buf) {
					p = j
				}
				break // a truncated comment ends the search, as in archive/zip
			}
		}
		if p >= 0 {
			buf, end = buf[p:], size-bLen+int64(p)
			break
		}
		if i == 1 || bLen == size {
			return 0, false
		}
	}
	n, dirSize := uint64(le.Uint16(buf[10:])), uint64(le.Uint32(buf[12:]))
	if n == 0xffff || dirSize == 0xffff || le.Uint32(buf[16:]) == 0xffffffff {
		var loc [locLen]byte
		if end >= locLen {
			if _, err := r.ReadAt(loc[:], end-locLen); err != nil {
				return 0, false
			}
		}
		if end >= locLen && le.Uint32(loc[:]) == 0x07064b50 && le.Uint32(loc[4:]) == 0 && le.Uint32(loc[16:]) == 1 {
			var rec [end64Len]byte
			off := int64(le.Uint64(loc[8:]))
			if off < 0 || off > size-end64Len {
				return 0, false
			}
			if _, err := r.ReadAt(rec[:], off); err != nil || le.Uint32(rec[:]) != 0x06064b50 {
				return 0, false
			}
			n, dirSize = le.Uint64(rec[32:]), le.Uint64(rec[40:])
		}
	}
	if dirSize > uint64(size) || n > dirSize/minEntry {
		return 0, false
	}
	return n, true
}

// ReadTarFileListWithDisplayName reads the file list with archive display name.
// No byte cap here: plain tar decompresses nothing and tar.Next SEEKS over
// member bodies, so the walk reads at most the on-disk size (wrapping the file
// would turn every seek into a full read). The member cap bounds entries, not
// memory: a single tar.Next can still buffer a whole GNU sparse-1.0 map before
// the cap is consulted.
func ReadTarFileListWithDisplayName(filePath string, archiveDisplayName string, maxMembers int) ([]structs.File, bool, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()

	if archiveDisplayName == "" {
		archiveDisplayName = path.Base(filePath)
	}

	tarReader := tar.NewReader(file)
	container := structs.File{Path: filePath, DisplayName: archiveDisplayName}
	var fileList []structs.File
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false, err
		}
		if len(fileList) >= maxMembers {
			return nil, true, nil
		}
		fileList = append(fileList, structs.NewMember(container, header.Name, header.Size))
	}
	return fileList, false, nil
}

// ReadTarGzFileListWithDisplayName reads the file list with archive display
// name, bounded by maxMembers and by the same countingReader budget the content
// walk uses (DeclaredSizeBudgetMultiple x maxTotalMemory).
func ReadTarGzFileListWithDisplayName(filePath string, archiveDisplayName string, maxMembers int, maxTotalMemory int64) ([]structs.File, bool, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()

	if archiveDisplayName == "" {
		archiveDisplayName = path.Base(filePath)
	}

	gzipReader, err := gzip.NewReader(file)
	if err != nil {
		return nil, false, err
	}
	defer gzipReader.Close()
	tarGzStreamOpens.Add(1)

	counter := &countingReader{r: gzipReader, limit: walkByteBudget(maxTotalMemory)}
	tarReader := tar.NewReader(counter)
	container := structs.File{Path: filePath, DisplayName: archiveDisplayName}
	var fileList []structs.File
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if errors.Is(err, errWalkCapExceeded) {
				return nil, true, nil
			}
			return nil, false, err
		}
		// Stop before decompressing a member body that would bust the budget.
		// Subtraction, not addition: a PAX header size of MaxInt64 wraps the sum
		// negative and would slip past the stop.
		if header.Size > counter.limit-counter.count {
			return nil, true, nil
		}
		if len(fileList) >= maxMembers {
			return nil, true, nil
		}
		fileList = append(fileList, structs.NewMember(container, header.Name, header.Size))
	}
	return fileList, false, nil
}

// Read7ZipFileListWithDisplayName reads the file list with archive display
// name; maxTotalMemory caps the 7z dictionaries (open7z).
func Read7ZipFileListWithDisplayName(filePath string, archiveDisplayName string, maxMembers int, maxTotalMemory int64) ([]structs.File, bool, error) {
	if archiveDisplayName == "" {
		archiveDisplayName = path.Base(filePath)
	}

	r, err := open7z(filePath, maxTotalMemory)
	if err != nil {
		return nil, false, err
	}
	defer r.Close()

	// Header is already parsed: the count is one field read.
	if len(r.File) > maxMembers {
		return nil, true, nil
	}

	container := structs.File{Path: filePath, DisplayName: archiveDisplayName}
	fileList := make([]structs.File, 0, len(r.File))
	for _, f := range r.File {
		fileList = append(fileList, structs.NewMember(container, f.Name, f.FileInfo().Size()))
	}

	return fileList, false, nil
}

// open7z opens a 7z whose coders may declare dictionaries of up to
// maxTotalMemory bytes per folder, the archive's whole memory budget.
func open7z(path string, maxTotalMemory int64) (*sevenzip.ReadCloser, error) {
	return sevenzip.OpenReader(path, sevenzip.Options{MaxDictionarySize: uint64(maxTotalMemory)})
}

// SevenZipSkipKind maps the error of a 7z refused by one of the library's
// limits to its kind, and false for any other error.
func SevenZipSkipKind(err error) (SkipKind, bool) {
	switch {
	case errors.Is(err, sevenzip.ErrDictionaryTooLarge):
		return Skip7zDictionary, true
	case errors.Is(err, sevenzip.ErrPasswordRequired):
		return Skip7zEncrypted, true
	case errors.Is(err, sevenzip.ErrHeaderTooLarge):
		return Skip7zHeader, true
	}
	return 0, false
}

// archiveKind is an archive format as told by the file name.
type archiveKind uint8

const (
	archiveNone archiveKind = iota
	archiveZip
	archiveTar
	archiveTarGz
	archive7z
)

// hasSuffixFold is strings.HasSuffix ignoring ASCII case, without allocating.
func hasSuffixFold(s, suffix string) bool {
	return len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}

// archiveKindOf classifies a name by its extension, ignoring case. A bare .gz
// is not an archive kind.
func archiveKindOf(name string) archiveKind {
	if name == "" {
		return archiveNone
	}
	// The last byte rules out most non-archives before any suffix comparison.
	switch name[len(name)-1] | 0x20 {
	case 'p':
		if hasSuffixFold(name, ".zip") {
			return archiveZip
		}
	case 'r':
		if hasSuffixFold(name, ".tar") {
			return archiveTar
		}
	case 'z':
		switch {
		case hasSuffixFold(name, ".7z"):
			return archive7z
		case hasSuffixFold(name, ".tar.gz"), hasSuffixFold(name, ".tgz"):
			return archiveTarGz
		}
	}
	return archiveNone
}

func IsSupportedArchive(filePath string) bool {
	return archiveKindOf(filePath) != archiveNone
}

// IsStreamListArchive reports whether listing this archive's members costs a
// decompression of the stream, which of the supported formats only .tar.gz does
// (zip and 7z carry an index, tar seeks over member bodies).
func IsStreamListArchive(filePath string) bool {
	return archiveKindOf(filePath) == archiveTarGz
}

// ReadArchiveFileList lists an archive's members for the name checks.
// maxMembers and maxTotalMemory come from config.GeneralConfig.ArchiveLimits
// (the only defaulting site); non-positive limits fail closed, never
// "unlimited". Every reader stops at maxMembers counting ALL entries
// (directories included, unlike the content scan's unpack candidates), and
// tar.gz additionally bounds decompressed bytes (tar.Next decompresses THROUGH
// member bodies, so a member cap alone never stops a gzip bomb).
// truncated == true means a bound was busted and the list is nil: unlike the
// content scan, which keeps the members it already scanned, this walk discards
// everything on purpose, so a partial list can never be mistaken for a complete
// one. The caller must skip the archive.
// Every listed member carries the member path VERBATIM in Name and in RelPath -
// a directory member keeps its trailing slash, and no reader normalizes it, so
// one selector never sees two conventions. Every member is built by
// structs.NewMember, so the nameless member a crafted archive can hold is
// listed with an empty Name and RelPath, never under the archive's own name.
func ReadArchiveFileList(file structs.File, maxMembers int, maxTotalMemory int64) ([]structs.File, bool, error) {
	// Use DisplayName for archive reference (CKAN resource name or filename)
	archiveDisplayName := file.GetDisplayName()

	switch archiveKindOf(file.Name) {
	case archiveZip:
		return ReadZipFileListWithDisplayName(file.Path, archiveDisplayName, maxMembers)
	case archiveTar:
		return ReadTarFileListWithDisplayName(file.Path, archiveDisplayName, maxMembers)
	case archive7z:
		return Read7ZipFileListWithDisplayName(file.Path, archiveDisplayName, maxMembers, maxTotalMemory)
	case archiveTarGz:
		return ReadTarGzFileListWithDisplayName(file.Path, archiveDisplayName, maxMembers, maxTotalMemory)
	default:
		return []structs.File{}, false, nil
	}
}
