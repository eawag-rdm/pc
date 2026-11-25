package readers

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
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
// It saturates: declaredSizeBudgetMultiple * maxTotalMemory wraps negative for
// a huge configured budget, which would truncate every archive. Non-positive
// input stays fail-closed.
func walkByteBudget(maxTotalMemory int64) int64 {
	if maxTotalMemory <= 0 {
		return 0
	}
	if maxTotalMemory > math.MaxInt64/declaredSizeBudgetMultiple {
		return math.MaxInt64
	}
	return declaredSizeBudgetMultiple * maxTotalMemory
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
	// Check if the file exists
	// Open the zip file for reading
	reader, err := zip.OpenReader(filePath)
	if err != nil {

		return nil, false, err
	}
	defer reader.Close()

	// Use archive filename if display name not provided
	if archiveDisplayName == "" {
		archiveDisplayName = path.Base(filePath)
	}

	// Central directory is already parsed: the count is one field read.
	if len(reader.File) > maxMembers {
		return nil, true, nil
	}

	// Read the file list from the zip file
	fileList := make([]structs.File, 0, len(reader.File))
	for _, file := range reader.File {
		f := structs.ToFileWithDisplay(filePath, file.Name, file.Name, file.FileInfo().Size(), "", archiveDisplayName)
		f.RelPath = f.Name
		fileList = append(fileList, f)
	}
	return fileList, false, nil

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
		f := structs.ToFileWithDisplay(filePath, header.Name, header.Name, header.Size, "", archiveDisplayName)
		f.RelPath = f.Name
		fileList = append(fileList, f)
	}
	return fileList, false, nil
}

// ReadTarGzFileListWithDisplayName reads the file list with archive display
// name, bounded by maxMembers and by the same countingReader budget the content
// walk uses (declaredSizeBudgetMultiple x maxTotalMemory).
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
		f := structs.ToFileWithDisplay(filePath, header.Name, header.Name, header.Size, "", archiveDisplayName)
		f.RelPath = f.Name
		fileList = append(fileList, f)
	}
	return fileList, false, nil
}

// Read7ZipFileListWithDisplayName reads the file list with archive display name
func Read7ZipFileListWithDisplayName(filePath string, archiveDisplayName string, maxMembers int) ([]structs.File, bool, error) {
	if archiveDisplayName == "" {
		archiveDisplayName = path.Base(filePath)
	}

	r, err := sevenzip.OpenReader(filePath)
	if err != nil {
		return nil, false, err
	}
	defer r.Close()

	// Header is already parsed: the count is one field read.
	if len(r.File) > maxMembers {
		return nil, true, nil
	}

	fileList := make([]structs.File, 0, len(r.File))
	for _, f := range r.File {
		file := structs.ToFileWithDisplay(filePath, f.Name, f.Name, f.FileInfo().Size(), "", archiveDisplayName)
		file.RelPath = file.Name
		fileList = append(fileList, file)
	}

	return fileList, false, nil
}

// SevenZipSkipReason returns the end of an acknowledgement for a 7z refused by
// one of the library's limits, after the caller's "Skipped ...: " prefix, and
// false for any other error. limit is the total archive memory limit, which is
// the dictionary limit; member words an encrypted folder for a member.
func SevenZipSkipReason(err error, limit int64, member bool) (string, bool) {
	switch {
	case errors.Is(err, sevenzip.ErrDictionaryTooLarge):
		return fmt.Sprintf("7z dictionary exceeds the total archive memory limit (%d bytes).", limit), true
	case errors.Is(err, sevenzip.ErrPasswordRequired) && member:
		return "member is encrypted.", true
	case errors.Is(err, sevenzip.ErrPasswordRequired):
		return "archive is encrypted.", true
	case errors.Is(err, sevenzip.ErrHeaderTooLarge):
		return "7z header exceeds the parser's limits.", true
	}
	return "", false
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
// one selector never sees two conventions. RelPath is assigned at each
// construction site rather than inherited from ToFile's default, so a change to
// that default cannot silently redefine the subject a path filter matches on;
// it is copied from the CONSTRUCTED Name, which for the nameless member a
// crafted archive can hold is the archive's own base name, not "".
func ReadArchiveFileList(file structs.File, maxMembers int, maxTotalMemory int64) ([]structs.File, bool, error) {
	// Use DisplayName for archive reference (CKAN resource name or filename)
	archiveDisplayName := file.GetDisplayName()

	switch archiveKindOf(file.Name) {
	case archiveZip:
		return ReadZipFileListWithDisplayName(file.Path, archiveDisplayName, maxMembers)
	case archiveTar:
		return ReadTarFileListWithDisplayName(file.Path, archiveDisplayName, maxMembers)
	case archive7z:
		return Read7ZipFileListWithDisplayName(file.Path, archiveDisplayName, maxMembers)
	case archiveTarGz:
		return ReadTarGzFileListWithDisplayName(file.Path, archiveDisplayName, maxMembers, maxTotalMemory)
	default:
		return []structs.File{}, false, nil
	}
}
