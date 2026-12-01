package parsers

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"sync/atomic"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"

	"github.com/bodgit/sevenzip"
)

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

// readZipFileList reads the file list with archive display name
func readZipFileList(filePath string, archiveDisplayName string, maxMembers int, junk *junkFolders) ([]model.File, SkipKind, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	// The end record first: archive/zip reads the whole central directory,
	// O(entries) in memory, before len(reader.File) is known. Its size is
	// bounded whatever the count says; the count refuses at once only without
	// a junk test, which leaves out entries before they count.
	if n, dirBytes, ok := zipDeclaredEntries(f, info.Size()); ok {
		if dirBytes > MaxZipDirectory {
			return nil, SkipZipDirectory, nil
		}
		if junk == nil && (maxMembers < 0 || n > uint64(maxMembers)) {
			return nil, SkipMemberCount, nil
		}
	}
	reader, err := zip.NewReader(f, info.Size())
	if err != nil {
		return nil, 0, err
	}

	// Still needed: the end record's count is only a lower bound (it may
	// hold just the low 16 bits of the real count).
	if junk == nil && len(reader.File) > maxMembers {
		return nil, SkipMemberCount, nil
	}

	// Read the file list from the zip file
	container := model.File{Path: filePath, DisplayName: archiveDisplayName}
	fileList := make([]model.File, 0, listCap(len(reader.File), maxMembers))
	for _, file := range reader.File {
		info := file.FileInfo()
		if fileList = listMember(fileList, junk, container, file.Name, info.Size(), info.IsDir()); len(fileList) > maxMembers {
			return nil, SkipMemberCount, nil
		}
	}
	return fileList, 0, nil

}

// MaxZipDirectory is the largest zip central directory, in bytes, whose
// member list pc reads: archive/zip holds every entry of it in memory, and a
// zip of empty entries packs about 1.4 million into 64 MiB. A fixed bound, not
// a setting.
const MaxZipDirectory = 64 << 20

// zipDeclaredEntries reads a zip's total entry count from its end of central
// directory record, or from the zip64 one it points to, without reading the
// central directory. It locates the records as archive/zip does. dirBytes is
// what archive/zip may read as the directory: the bytes from the offset the
// record gives to the end of the file - a bound the count cannot fake, since
// archive/zip checks only its low 16 bits. ok is false when no record is
// found, the offset lies past the end, or the count does not fit the
// directory size (a record is at least 46 bytes): archive/zip then gives its
// own verdict.
func zipDeclaredEntries(r io.ReaderAt, size int64) (n uint64, dirBytes int64, ok bool) {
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
			return 0, 0, false
		}
		buf = make([]byte, bLen)
		if _, err := r.ReadAt(buf, size-bLen); err != nil && err != io.EOF {
			return 0, 0, false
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
			return 0, 0, false
		}
	}
	n, dirSize, dirOffset := uint64(le.Uint16(buf[10:])), uint64(le.Uint32(buf[12:])), uint64(le.Uint32(buf[16:]))
	if n == 0xffff || dirSize == 0xffff || le.Uint32(buf[16:]) == 0xffffffff {
		var loc [locLen]byte
		if end >= locLen {
			if _, err := r.ReadAt(loc[:], end-locLen); err != nil {
				return 0, 0, false
			}
		}
		if end >= locLen && le.Uint32(loc[:]) == 0x07064b50 && le.Uint32(loc[4:]) == 0 && le.Uint32(loc[16:]) == 1 {
			var rec [end64Len]byte
			off := int64(le.Uint64(loc[8:]))
			if off < 0 || off > size-end64Len {
				return 0, 0, false
			}
			if _, err := r.ReadAt(rec[:], off); err != nil || le.Uint32(rec[:]) != 0x06064b50 {
				return 0, 0, false
			}
			n, dirSize, dirOffset = le.Uint64(rec[32:]), le.Uint64(rec[40:]), le.Uint64(rec[48:])
		}
	}
	if dirSize > uint64(size) || n > dirSize/minEntry || dirOffset > uint64(size) {
		return 0, 0, false
	}
	return n, size - int64(dirOffset), true
}

// readTarFileList reads the file list with archive display name.
// No byte cap here: plain tar decompresses nothing and tar.Next SEEKS over
// member bodies, so the walk reads at most the on-disk size (wrapping the file
// would turn every seek into a full read). The member cap bounds entries, not
// memory: a single tar.Next can still buffer a whole GNU sparse-1.0 map before
// the cap is consulted.
func readTarFileList(filePath string, archiveDisplayName string, maxMembers int, junk *junkFolders) ([]model.File, SkipKind, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()

	tarReader := tar.NewReader(file)
	container := model.File{Path: filePath, DisplayName: archiveDisplayName}
	var fileList []model.File
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		if fileList = listMember(fileList, junk, container, header.Name, header.Size, header.Typeflag == tar.TypeDir); len(fileList) > maxMembers {
			return nil, SkipMemberCount, nil
		}
	}
	return fileList, 0, nil
}

// readTarGzFileList reads the file list with archive display name, bounded by
// maxMembers and, as the content walk is, by maxUnpacked
// (config.Limits.MaxUnpackedSize).
func readTarGzFileList(filePath string, archiveDisplayName string, maxMembers int, maxUnpacked int64, junk *junkFolders) ([]model.File, SkipKind, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()

	gzipReader, err := gzip.NewReader(file)
	if err != nil {
		return nil, 0, err
	}
	defer gzipReader.Close()
	tarGzStreamOpens.Add(1)

	unpacked := &unpackCount{limit: maxUnpacked}
	tarReader := tar.NewReader(&countingReader{r: gzipReader, count: unpacked, slack: headerSlack})
	container := model.File{Path: filePath, DisplayName: archiveDisplayName}
	var fileList []model.File
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if errors.Is(err, errUnpackLimit) {
			return nil, SkipUnpackLimit, nil
		}
		if err != nil {
			return nil, 0, err
		}
		// Stop before decompressing a member body that would pass the limit;
		// headers and padding count but stop the list only past headerSlack.
		// A header-only entry may carry a negative size: it unpacks nothing.
		if !unpacked.fits(uint64(max(header.Size, 0))) {
			return nil, SkipUnpackLimit, nil
		}
		if fileList = listMember(fileList, junk, container, header.Name, header.Size, header.Typeflag == tar.TypeDir); len(fileList) > maxMembers {
			return nil, SkipMemberCount, nil
		}
	}
	return fileList, 0, nil
}

// read7ZipFileList reads the file list with archive display
// name.
func read7ZipFileList(filePath string, archiveDisplayName string, maxMembers int, junk *junkFolders) ([]model.File, SkipKind, error) {
	r, err := open7z(filePath)
	if err != nil {
		return nil, 0, err
	}
	defer r.Close()

	// Header is already parsed: the count is one field read.
	if junk == nil && len(r.File) > maxMembers {
		return nil, SkipMemberCount, nil
	}

	container := model.File{Path: filePath, DisplayName: archiveDisplayName}
	fileList := make([]model.File, 0, listCap(len(r.File), maxMembers))
	for _, f := range r.File {
		info := f.FileInfo()
		if fileList = listMember(fileList, junk, container, f.Name, info.Size(), info.IsDir()); len(fileList) > maxMembers {
			return nil, SkipMemberCount, nil
		}
	}

	return fileList, 0, nil
}

// listCap is the capacity of a list of entries members that stops past
// maxMembers: with a junk test the entries are counted only as they are
// listed.
func listCap(entries, maxMembers int) int {
	if maxMembers >= 0 && maxMembers < entries {
		return maxMembers + 1
	}
	return entries
}

// listMember appends one member to an archive's list, under its folderEntry
// name and through the junk test (junkFolders).
func listMember(list []model.File, junk *junkFolders, container model.File, name string, size int64, isDir bool) []model.File {
	name = folderEntry(name, isDir)
	drop, folder := junk.visit(name)
	if folder != "" {
		list = append(list, model.NewMember(container, folder, 0))
	}
	if !drop {
		list = append(list, model.NewMember(container, name, size))
	}
	return list
}

// open7z opens a 7z archive.
func open7z(path string) (*sevenzip.ReadCloser, error) {
	return sevenzip.OpenReader(path)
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

// HasSuffixFold reports whether s ends in suffix, ignoring case, without allocating.
func HasSuffixFold(s, suffix string) bool {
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
		if HasSuffixFold(name, ".zip") {
			return archiveZip
		}
	case 'r':
		if HasSuffixFold(name, ".tar") {
			return archiveTar
		}
	case 'z':
		switch {
		case HasSuffixFold(name, ".7z"):
			return archive7z
		case HasSuffixFold(name, ".tar.gz"), HasSuffixFold(name, ".tgz"):
			return archiveTarGz
		}
	}
	return archiveNone
}

// ArchiveKind names the archive format of a file name: "zip", "tar", "tar.gz",
// "7z", or "" for none.
func ArchiveKind(name string) string {
	switch archiveKindOf(name) {
	case archiveZip:
		return "zip"
	case archiveTar:
		return "tar"
	case archiveTarGz:
		return "tar.gz"
	case archive7z:
		return "7z"
	}
	return ""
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

// ReadArchiveFileList lists an archive's members for the name checks, under
// lim; non-positive limits fail closed, never "unlimited". Every reader stops
// at lim.MaxArchiveMemberCount counting ALL listed entries (directories included,
// unlike the content scan's unpack candidates), and tar.gz additionally bounds
// decompressed bytes by lim.MaxUnpackedSize (tar.Next decompresses THROUGH
// member bodies, so a member cap alone never stops a gzip bomb).
// stop names the bound a list busted - SkipMemberCount, or SkipUnpackLimit
// for the unpacked data of a tar.gz - and is 0 for a complete list. A
// busted list is nil: unlike the content scan, which keeps the members it
// already scanned, this walk discards everything on purpose, so a partial
// list can never be mistaken for a complete one. The caller must skip the
// archive.
// junk, when not nil, is the junk test of the walk (WalkRequest.Junk): the
// members below a junk folder are not listed and do not count.
// Every listed member carries the member path VERBATIM in Name and in RelPath -
// a directory member keeps its trailing slash, and no reader normalizes it, so
// one selector never sees two conventions. A directory member stored without
// its trailing separator gets "/" (folderEntry). Every member is built by
// model.NewMember, so the nameless member a crafted archive can hold is
// listed with an empty Name and RelPath, never under the archive's own name.
func ReadArchiveFileList(file model.File, lim config.Limits, junk func(folder string) bool) ([]model.File, SkipKind, error) {
	maxMembers := lim.MaxArchiveMemberCount
	// Use DisplayName for archive reference (CKAN resource name or filename)
	archiveDisplayName := file.GetDisplayName()
	if archiveDisplayName == "" {
		archiveDisplayName = path.Base(file.Path)
	}

	jf := newJunkFolders(junk)
	switch archiveKindOf(file.Name) {
	case archiveZip:
		return readZipFileList(file.Path, archiveDisplayName, maxMembers, jf)
	case archiveTar:
		return readTarFileList(file.Path, archiveDisplayName, maxMembers, jf)
	case archive7z:
		return read7ZipFileList(file.Path, archiveDisplayName, maxMembers, jf)
	case archiveTarGz:
		return readTarGzFileList(file.Path, archiveDisplayName, maxMembers, lim.MaxUnpackedSize, jf)
	default:
		return []model.File{}, 0, nil
	}
}
