package parsers

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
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
// archive stream, in the file-list walk and in the content walk alike.
var tarGzStreamOpens atomic.Int64

// TarGzStreamOpens reports how many tar.gz streams this process has opened for
// reading. Test instrumentation; see tarGzStreamOpens.
func TarGzStreamOpens() int64 {
	return tarGzStreamOpens.Load()
}

func listZip(ctx context.Context, filePath string, archiveDisplayName string, maxMembers int, junk *junkFolders, pool *MemoryPool) ([]model.File, model.Reason, error) {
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
	// O(entries) in memory, before len(reader.File) is known.
	if n, dirBytes, ok := zipDeclaredEntries(f, info.Size()); ok {
		if dirBytes > config.ZipDirectoryMax {
			return nil, model.ReasonZipDirectory, nil
		}
		if junk == nil && (maxMembers < 0 || n > uint64(maxMembers)) {
			return nil, model.ReasonMemberCount, nil
		}
		if n > uint64(pool.Capacity()/config.ZipIndexEntry) {
			return nil, model.ReasonPool, nil
		}
		held, err := pool.Reserve(ctx, int64(n)*config.ZipIndexEntry)
		if err != nil {
			return nil, 0, err
		}
		defer held.Release()
	}
	reader, err := zip.NewReader(f, info.Size())
	if err != nil {
		return nil, 0, err
	}

	// Still needed: the end record's count is only a lower bound (it may
	// hold just the low 16 bits of the real count).
	if junk == nil && len(reader.File) > maxMembers {
		return nil, model.ReasonMemberCount, nil
	}

	container := model.File{Path: filePath, DisplayName: archiveDisplayName}
	fileList := make([]model.File, 0, listCap(len(reader.File), maxMembers))
	for _, file := range reader.File {
		info := file.FileInfo()
		if fileList = listMember(fileList, junk, container, file.Name, info.Size(), info.IsDir()); len(fileList) > maxMembers {
			return nil, model.ReasonMemberCount, nil
		}
	}
	return fileList, 0, nil

}

// zipDeclaredEntries reads a zip's total entry count from its end of central
// directory record, or from the zip64 one it points to, without reading the
// central directory.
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

func listTar(filePath string, archiveDisplayName string, maxMembers int, junk *junkFolders) ([]model.File, model.Reason, error) {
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
			return nil, model.ReasonMemberCount, nil
		}
	}
	return fileList, 0, nil
}

// listTarGz reads the file list with archive display name, bounded by
// maxMembers and, as the content walk is, by maxUnpacked
// (config.Limits.MaxUnpackedSize).
func listTarGz(filePath string, archiveDisplayName string, maxMembers int, maxUnpacked int64, junk *junkFolders) ([]model.File, model.Reason, error) {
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
	tarReader := tar.NewReader(&countingReader{r: gzipReader, count: unpacked, slack: config.HeaderSlack})
	container := model.File{Path: filePath, DisplayName: archiveDisplayName}
	var fileList []model.File
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if errors.Is(err, errUnpackLimit) {
			return nil, model.ReasonUnpackLimit, nil
		}
		if err != nil {
			return nil, 0, err
		}
		// Stop before decompressing a member body that would pass the limit;
		// headers and padding count but stop the list only past config.HeaderSlack.
		// A header-only entry may carry a negative size: it unpacks nothing.
		if !unpacked.fits(uint64(max(header.Size, 0))) {
			return nil, model.ReasonUnpackLimit, nil
		}
		if fileList = listMember(fileList, junk, container, header.Name, header.Size, header.Typeflag == tar.TypeDir); len(fileList) > maxMembers {
			return nil, model.ReasonMemberCount, nil
		}
	}
	return fileList, 0, nil
}

func list7Zip(filePath string, archiveDisplayName string, maxMembers int, junk *junkFolders) ([]model.File, model.Reason, error) {
	r, err := open7z(filePath)
	if err != nil {
		return nil, 0, err
	}
	defer r.Close()

	// Header is already parsed: the count is one field read. Known only now, the
	// count reserves nothing in the pool.
	if junk == nil && len(r.File) > maxMembers {
		return nil, model.ReasonMemberCount, nil
	}

	container := model.File{Path: filePath, DisplayName: archiveDisplayName}
	fileList := make([]model.File, 0, listCap(len(r.File), maxMembers))
	for _, f := range r.File {
		info := f.FileInfo()
		if fileList = listMember(fileList, junk, container, f.Name, info.Size(), info.IsDir()); len(fileList) > maxMembers {
			return nil, model.ReasonMemberCount, nil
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

// HasSuffixFold reports whether s ends in suffix, ignoring case, without allocating.
func HasSuffixFold(s, suffix string) bool {
	return len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}

// ListArchive lists an archive's members for the name checks, under
// lim; non-positive limits fail closed, never "unlimited". A zip's file list
// is held in pool while it is read; err is ctx.Err() when ctx ends first.
func ListArchive(ctx context.Context, file model.File, lim config.Limits, junk func(folder string) bool, pool *MemoryPool) ([]model.File, model.Reason, error) {
	maxMembers := lim.MaxArchiveMemberCount
	archiveDisplayName := file.Label()
	if archiveDisplayName == "" {
		archiveDisplayName = path.Base(file.Path)
	}

	jf := newJunkFolders(junk)
	switch model.ArchiveKindOf(file.Name) {
	case model.ArchiveZip:
		return listZip(ctx, file.Path, archiveDisplayName, maxMembers, jf, pool)
	case model.ArchiveTar:
		return listTar(file.Path, archiveDisplayName, maxMembers, jf)
	case model.Archive7z:
		return list7Zip(file.Path, archiveDisplayName, maxMembers, jf)
	case model.ArchiveTarGz:
		return listTarGz(file.Path, archiveDisplayName, maxMembers, lim.MaxUnpackedSize, jf)
	default:
		return []model.File{}, 0, nil
	}
}
