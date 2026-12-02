package model

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

type Repository struct {
	Files []File
}

type File struct {
	Path string
	Name string
	// RelPath is the slash-separated path within the containing collection:
	// scan root, archive root, or the flat CKAN resource name (untrusted).
	RelPath     string
	DisplayName string // User-friendly name (CKAN resource name or filename)
	Size        int64
	Suffix      string
	IsArchive   bool
	IsDir       bool   // a directory entry (set by the local collector only)
	ArchiveName string // Name of parent archive if this file is inside an archive
	// MemberNames is dispatch's hand-off for the single-walk fusion: dispatch
	// sets it only on the File it passes to the archive-member check and it is
	// nil everywhere else.
	MemberNames *ArchiveNameCollector
}

// FileSize returns the size of the file at path file, or 0 when it cannot be
// stat'ed.
func FileSize(file string) int64 {
	fi, err := os.Stat(file)
	if err != nil {
		return 0
	}
	return fi.Size()
}

func ToFile(fpath string, name string, size int64, suffix string) File {
	return ToFileWithDisplay(fpath, name, "", size, suffix, "")
}

// ToFileWithDisplay creates a File with explicit display name and archive context
func ToFileWithDisplay(fpath string, name string, displayName string, size int64, suffix string, archiveName string) File {
	if fpath == "" {
		panic("file path cannot be empty")
	}
	if name == "" {
		name = path.Base(fpath)
	}
	if displayName == "" {
		displayName = name
	}
	if size == -1 {
		size = FileSize(fpath)
	}
	if suffix == "" {
		suffix = filepath.Ext(name)
	}
	return File{
		Path:        fpath,
		Name:        name,
		RelPath:     name,
		DisplayName: displayName,
		Size:        size,
		Suffix:      suffix,
		IsArchive:   ArchiveKindOf(name) != ArchiveNone,
		ArchiveName: archiveName,
	}
}

// NewMember builds the File for the archive member at path name inside
// container.
func NewMember(container File, name string, size int64) File {
	return File{
		Path:        container.Path,
		Name:        name,
		RelPath:     name,
		DisplayName: name,
		Size:        size,
		Suffix:      filepath.Ext(name),
		IsArchive:   ArchiveKindOf(name) != ArchiveNone,
		ArchiveName: container.GetDisplayName(),
	}
}

// ArchiveKind is an archive format as told by the file name.
type ArchiveKind uint8

const (
	ArchiveNone ArchiveKind = iota
	ArchiveZip
	ArchiveTar
	ArchiveTarGz
	Archive7z
)

// String returns "zip", "tar", "tar.gz", "7z", or "" for ArchiveNone.
func (k ArchiveKind) String() string {
	return [...]string{"", "zip", "tar", "tar.gz", "7z"}[k]
}

// ArchiveKindOf classifies a name by its suffix, ignoring case. A bare .gz is
// no archive: nothing in pc unpacks it.
func ArchiveKindOf(name string) ArchiveKind {
	n := len(name)
	ends := func(s string) bool { return n >= len(s) && strings.EqualFold(name[n-len(s):], s) }
	if n == 0 {
		return ArchiveNone
	}
	// The last byte rules out most names before any comparison.
	switch name[n-1] | 0x20 {
	case 'p':
		if ends(".zip") {
			return ArchiveZip
		}
	case 'r':
		if ends(".tar") {
			return ArchiveTar
		}
	case 'z':
		switch {
		case ends(".7z"):
			return Archive7z
		case ends(".tar.gz"), ends(".tgz"):
			return ArchiveTarGz
		}
	}
	return ArchiveNone
}

// GetDisplayName returns the display name, falling back to Name if not set
func (f File) GetDisplayName() string {
	if f.DisplayName != "" {
		return f.DisplayName
	}
	return f.Name
}
