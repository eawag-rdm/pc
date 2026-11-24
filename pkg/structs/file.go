package structs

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
	// RelPath is the slash-separated path within the containing collection: the
	// scan root for local files, the archive root for members, the flat resource
	// name for CKAN (untrusted text - match on it, never join it onto a root).
	// Defaults to Name where no root is known.
	RelPath     string
	DisplayName string // User-friendly name (CKAN resource name or filename)
	Size        int64
	Suffix      string
	IsArchive   bool
	IsDir       bool   // a directory entry (set by the local collector only)
	ArchiveName string // Name of parent archive if this file is inside an archive
	// MemberNames is dispatch's hand-off for the single-walk fusion: dispatch
	// sets it only on the File it passes to the archive-member check and it is
	// nil everywhere else. It is stripped from the member-check messages
	// dispatch collects - the scrub loop in utils.streamListArchiveChecks - so a
	// finding never carries a whole archive's member list into the result set.
	MemberNames *ArchiveNameCollector
}

func GetFileSize(file string) int64 {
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
		size = GetFileSize(fpath)
	}
	if suffix == "" {
		suffix = filepath.Ext(name)
	}
	isArchive := false
	ext := path.Ext(name)
	if ext != "" {
		// The last byte rules out most non-archives before any comparison.
		switch ext[len(ext)-1] | 0x20 {
		case 'p':
			isArchive = strings.EqualFold(ext, ".zip")
		case 'r':
			isArchive = strings.EqualFold(ext, ".tar")
		case 'z':
			isArchive = strings.EqualFold(ext, ".gz") || strings.EqualFold(ext, ".tgz") || strings.EqualFold(ext, ".7z")
		}
	}
	return File{
		Path:        fpath,
		Name:        name,
		RelPath:     name,
		DisplayName: displayName,
		Size:        size,
		Suffix:      suffix,
		IsArchive:   isArchive,
		ArchiveName: archiveName,
	}
}

// GetDisplayName returns the display name, falling back to Name if not set
func (f File) GetDisplayName() string {
	if f.DisplayName != "" {
		return f.DisplayName
	}
	return f.Name
}

// QualifiedName returns the display name, prefixed with its archive for a member
func (f File) QualifiedName() string {
	if f.ArchiveName != "" {
		return f.ArchiveName + " > " + f.GetDisplayName()
	}
	return f.GetDisplayName()
}
