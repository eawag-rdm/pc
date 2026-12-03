package model

import (
	"testing"
)

func TestNewFile(t *testing.T) {
	for _, tt := range []struct {
		fpath, name string
		size        int64
		suffix      string
		want        File
	}{
		{"/path/to/file.txt", "", 0, "", File{Path: "/path/to/file.txt", Name: "file.txt", Suffix: ".txt"}},
		{"/path/to/file.txt", "custom_name.txt", 1234, ".txt", File{Path: "/path/to/file.txt", Name: "custom_name.txt", Size: 1234, Suffix: ".txt"}},
		{"/path/to/file", "", 0, "", File{Path: "/path/to/file", Name: "file"}},
		{"/path/to/file.zip", "file.zip", 0, "", File{Path: "/path/to/file.zip", Name: "file.zip", Suffix: ".zip", IsArchive: true}},
	} {
		tt.want.RelPath, tt.want.DisplayName = tt.want.Name, tt.want.Name
		if got := NewFile(tt.fpath, tt.name, tt.size, tt.suffix); got != tt.want {
			t.Errorf("NewFile(%q, %q, %d, %q) = %+v; want %+v", tt.fpath, tt.name, tt.size, tt.suffix, got, tt.want)
		}
	}
}

func TestNewMemberNamelessStaysNameless(t *testing.T) {
	container := File{Path: "/data/sub/a.zip", Name: "a.zip", DisplayName: "Field data"}
	want := File{Path: "/data/sub/a.zip", Size: 3, ArchiveName: "Field data"}
	if got := NewMember(container, "", 3); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestArchiveKindOf(t *testing.T) {
	for name, want := range map[string]ArchiveKind{
		"a.zip": ArchiveZip, "B.ZIP": ArchiveZip, ".zip": ArchiveZip,
		"a.tar": ArchiveTar, "A.7Z": Archive7z,
		"data.TAR.GZ": ArchiveTarGz, "data.tgz": ArchiveTarGz,
		"data.gz": ArchiveNone, "data.txt": ArchiveNone, "script.R": ArchiveNone,
		"data.npz": ArchiveNone, "7z": ArchiveNone, "a.zip.txt": ArchiveNone, "": ArchiveNone,
	} {
		if got := ArchiveKindOf(name); got != want {
			t.Errorf("ArchiveKindOf(%q) = %q, want %q", name, got, want)
		}
	}
}
