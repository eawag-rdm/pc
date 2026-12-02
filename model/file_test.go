package model

import (
	"testing"
)

func TestNewFile(t *testing.T) {
	tests := []struct {
		fpath  string
		name   string
		size   int64
		suffix string
		want   File
	}{
		{
			fpath:  "/path/to/file.txt",
			name:   "",
			size:   0,
			suffix: "",
			want:   File{Path: "/path/to/file.txt", Name: "file.txt", Size: 0, Suffix: ".txt", IsArchive: false},
		},
		{
			fpath:  "/path/to/file.txt",
			name:   "custom_name.txt",
			size:   1234,
			suffix: ".txt",
			want:   File{Path: "/path/to/file.txt", Name: "custom_name.txt", Size: 1234, Suffix: ".txt", IsArchive: false},
		},
		{
			fpath:  "/path/to/file",
			name:   "",
			size:   0,
			suffix: "",
			want:   File{Path: "/path/to/file", Name: "file", Size: 0, Suffix: "", IsArchive: false},
		},
		{
			fpath:  "/path/to/file.zip",
			name:   "file.zip",
			size:   0,
			suffix: "",
			want:   File{Path: "/path/to/file.zip", Name: "file.zip", Size: 0, Suffix: ".zip", IsArchive: true},
		},
		{
			fpath:  "/path/to/FILE.ZIP",
			name:   "FILE.ZIP",
			size:   0,
			suffix: "",
			want:   File{Path: "/path/to/FILE.ZIP", Name: "FILE.ZIP", Size: 0, Suffix: ".ZIP", IsArchive: true},
		},
		{
			fpath:  "/path/to/file.tgz",
			name:   "file.tgz",
			size:   0,
			suffix: "",
			want:   File{Path: "/path/to/file.tgz", Name: "file.tgz", Size: 0, Suffix: ".tgz", IsArchive: true},
		},
	}

	for _, tt := range tests {
		got := ToFile(tt.fpath, tt.name, tt.size, tt.suffix)
		if got.Path != tt.want.Path || got.Name != tt.want.Name || got.Size != tt.want.Size || got.Suffix != tt.want.Suffix || got.IsArchive != tt.want.IsArchive {
			t.Errorf("newFile(%q, %q, %d, %q) = %+v; want %+v", tt.fpath, tt.name, tt.size, tt.suffix, got, tt.want)
		}
		// Without a root the constructor knows, RelPath is the name - including
		// the empty-name case, where Name itself is derived from the path base.
		if got.RelPath != got.Name {
			t.Errorf("newFile(%q, %q, %d, %q): RelPath = %q, want Name %q", tt.fpath, tt.name, tt.size, tt.suffix, got.RelPath, got.Name)
		}
		if got.RelPath != tt.want.Name {
			t.Errorf("newFile(%q, %q, %d, %q): RelPath = %q, want %q", tt.fpath, tt.name, tt.size, tt.suffix, got.RelPath, tt.want.Name)
		}
	}
}

// TestNewMemberNamelessStaysNameless: the nameless member a crafted archive
// can hold keeps its empty name, so the name checks never run on the
// archive's own name in its place.
func TestNewMemberNamelessStaysNameless(t *testing.T) {
	container := File{Path: "/data/sub/a.zip", Name: "a.zip", DisplayName: "Field data"}
	want := File{Path: "/data/sub/a.zip", Size: 3, ArchiveName: "Field data"}
	if got := NewMember(container, "", 3); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
