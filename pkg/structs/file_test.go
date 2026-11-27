package structs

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

// TestNewMemberMatchesHandBuiltMember pins NewMember to the hand-built member:
// ToFileWithDisplay with the member path as name and display name, the
// container's path and display name, and RelPath copied from the constructed
// Name. The nameless member is the one exception, see
// TestNewMemberNamelessStaysNameless.
func TestNewMemberMatchesHandBuiltMember(t *testing.T) {
	legacy := func(container File, memberPath string, size int64) File {
		f := ToFileWithDisplay(container.Path, memberPath, memberPath, size, "", container.GetDisplayName())
		f.RelPath = f.Name
		return f
	}
	// The three container shapes the sites pass: the collected File (CKAN: a
	// display name apart from Name), the iterator's {Path, Name} and the file
	// list's {Path, DisplayName}. No site passes a container that is itself a
	// member: the content walk does not descend into nested archives.
	containers := map[string]File{
		"collected": {Path: "/store/res/abc.zip", Name: "abc.zip", DisplayName: "Field data", Size: 99},
		"iterator":  {Path: "/data/sub/a.tar.gz", Name: "a.tar.gz"},
		"file list": {Path: "/data/b.7z", DisplayName: "b.7z"},
	}
	members := []struct {
		path string
		size int64
	}{
		{"notes.txt", 12},
		{"dir/sub/deep/table.csv", 4096},
		{"sub/inner.ZIP", 7},
		{"sub/inner.Tgz", 7},
		{"README", 0},
		{"dir/", 0},
	}
	for cname, c := range containers {
		for _, m := range members {
			got := NewMember(c, m.path, m.size)
			want := legacy(c, m.path, m.size)
			if got != want {
				t.Errorf("%s container, member %q:\n got %+v\nwant %+v", cname, m.path, got, want)
			}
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

// TestNewMemberNeverStats: a size of -1 is kept as given, where
// ToFileWithDisplay would stat the container's path for it.
func TestNewMemberNeverStats(t *testing.T) {
	if got := NewMember(File{Path: "/nonexistent/x.zip", Name: "x.zip"}, "m.txt", -1); got.Size != -1 {
		t.Errorf("Size = %d, want -1 (taken as given)", got.Size)
	}
}
