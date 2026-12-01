package checks

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// longFolder is the folder of testdata/archives/long_folder.7z: too long a
// name, and one ending in "~".
var longFolder = strings.Repeat("f", 80) + "~"

// TestNameChecksSeeFolderNames: the name checks read a folder member's own
// name, its one trailing "/" (or "\\") aside, in every format and whether or
// not the archive stored the separator: a folder name too long, or with a disallowed
// suffix, is reported on the folder, named as the archive stores it.
func TestNameChecksSeeFolderNames(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) model.File {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return model.ToFile(path, name, -1, "")
	}
	zipOf := func(folder zip.FileHeader) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, h := range []zip.FileHeader{folder, {Name: longFolder + "/a.txt"}} {
			if _, err := zw.CreateHeader(&h); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	tarOf := func(folder string) []byte {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, h := range []*tar.Header{
			{Name: folder, Typeflag: tar.TypeDir, Mode: 0o700},
			{Name: longFolder + "/a.txt", Typeflag: tar.TypeReg, Mode: 0o600},
		} {
			if err := tw.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	gz := func(data []byte) []byte {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		if _, err := gw.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := gw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	sevenZip, err := os.ReadFile("../testdata/archives/long_folder.7z")
	if err != nil {
		t.Fatal(err)
	}
	archives := []model.File{
		write("slash.zip", zipOf(zip.FileHeader{Name: longFolder + "/"})),
		write("flag.zip", zipOf(zip.FileHeader{Name: longFolder, ExternalAttrs: 0x10})),
		write("backslash.zip", zipOf(zip.FileHeader{Name: longFolder + "\\", ExternalAttrs: 0x10})), // made on Windows
		write("slash.tar", tarOf(longFolder+"/")),
		write("bare.tar", tarOf(longFolder)),
		write("slash.tar.gz", gz(tarOf(longFolder+"/"))),
		write("bare.tar.gz", gz(tarOf(longFolder))),
		write("folder.7z", sevenZip),
	}

	plan := compilePlan(t, planConfig([]config.RuleSpec{
		{Name: "length", Check: "IsFileNameTooLong", Enabled: true},
		{Name: "names", Check: "IsValidName", Enabled: true, Params: []map[string]interface{}{{"disallowed_names": []string{"~"}}}},
	}))
	res := Run(context.Background(), &model.Logger{}, plan, archives, nil, nil)
	got := map[string][]string{} // archive -> "check member: message"
	for _, m := range res.Messages {
		f, ok := m.Source.(model.File)
		if !ok || f.ArchiveName == "" || (m.TestName != "IsFileNameTooLong" && m.TestName != "IsValidName") {
			continue
		}
		got[f.ArchiveName] = append(got[f.ArchiveName], m.TestName+" "+f.RelPath+": "+m.Content)
	}
	for _, a := range archives {
		folder := longFolder + "/"
		switch {
		case strings.HasPrefix(a.Name, "flag.") || strings.HasPrefix(a.Name, "bare."):
			folder = longFolder // stored without the slash
		case strings.HasPrefix(a.Name, "backslash."):
			folder = longFolder + "\\"
		}
		// A folder named with its separator is reported as a folder, its
		// contents dropped; one stored without it reads as a file name.
		valid := "Folder has an invalid name: " + folder + ". Its contents were not checked."
		if !strings.HasSuffix(folder, "/") && !strings.HasSuffix(folder, "\\") {
			valid = "File has an invalid suffix: " + folder
		}
		want := []string{
			"IsFileNameTooLong " + folder + ": File name is too long.",
			"IsValidName " + folder + ": " + valid,
		}
		slices.Sort(got[a.Name])
		if !slices.Equal(got[a.Name], want) {
			t.Errorf("%s:\n got %q\nwant %q", a.Name, got[a.Name], want)
		}
	}
}
