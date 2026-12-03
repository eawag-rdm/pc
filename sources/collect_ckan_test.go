package sources

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

func buildPackage(t *testing.T, pkgName string, resources []map[string]interface{}) *Package {
	t.Helper()
	raw, err := json.Marshal(map[string]interface{}{"name": pkgName, "resources": resources})
	if err != nil {
		t.Fatal(err)
	}
	var pkg Package
	if err := json.Unmarshal(raw, &pkg); err != nil {
		t.Fatal(err)
	}
	return &pkg
}

func TestCollectCKAN(t *testing.T) {
	root := t.TempDir()
	blobFor := func(resID string) string {
		dir := filepath.Join(root, "resources", resID[:3], resID[3:6])
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		blob := filepath.Join(dir, resID[6:])
		if err := os.WriteFile(blob, []byte("hello"), 0o644); err != nil {
			t.Fatal(err)
		}
		return blob
	}
	resURL := func(resID, filename string) string {
		return "https://opendata.eawag.ch/dataset/d/resource/" + resID + "/download/" + filename
	}
	const namedID = "f46e74be-1c61-4866-81da-9282c37c0c42"
	const unnamedID = "a1b2c3d4-1c61-4866-81da-9282c37c0c42"
	namedBlob, unnamedBlob := blobFor(namedID), blobFor(unnamedID)

	pkg := buildPackage(t, "my-package", []map[string]interface{}{
		{"url_type": "upload", "name": "data file.csv", "url": resURL(namedID, "data%20file.csv"), "size": float64(5)},
		{"url_type": nil, "name": "res-doi", "url": "https://doi.org/10.25678/0000nn"},
		{"url_type": "upload", "name": "", "url": resURL(unnamedID, "blob.csv"), "size": float64(5)},
	})
	files, notes, err := CollectCKAN(pkg, &config.CKANConfig{URL: "http://example.invalid", StoragePath: root})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []model.File{
		{Path: namedBlob, Name: "data file.csv", RelPath: "data file.csv", DisplayName: "data file.csv", Size: 5, Suffix: ".csv"},
		{Path: unnamedBlob, Name: "blob.csv", RelPath: "blob.csv", DisplayName: "blob.csv", Size: 5, Suffix: ".csv"},
	}
	if len(files) != len(want) || files[0] != want[0] || files[1] != want[1] {
		t.Errorf("files = %+v\nwant    %+v", files, want)
	}
	if len(notes) != 1 || notes[0].Content != "Resource skipped: 'res-doi' is not an uploaded file (a link, for example)." || notes[0].Kind != model.Warning || notes[0].Partial {
		t.Fatalf("notes %+v, want one skip naming the link", notes)
	}
	if _, onPackage := notes[0].Source.(model.Repository); !onPackage {
		t.Errorf("the link's note is on %T, want the package", notes[0].Source)
	}
}

func TestCKANResourcesMalformed(t *testing.T) {
	const pkg = "my-package"
	const url = "https://opendata.eawag.ch/dataset/d/resource/abcdef12-1c61-4866-81da-9282c37c0c42/download/x.pdf"
	for name, tt := range map[string]struct {
		resource map[string]interface{}
		want     []string
	}{
		"both null":                    {map[string]interface{}{"name": "res-a", "url_type": nil, "url": nil}, []string{"res-a", pkg}},
		"both empty string":            {map[string]interface{}{"name": "res-b", "url_type": "", "url": ""}, []string{"res-b", pkg}},
		"both keys absent":             {map[string]interface{}{"name": "res-e"}, []string{"res-e", pkg}},
		"name absent falls back to id": {map[string]interface{}{"id": "res-id-xyz", "url_type": nil, "url": nil}, []string{"res-id-xyz", pkg}},
		"upload missing size":          {map[string]interface{}{"name": "broken.pdf", "url_type": "upload", "url": url, "size": nil}, []string{"broken.pdf", pkg, "missing required"}},
		"upload missing url":           {map[string]interface{}{"name": "nourl.pdf", "url_type": "upload", "url": nil, "size": float64(123)}, []string{"nourl.pdf", pkg, "missing required"}},
		"upload missing name":          {map[string]interface{}{"name": nil, "url_type": "upload", "url": url, "size": float64(123)}, []string{pkg, "missing required"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, _, err := ckanResources(buildPackage(t, pkg, []map[string]interface{}{tt.resource}))
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			for _, sub := range tt.want {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q does not contain %q", err.Error(), sub)
				}
			}
		})
	}
}

func TestCKANCollectorRefusesInvalidConfig(t *testing.T) {
	for _, cc := range []*config.CKANConfig{
		nil,
		{URL: "  ", StoragePath: "/srv"},
		{URL: "http://example.invalid", StoragePath: "  "},
	} {
		want := cc.Validate()
		if want == nil {
			t.Fatalf("%+v: Validate accepted it", cc)
		}
		if _, err := NewCKANClient(cc); err == nil || err.Error() != want.Error() {
			t.Errorf("%+v: NewCKANClient err = %v, want %v", cc, err, want)
		}
		if _, _, err := CollectCKAN(&Package{}, cc); err == nil || err.Error() != want.Error() {
			t.Errorf("%+v: CollectCKAN err = %v, want %v", cc, err, want)
		}
	}
}

func TestLocalPath(t *testing.T) {
	const url = "https://opendata.eawag.ch/dataset/d4b2fee5-74f4-4513-8cd3-cfb957d84eb1/resource/f46e74be-1c61-4866-81da-9282c37c0c42/download/readme.md"
	for _, root := range []string{"/var/lib/ckan", "/var/lib/ckan/"} {
		if got, err := localPath(url, root); err != nil || got != "/var/lib/ckan/resources/f46/e74/be-1c61-4866-81da-9282c37c0c42" {
			t.Errorf("root %q: resolved %q, err %v", root, got, err)
		}
	}
}

func TestResolveLocalResourceUnreadable(t *testing.T) {
	const resID = "f46e74be-1c61-4866-81da-9282c37c0c42"
	for url, want := range map[string][]string{
		"https://opendata.eawag.ch/download/readme.md":                                  {"readme.md", resID, "names no stored upload"},
		"https://opendata.eawag.ch/dataset/d/resource/abc/download/readme.md":           {"readme.md", resID, "names no stored upload"},
		"https://opendata.eawag.ch/dataset/d/resource/" + resID + "/download/readme.md": {"readme.md", "missing from storage"},
	} {
		got, err := resolveLocalResource(url, "readme.md", resID, t.TempDir())
		if !errors.Is(err, ErrResourceUnreadable) {
			t.Errorf("%s: got path %q, err %v; want an error wrapping ErrResourceUnreadable", url, got, err)
			continue
		}
		for _, sub := range want {
			if !strings.Contains(err.Error(), sub) {
				t.Errorf("%s: error %q does not contain %q", url, err, sub)
			}
		}
		if strings.Contains(err.Error(), url) {
			t.Errorf("error %q names the URL", err)
		}
	}
}

func TestContainWithinRoot(t *testing.T) {
	const root = "/srv/ckan/storage/resources/"

	tests := []struct {
		name     string
		resolved string
		wantOK   bool
	}{
		{
			name:     "normal sharded path under root",
			resolved: "/srv/ckan/storage/resources/f46/e74/be-1c61-4866-81da-9282c37c0c42",
			wantOK:   true,
		},
		{
			name:     "root itself",
			resolved: "/srv/ckan/storage/resources",
			wantOK:   true,
		},
		{
			name:     "escape via ../ above the root",
			resolved: "/srv/ckan/storage/resources/f46/../../../../../../etc/shadow",
			wantOK:   false,
		},
		{
			name:     "absolute injection outside the root",
			resolved: "/etc/shadow",
			wantOK:   false,
		},
		{
			name:     "sibling-prefix path is not contained",
			resolved: "/srv/ckan/storage/resources-evil/x",
			wantOK:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ok := containWithinRoot(root, tt.resolved)
			if ok != tt.wantOK {
				t.Errorf("containWithinRoot(%q, %q) = %v, want %v", root, tt.resolved, ok, tt.wantOK)
			}
		})
	}
}
