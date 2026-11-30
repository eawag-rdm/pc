package collectors

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/internal/ckan"
	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// buildPackage decodes a minimal package_show result from a package name and
// a set of resources, the way the CKAN client does.
func buildPackage(t *testing.T, pkgName string, resources []map[string]interface{}) *ckan.Package {
	t.Helper()
	raw, err := json.Marshal(map[string]interface{}{"name": pkgName, "resources": resources})
	if err != nil {
		t.Fatal(err)
	}
	var pkg ckan.Package
	if err := json.Unmarshal(raw, &pkg); err != nil {
		t.Fatal(err)
	}
	return &pkg
}

func TestCkanResources(t *testing.T) {
	// Read the test data file
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "test_ckan_metadata.json"))
	if err != nil {
		t.Fatalf("failed to read test data: %v", err)
	}

	// Parse the JSON data
	var doc struct{ Result ckan.Package }
	err = json.Unmarshal(data, &doc)
	if err != nil {
		t.Fatalf("failed to unmarshal JSON: %v", err)
	}

	// Call the function to test
	files, _, err := ckanResources(&doc.Result)
	if err != nil {
		t.Fatalf("ckanResources returned an error: %v", err)
	}

	// Check the results
	if len(files) != 1 {
		t.Fatalf("expected 1 file, got %d", len(files))
	}

	expectedFile := structs.File{
		Path:        "https://opendata.eawag.ch/dataset/3c2ff3ab-151c-44a4-8769-fba684663020/resource/8bf5b5f2-75a0-4a6a-a484-8b4dacd324bc/download/finalreportlakeice.pdf",
		Name:        "finalreportlakeice.pdf",
		RelPath:     "finalreportlakeice.pdf",
		DisplayName: "finalreportlakeice.pdf",
		Size:        8655745,
		Suffix:      ".pdf",
	}

	if files[0] != expectedFile {
		t.Errorf("expected file %+v, got %+v", expectedFile, files[0])
	}
}

// TestCkanCollectorRelPath asserts a resource's RelPath is its CKAN name
// (the namespace is flat) and that it survives the FileStore rewrite, which
// replaces Path with the local blob path. A resource with an empty name falls
// back to the URL basename, for RelPath exactly as for Name.
func TestCkanCollectorRelPath(t *testing.T) {
	root := t.TempDir()

	// blobFor creates the FileStore blob a resource id shards to.
	blobFor := func(t *testing.T, resID string) string {
		t.Helper()
		dir := filepath.Join(root, "resources", resID[:3], resID[3:6])
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("failed to create dirs: %v", err)
		}
		blob := filepath.Join(dir, resID[6:])
		if err := os.WriteFile(blob, []byte("hello"), 0o644); err != nil {
			t.Fatalf("failed to write file: %v", err)
		}
		return blob
	}
	resURL := func(resID, filename string) string {
		return "https://opendata.eawag.ch/dataset/d/resource/" + resID + "/download/" + filename
	}

	const namedID = "f46e74be-1c61-4866-81da-9282c37c0c42"
	const unnamedID = "a1b2c3d4-1c61-4866-81da-9282c37c0c42"
	namedBlob := blobFor(t, namedID)
	unnamedBlob := blobFor(t, unnamedID)

	pkg := buildPackage(t, "my-package", []map[string]interface{}{
		{"url_type": "upload", "name": "data file.csv", "url": resURL(namedID, "data%20file.csv"), "size": float64(5)},
		{"url_type": "upload", "name": "", "url": resURL(unnamedID, "blob.csv"), "size": float64(5)},
	})
	collected, err := CollectCkan(pkg, &config.CKANConfig{StoragePath: root}, nil)
	files := collected.Files
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("expected 2 files, got %d", len(files))
	}

	tests := []struct {
		name     string
		file     structs.File
		wantPath string
		wantRel  string
	}{
		{"named resource", files[0], namedBlob, "data file.csv"},
		{"empty resource name falls back to the URL base", files[1], unnamedBlob, "blob.csv"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.file.Path != tt.wantPath {
				t.Errorf("Path = %q, want the FileStore blob path %q", tt.file.Path, tt.wantPath)
			}
			if tt.file.RelPath != tt.wantRel {
				t.Errorf("RelPath = %q, want %q", tt.file.RelPath, tt.wantRel)
			}
			if tt.file.RelPath != tt.file.Name {
				t.Errorf("RelPath = %q, want it to equal Name %q", tt.file.RelPath, tt.file.Name)
			}
		})
	}
}

func TestCkanResourcesMalformedAndSkips(t *testing.T) {
	const pkg = "my-package"

	tests := []struct {
		name            string
		resource        map[string]interface{}
		wantErr         bool
		wantErrContains []string
		wantFiles       int
		wantFileName    string
	}{
		{
			name:            "both null",
			resource:        map[string]interface{}{"name": "res-a", "url_type": nil, "url": nil},
			wantErr:         true,
			wantErrContains: []string{"res-a", pkg},
		},
		{
			name:            "both empty string",
			resource:        map[string]interface{}{"name": "res-b", "url_type": "", "url": ""},
			wantErr:         true,
			wantErrContains: []string{"res-b", pkg},
		},
		{
			name:            "url_type null, url empty string",
			resource:        map[string]interface{}{"name": "res-c", "url_type": nil, "url": ""},
			wantErr:         true,
			wantErrContains: []string{"res-c", pkg},
		},
		{
			name:            "url_type empty string, url null",
			resource:        map[string]interface{}{"name": "res-d", "url_type": "", "url": nil},
			wantErr:         true,
			wantErrContains: []string{"res-d", pkg},
		},
		{
			name:            "both keys absent",
			resource:        map[string]interface{}{"name": "res-e"},
			wantErr:         true,
			wantErrContains: []string{"res-e", pkg},
		},
		{
			name:            "name absent falls back to id in message",
			resource:        map[string]interface{}{"id": "res-id-xyz", "url_type": nil, "url": nil},
			wantErr:         true,
			wantErrContains: []string{"res-id-xyz", pkg},
		},
		{
			name:      "external link (url_type null, url present) is skipped",
			resource:  map[string]interface{}{"name": "res-doi", "url_type": nil, "url": "https://doi.org/10.25678/0000nn"},
			wantErr:   false,
			wantFiles: 0,
		},
		{
			name: "valid upload is processed",
			resource: map[string]interface{}{
				"name":     "file.pdf",
				"url_type": "upload",
				"url":      "https://opendata.eawag.ch/dataset/d/resource/f46e74be-1c61-4866-81da-9282c37c0c42/download/file.pdf",
				"size":     float64(123),
			},
			wantErr:      false,
			wantFiles:    1,
			wantFileName: "file.pdf",
		},
		{
			name: "upload missing size returns clean error (no panic)",
			resource: map[string]interface{}{
				"name":     "broken.pdf",
				"url_type": "upload",
				"url":      "https://opendata.eawag.ch/dataset/d/resource/abcdef12-1c61-4866-81da-9282c37c0c42/download/broken.pdf",
				"size":     nil,
			},
			wantErr:         true,
			wantErrContains: []string{"broken.pdf", pkg, "missing required"},
		},
		{
			name: "upload missing url returns clean error (no panic)",
			resource: map[string]interface{}{
				"name":     "nourl.pdf",
				"url_type": "upload",
				"url":      nil,
				"size":     float64(123),
			},
			wantErr:         true,
			wantErrContains: []string{"nourl.pdf", pkg, "missing required"},
		},
		{
			name: "upload missing name returns clean error (no panic)",
			resource: map[string]interface{}{
				"name":     nil,
				"url_type": "upload",
				"url":      "https://opendata.eawag.ch/dataset/d/resource/abcdef12-1c61-4866-81da-9282c37c0c42/download/x.pdf",
				"size":     float64(123),
			},
			wantErr:         true,
			wantErrContains: []string{pkg, "missing required"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files, _, err := ckanResources(buildPackage(t, pkg, []map[string]interface{}{tt.resource}))

			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got nil")
				}
				for _, sub := range tt.wantErrContains {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err.Error(), sub)
					}
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(files) != tt.wantFiles {
				t.Fatalf("expected %d files, got %d", tt.wantFiles, len(files))
			}
			if tt.wantFileName != "" && files[0].Name != tt.wantFileName {
				t.Errorf("expected file name %q, got %q", tt.wantFileName, files[0].Name)
			}
		})
	}
}

// TestCkanCollectorMissingAttrsNoPanic asserts the CLI's CKAN client and
// collection refuse a section without a required attr, naming it.
func TestCkanCollectorMissingAttrsNoPanic(t *testing.T) {
	tests := []struct {
		name            string
		missing         []string
		wantErrContains string
	}{
		{
			name:            "url missing",
			missing:         []string{"url", "token", "verify", "ckan_storage_path"},
			wantErrContains: "url attribute not found or not a string",
		},
		{
			name:            "token missing",
			missing:         []string{"token", "verify", "ckan_storage_path"},
			wantErrContains: "token attribute not found or not a string",
		},
		{
			name:            "verify missing",
			missing:         []string{"verify", "ckan_storage_path"},
			wantErrContains: "verify attribute not found or not a bool",
		},
	}

	t.Run("ckan_storage_path missing", func(t *testing.T) {
		_, err := CollectCkan(&ckan.Package{}, &config.CKANConfig{Missing: []string{"ckan_storage_path"}}, nil)
		if err == nil || err.Error() != "ckan_storage_path attribute not found or not a string" {
			t.Errorf("err = %v, want the missing ckan_storage_path named", err)
		}
	})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewCkanClient(&config.CKANConfig{URL: "http://example.invalid", Missing: tt.missing})
			if err == nil {
				t.Fatalf("expected an error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantErrContains) {
				t.Errorf("error %q does not contain %q", err.Error(), tt.wantErrContains)
			}
		})
	}
}

// TestCkanCollectorEmptyAttrsRefused: the CLI refuses an empty url and an
// empty ckan_storage_path, as the server does at boot. An empty storage path
// would resolve resource files against the working directory, past the
// containment check.
func TestCkanCollectorEmptyAttrsRefused(t *testing.T) {
	for _, url := range []string{"", "  "} {
		_, err := NewCkanClient(&config.CKANConfig{URL: url, StoragePath: "/srv"})
		if err == nil || err.Error() != "url attribute must be a non-empty string" {
			t.Errorf("url %q: err = %v, want the empty url named", url, err)
		}
	}
	for _, root := range []string{"", "  "} {
		_, err := CollectCkan(&ckan.Package{}, &config.CKANConfig{URL: "http://example.invalid", StoragePath: root}, nil)
		if err == nil || err.Error() != "ckan_storage_path attribute must be a non-empty string" {
			t.Errorf("storage path %q: err = %v, want the empty ckan_storage_path named", root, err)
		}
	}
}

// TestCkanCollectorMissingSectionNoPanic asserts that a config without a
// [collector.CkanCollector] section yields a clean error instead of a nil
// dereference.
func TestCkanCollectorMissingSectionNoPanic(t *testing.T) {
	_, clientErr := NewCkanClient(nil)
	_, collectErr := CollectCkan(&ckan.Package{}, nil, nil)
	for _, err := range []error{clientErr, collectErr} {
		if err == nil || !strings.Contains(err.Error(), "CkanCollector configuration is missing") {
			t.Errorf("err = %v, want the missing configuration named", err)
		}
	}
}

func TestGetLocalResourcePath(t *testing.T) {
	tests := []struct {
		name            string
		resourceURL     string
		ckanStoragePath string
		expectedPath    string
		expectEmptyPath bool
	}{
		{
			name:            "Valid URL and storage path",
			resourceURL:     "https://opendata.eawag.ch/dataset/d4b2fee5-74f4-4513-8cd3-cfb957d84eb1/resource/f46e74be-1c61-4866-81da-9282c37c0c42/download/readme.md",
			ckanStoragePath: "/var/lib/ckan",
			expectedPath:    "/var/lib/ckan/resources/f46/e74/be-1c61-4866-81da-9282c37c0c42",
		},
		{
			name:            "Storage path with trailing slash",
			resourceURL:     "https://opendata.eawag.ch/dataset/d4b2fee5-74f4-4513-8cd3-cfb957d84eb1/resource/f46e74be-1c61-4866-81da-9282c37c0c42/download/readme.md",
			ckanStoragePath: "/var/lib/ckan/",
			expectedPath:    "/var/lib/ckan/resources/f46/e74/be-1c61-4866-81da-9282c37c0c42",
		},
		{
			name:            "Invalid URL",
			resourceURL:     "://invalid-url",
			ckanStoragePath: "/var/lib/ckan",
			expectEmptyPath: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := getLocalResourcePath(tt.resourceURL, tt.ckanStoragePath)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.expectEmptyPath {
				if got != "" {
					t.Errorf("expected empty path, got %v", got)
				}
			} else {
				if got != tt.expectedPath {
					t.Errorf("expected %v, got %v", tt.expectedPath, got)
				}
			}
		})
	}
}

// TestStorageRootRefused: a storage root that cannot confine resource paths -
// the filesystem root, however spelled, or a relative path - is refused both
// when the CLI collects a package and when a resource is resolved, so no
// resource resolves to a path outside a mounted share. An absolute root below
// "/" resolves as before.
func TestStorageRootRefused(t *testing.T) {
	const url = "https://opendata.eawag.ch/dataset/d/resource/abcdef123/download/readme.md"
	for _, tt := range []struct {
		root string
		want string // "" = accepted, resolving to this path
	}{
		{"/", ""},
		{"//", ""},
		{"srv/ckan", ""},
		{"/srv/ckan", "/srv/ckan/resources/abc/def/123"},
		{"/srv/ckan/", "/srv/ckan/resources/abc/def/123"},
	} {
		got, err := getLocalResourcePath(url, tt.root)
		_, collectErr := CollectCkan(&ckan.Package{}, &config.CKANConfig{StoragePath: tt.root}, nil)
		if tt.want == "" {
			if err == nil || !strings.Contains(err.Error(), "absolute path below the filesystem root") {
				t.Errorf("root %q: resolved %q, err %v; want the root refused", tt.root, got, err)
			}
			if collectErr == nil || !strings.Contains(collectErr.Error(), "absolute path below the filesystem root") {
				t.Errorf("root %q: CollectCkan err = %v, want the root refused", tt.root, collectErr)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("root %q: resolved %q, err %v; want %q", tt.root, got, err, tt.want)
		}
		if collectErr != nil {
			t.Errorf("root %q: CollectCkan err = %v, want none", tt.root, collectErr)
		}
	}
}

// TestContainWithinRoot covers the path-containment primitive (spec §5):
// normal paths under the root are accepted; paths that escape via "../" or an
// absolute injection are rejected.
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

// TestGetLocalResourcePathContainment covers the containment guard as wired into
// getLocalResourcePath (spec §5). A normal resource id resolves to a cleaned
// path under the storage root. The escape-rejection path of the guard is proven
// directly in TestContainWithinRoot; here we confirm getLocalResourcePath
// returns the cleaned, contained path (and surfaces an ErrResourceUnreadable
// error if the guard ever trips).
func TestGetLocalResourcePathContainment(t *testing.T) {
	const root = "/srv/ckan/storage"

	url := "https://opendata.eawag.ch/dataset/d/resource/f46e74be-1c61-4866-81da-9282c37c0c42/download/readme.md"
	got, err := getLocalResourcePath(url, root)
	if err != nil {
		if errors.Is(err, ErrResourceUnreadable) {
			t.Fatalf("normal path was wrongly rejected as escaping: %v", err)
		}
		t.Fatalf("unexpected error: %v", err)
	}
	want := filepath.Clean(root + "/resources/f46/e74/be-1c61-4866-81da-9282c37c0c42")
	if got != want {
		t.Errorf("expected %q, got %q", want, got)
	}
	if !strings.HasPrefix(got, filepath.Clean(root+"/resources")+string(os.PathSeparator)) {
		t.Errorf("resolved path %q is not under the storage root", got)
	}
}

// TestResolveLocalResourceUnmappableURL: an upload URL that names no stored
// file (too few path segments, an id too short to shard) is the same fault as
// a missing file - resource_unreadable - not a File.Path holding the URL.
func TestResolveLocalResourceUnmappableURL(t *testing.T) {
	for _, url := range []string{
		"https://opendata.eawag.ch/download/readme.md",
		"https://opendata.eawag.ch/dataset/d/resource/abc/download/readme.md",
	} {
		const resID = "0d3c9a17-5e2b-4f80-9c61-7a4be2d1f003"
		got, err := resolveLocalResource(url, "readme.md", resID, t.TempDir())
		if !errors.Is(err, ErrResourceUnreadable) {
			t.Errorf("%s: got path %q, err %v; want an error wrapping ErrResourceUnreadable", url, got, err)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, "readme.md") || !strings.Contains(msg, resID) || strings.Contains(msg, url) {
			t.Errorf("error %q must name the resource and its id, not its URL", msg)
		}
	}
}

// TestResolveLocalResourceMissingOnDisk covers the missing-on-disk case (spec
// §5): an upload resource whose resolved file does not exist must yield an
// error wrapping ErrResourceUnreadable (so the server maps it to
// resource_unreadable) rather than being silently skipped. A present file
// resolves cleanly.
func TestResolveLocalResourceMissingOnDisk(t *testing.T) {
	root := t.TempDir()

	// Build a resource URL whose sharded id maps under root.
	// id "f46e74be-..." => resources/f46/e74/be-...
	const resID = "f46e74be-1c61-4866-81da-9282c37c0c42"
	url := "https://opendata.eawag.ch/dataset/d/resource/" + resID + "/download/readme.md"

	t.Run("missing file yields resource_unreadable sentinel", func(t *testing.T) {
		got, err := resolveLocalResource(url, "readme.md", resID, root)
		if err == nil {
			t.Fatalf("expected an error for a missing file, got nil (path=%q)", got)
		}
		if !errors.Is(err, ErrResourceUnreadable) {
			t.Errorf("expected error wrapping ErrResourceUnreadable, got %v", err)
		}
		if !strings.Contains(err.Error(), "readme.md") {
			t.Errorf("error %q does not name the resource", err.Error())
		}
	})

	t.Run("present file resolves cleanly", func(t *testing.T) {
		dir := filepath.Join(root, "resources", "f46", "e74")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("failed to create dirs: %v", err)
		}
		fpath := filepath.Join(dir, "be-1c61-4866-81da-9282c37c0c42")
		if err := os.WriteFile(fpath, []byte("hello"), 0o644); err != nil {
			t.Fatalf("failed to write file: %v", err)
		}

		got, err := resolveLocalResource(url, "readme.md", resID, root)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != filepath.Clean(fpath) {
			t.Errorf("expected resolved path %q, got %q", filepath.Clean(fpath), got)
		}
	})
}
