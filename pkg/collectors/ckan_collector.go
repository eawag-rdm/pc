package collectors

import (
	"errors"
	"fmt"
	neturl "net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/eawag-rdm/pc/internal/ckan"
	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/metadata"
	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// ErrResourceUnreadable is a sentinel carried (via errors.Is) when a
// url_type=="upload" resource's file cannot be located/read under the
// configured ckan_storage_path: either it escaped the storage root, or it is
// missing on disk. The server maps this to the "resource_unreadable" error
// code (spec §3); the CLI surfaces it as a plain collector error.
var ErrResourceUnreadable = errors.New("resource file is unreadable")

// MalformedResourceError carries a user-facing message describing a CKAN
// resource that cannot be processed: either it is missing BOTH url_type and url,
// or it is an upload missing required metadata (name/url/size). The message is
// authored for the end user and is safe to surface verbatim - it names only the
// resource and the package, never a token, URL or internal path. The server
// maps it to the "malformed_resource" error code (422) and shows Msg directly;
// the CLI surfaces it as a plain collector error.
type MalformedResourceError struct {
	Msg string
}

func (e *MalformedResourceError) Error() string { return e.Msg }

// resourceDisplayLabel returns a human-readable identifier for a resource,
// preferring its name, then its id, for use in error messages.
func resourceDisplayLabel(res *ckan.Resource) string {
	if name, ok := res.Name.Str(); ok && name != "" {
		return name
	}
	if id, ok := res.ID.Str(); ok && id != "" {
		return id
	}
	return "<unknown>"
}

// packageLabel returns a human-readable identifier for the package, preferring
// its name (the slug the user requested), then its title.
func packageLabel(pkg *ckan.Package) string {
	if name, ok := pkg.Name.Str(); ok && name != "" {
		return name
	}
	if title, ok := pkg.Title.Str(); ok && title != "" {
		return title
	}
	return "<unknown>"
}

// ckanResources returns the package's upload resources as files, each still
// carrying its CKAN download URL as Path, and the resource ids in the same
// order.
func ckanResources(pkg *ckan.Package) ([]structs.File, []string, error) {
	files := []structs.File{}
	ids := []string{}
	pkgName := packageLabel(pkg)

	for _, res := range pkg.Resources {
		if res == nil {
			continue
		}

		// A resource missing BOTH url_type and url is malformed: stop collection
		// and tell the user exactly which resource so they can fix it.
		if res.URLType.Empty() && res.URL.Empty() {
			return nil, nil, &MalformedResourceError{Msg: fmt.Sprintf(
				"The resource '%s' in package '%s' is malformed and can not be processed. "+
					"The url_type is missing. Files should have a URL type 'upload', "+
					"external links should carry a URL, and DataStore resources use 'datastore'. "+
					"Something must have gone wrong creating this resource. Please recreate/reupload it.",
				resourceDisplayLabel(res), pkgName,
			)}
		}

		if urlType, _ := res.URLType.Str(); urlType == "upload" {
			// An "upload" resource must carry name, url and size.
			name, okName := res.Name.Str()
			resURL, okURL := res.URL.Str()
			size, okSize := res.Size.Num()
			if !okName || !okURL || !okSize {
				return nil, nil, &MalformedResourceError{Msg: fmt.Sprintf(
					"The resource '%s' in package '%s' is an upload but is missing required "+
						"metadata (name, url or size) and can not be processed. "+
						"Something must have gone wrong creating this resource. Please recreate/reupload it.",
					resourceDisplayLabel(res), pkgName,
				)}
			}
			// Use ToFileWithDisplay to preserve CKAN resource name as DisplayName
			file := structs.ToFileWithDisplay(
				resURL, // path (will be converted to local path later)
				name,   // name
				name,   // displayName (CKAN resource name)
				int64(size),
				"",
				"", // archiveName (not in archive)
			)
			files = append(files, file)
			id, _ := res.ID.Str()
			if id == "" {
				id = "<unknown>"
			}
			ids = append(ids, id)
		}
	}
	return files, ids, nil
}

// getLocalResourcePath translates a CKAN resource download URL into the local
// FileStore path under ckanStoragePath, following CKAN's id-sharding layout
// (resources/<id[:3]>/<id[3:6]>/<id[6:]>).
//
// It returns "" with a nil error when the URL names no stored upload (the
// caller refuses it as unreadable).
// It returns a non-nil error wrapping ErrResourceUnreadable when the resolved
// path escapes the configured storage root (path containment, spec §5) so the
// caller cannot read a file outside the mounted share, and a configuration
// error for a storage root checkStorageRoot refuses.
func getLocalResourcePath(resourceURL string, ckanStoragePath string) (string, error) {

	parsedURL, err := neturl.Parse(resourceURL)
	if err != nil {
		return "", nil
	}
	parts := strings.Split(parsedURL.Path, "/")
	if len(parts) <= 4 {
		return "", nil
	}
	resourceID := parts[4]

	// Sharding needs at least 6 characters.
	if len(resourceID) < 6 {
		return "", nil
	}

	// Slice out parts: rsc_1, rsc_2, rsc_3
	rsc1 := resourceID[:3]
	rsc2 := resourceID[3:6]
	rsc3 := resourceID[6:]

	localResourcePath := fmt.Sprintf("%s/%s/%s", rsc1, rsc2, rsc3)

	// Checked here as well as in CollectCkan: an empty, relative or filesystem
	// root would let resource paths resolve outside any mounted share.
	if err := checkStorageRoot(ckanStoragePath); err != nil {
		return "", err
	}
	root := filepath.Clean(ckanStoragePath)
	if !strings.HasSuffix(root, "resources") {
		root = filepath.Join(root, "resources")
	}
	resolved := root + "/" + localResourcePath

	// Path containment (spec §5): clean the resolved path and verify it stays
	// under the storage root. The resource id is attacker-influenceable (it
	// comes from the CKAN response), so a crafted id containing "../" or an
	// absolute injection must never let us read outside the mounted share.
	clean, ok := containWithinRoot(root, resolved)
	if !ok {
		//lint:ignore ST1005 user-facing message shown verbatim to the end user
		return "", fmt.Errorf(
			"Resource path '%s' escapes the configured storage root '%s' and was rejected: %w",
			clean, root, ErrResourceUnreadable,
		)
	}
	return clean, nil
}

// checkStorageRoot refuses a ckan_storage_path that cannot confine resource
// paths: an empty or relative one resolves against the working directory, and
// the filesystem root contains every path.
func checkStorageRoot(storagePath string) error {
	if strings.TrimSpace(storagePath) == "" {
		return fmt.Errorf("ckan_storage_path attribute must be a non-empty string")
	}
	root := filepath.Clean(storagePath)
	if !filepath.IsAbs(root) || filepath.Dir(root) == root {
		return fmt.Errorf("ckan_storage_path attribute must be an absolute path below the filesystem root, got %q", storagePath)
	}
	return nil
}

// containWithinRoot cleans resolved and reports whether it stays inside root
// (root itself, or a path under root). It returns the cleaned path so callers
// use the normalized form. The root is resolved/cleaned once here so a resolved
// path that escapes via "../" or absolute injection is rejected.
func containWithinRoot(root, resolved string) (string, bool) {
	cleanRoot := filepath.Clean(root)
	clean := filepath.Clean(resolved)
	if clean == cleanRoot {
		return clean, true
	}
	if strings.HasPrefix(clean, cleanRoot+string(os.PathSeparator)) {
		return clean, true
	}
	return clean, false
}

// resolveLocalResource resolves an upload resource's local path and confirms the
// file exists on disk. A URL that names no stored file and a missing file (spec
// §5) both yield an error wrapping ErrResourceUnreadable so the caller can map
// it to "resource_unreadable" instead of silently skipping or panicking.
func resolveLocalResource(resourceURL, displayLabel, resourceID, ckanStoragePath string) (string, error) {
	path, err := getLocalResourcePath(resourceURL, ckanStoragePath)
	if err != nil {
		return "", err
	}
	if path == "" {
		//lint:ignore ST1005 user-facing message shown verbatim to the end user
		return "", fmt.Errorf(
			"The file for resource '%s' (id '%s') could not be located in storage: its URL names no stored upload: %w",
			displayLabel, resourceID, ErrResourceUnreadable,
		)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			//lint:ignore ST1005 user-facing message shown verbatim to the end user
			return "", fmt.Errorf(
				"The file for resource '%s' is missing from storage and can not be read: %w",
				displayLabel, ErrResourceUnreadable,
			)
		}
		// Other stat errors (e.g. permission) are equally "unreadable".
		//lint:ignore ST1005 user-facing message shown verbatim to the end user
		return "", fmt.Errorf(
			"The file for resource '%s' could not be read from storage (%v): %w",
			displayLabel, statErr, ErrResourceUnreadable,
		)
	}
	return path, nil
}

var errCkanSectionMissing = errors.New("CkanCollector configuration is missing: add a [collector.CkanCollector] section")

// NewCkanClient returns the CKAN client for the [collector.CkanCollector]
// settings, refusing a section without url, token or verify, or with an empty
// url. The server
// refuses an incomplete section at boot (validateCkanCollector), but the CLI
// path never runs boot validation, so the check has to live here too.
func NewCkanClient(cc *config.CKANConfig) (*ckan.Client, error) {
	if cc == nil {
		return nil, errCkanSectionMissing
	}
	for _, k := range cc.Missing {
		switch k {
		case "url", "token":
			return nil, fmt.Errorf("%s attribute not found or not a string", k)
		case "verify":
			return nil, fmt.Errorf("verify attribute not found or not a bool")
		}
	}
	if strings.TrimSpace(cc.URL) == "" {
		return nil, fmt.Errorf("url attribute must be a non-empty string")
	}
	return ckan.New(cc.URL, cc.Verify), nil
}

// Collected is a fetched CKAN package ready for the checks.
type Collected struct {
	Files    []structs.File     // upload resources, resolved to their FileStore paths
	Metadata *metadata.Metadata // the package's metadata checks
}

// CollectCkan maps an already-fetched package to its upload files, resolved to
// their local FileStore paths, and to its metadata. It performs no network IO.
// Path containment and the missing-on-disk check (spec §5) live in
// resolveLocalResource; a failure there, a resource URL it cannot map
// included, carries ErrResourceUnreadable. The logger parameter is unused:
// nothing here is only logged any more.
func CollectCkan(pkg *ckan.Package, cc *config.CKANConfig, _ *output.Logger) (Collected, error) {
	if cc == nil {
		return Collected{}, errCkanSectionMissing
	}
	if slices.Contains(cc.Missing, "ckan_storage_path") {
		return Collected{}, fmt.Errorf("ckan_storage_path attribute not found or not a string")
	}
	// Refused up front, even for a package without uploads.
	if err := checkStorageRoot(cc.StoragePath); err != nil {
		return Collected{}, err
	}

	files, ids, err := ckanResources(pkg)
	if err != nil {
		return Collected{}, err
	}
	for i, file := range files {
		localPath, err := resolveLocalResource(file.Path, file.GetDisplayName(), ids[i], cc.StoragePath)
		if err != nil {
			return Collected{}, err
		}
		files[i].Path = localPath
	}
	return Collected{Files: files, Metadata: metadata.CkanMetadata(pkg)}, nil
}
