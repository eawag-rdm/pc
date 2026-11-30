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
// carrying its CKAN download URL as Path.
func ckanResources(pkg *ckan.Package) ([]structs.File, error) {
	files := []structs.File{}
	pkgName := packageLabel(pkg)

	for _, res := range pkg.Resources {
		if res == nil {
			continue
		}

		// A resource missing BOTH url_type and url is malformed: stop collection
		// and tell the user exactly which resource so they can fix it.
		if res.URLType.Empty() && res.URL.Empty() {
			return nil, &MalformedResourceError{Msg: fmt.Sprintf(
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
				return nil, &MalformedResourceError{Msg: fmt.Sprintf(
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
		}
	}
	return files, nil
}

// getLocalResourcePath translates a CKAN resource download URL into the local
// FileStore path under ckanStoragePath, following CKAN's id-sharding layout
// (resources/<id[:3]>/<id[3:6]>/<id[6:]>).
//
// It returns "" with a nil error when the URL is malformed (caller treats this
// as "not resolvable, skip"), preserving the previous best-effort behaviour.
// It returns a non-nil error wrapping ErrResourceUnreadable when the resolved
// path escapes the configured storage root (path containment, spec §5) so the
// caller cannot read a file outside the mounted share.
func getLocalResourcePath(resourceURL string, ckanStoragePath string, logger *output.Logger) (string, error) {

	parsedURL, err := neturl.Parse(resourceURL)
	if err != nil {
		return "", nil
	}
	parts := strings.Split(parsedURL.Path, "/")
	if len(parts) <= 4 {
		logger.Warning("Error: resource URL has invalid format '%s' - are the resources restricted?", resourceURL)
		return "", nil // Return empty string instead of panicking
	}
	resourceID := parts[4]

	// Validate resourceID has at least 6 characters
	if len(resourceID) < 6 {
		logger.Warning("Error: resource ID '%s' is too short (needs at least 6 characters)", resourceID)
		return "", nil // Return empty string instead of panicking
	}

	// Slice out parts: rsc_1, rsc_2, rsc_3
	rsc1 := resourceID[:3]
	rsc2 := resourceID[3:6]
	rsc3 := resourceID[6:]

	localResourcePath := fmt.Sprintf("%s/%s/%s", rsc1, rsc2, rsc3)

	// If ckanStoragePath ends with "/", remove the slash
	ckanStoragePath = strings.TrimSuffix(ckanStoragePath, "/")

	// If ckanStoragePath is not empty, ensure it ends with "resources/"
	if ckanStoragePath != "" {
		if !strings.HasSuffix(ckanStoragePath, "resources") {
			ckanStoragePath += "/resources"
		}
		ckanStoragePath += "/"
	}

	resolved := ckanStoragePath + localResourcePath

	// Path containment (spec §5): when a storage root is configured, clean the
	// resolved path and verify it stays under that root. The resource id is
	// attacker-influenceable (it comes from the CKAN response), so a crafted id
	// containing "../" or an absolute injection must never let us read outside
	// the mounted share.
	if ckanStoragePath != "" {
		clean, ok := containWithinRoot(ckanStoragePath, resolved)
		if !ok {
			//lint:ignore ST1005 user-facing message shown verbatim to the end user
			return "", fmt.Errorf(
				"Resource path '%s' escapes the configured storage root '%s' and was rejected: %w",
				filepath.Clean(resolved), filepath.Clean(ckanStoragePath), ErrResourceUnreadable,
			)
		}
		return clean, nil
	}

	return resolved, nil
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
// file exists on disk. A missing file (spec §5) yields an error wrapping
// ErrResourceUnreadable so the caller can map it to "resource_unreadable"
// instead of silently skipping or panicking.
func resolveLocalResource(resourceURL, displayLabel, ckanStoragePath string, logger *output.Logger) (string, error) {
	path, err := getLocalResourcePath(resourceURL, ckanStoragePath, logger)
	if err != nil {
		return "", err
	}
	// An unresolvable URL (empty path) is left as-is: there is no local file to
	// stat and the previous behaviour kept the original URL in File.Path.
	if path == "" {
		return resourceURL, nil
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
// resolveLocalResource; a failure there carries ErrResourceUnreadable. A
// resource URL it cannot map is reported to logger.
func CollectCkan(pkg *ckan.Package, cc *config.CKANConfig, logger *output.Logger) (Collected, error) {
	if cc == nil {
		return Collected{}, errCkanSectionMissing
	}
	if slices.Contains(cc.Missing, "ckan_storage_path") {
		return Collected{}, fmt.Errorf("ckan_storage_path attribute not found or not a string")
	}
	// Empty, resource paths would resolve against the working directory,
	// past the containment check.
	if strings.TrimSpace(cc.StoragePath) == "" {
		return Collected{}, fmt.Errorf("ckan_storage_path attribute must be a non-empty string")
	}

	files, err := ckanResources(pkg)
	if err != nil {
		return Collected{}, err
	}
	for i, file := range files {
		localPath, err := resolveLocalResource(file.Path, file.GetDisplayName(), cc.StoragePath, logger)
		if err != nil {
			return Collected{}, err
		}
		files[i].Path = localPath
	}
	return Collected{Files: files, Metadata: metadata.CkanMetadata(pkg)}, nil
}
