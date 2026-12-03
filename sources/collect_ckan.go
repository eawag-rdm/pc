package sources

import (
	"errors"
	"fmt"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// ErrResourceUnreadable marks an upload resource whose file cannot be located
// or read under ckan_storage_path.
var ErrResourceUnreadable = errors.New("resource file is unreadable")

// MalformedResourceError carries a user-facing message describing a CKAN
// resource that cannot be processed: either it is missing BOTH url_type and
// url, or it is an upload missing required metadata (name/url/size).
type MalformedResourceError struct {
	Msg string
}

func (e *MalformedResourceError) Error() string { return e.Msg }

// resourceDisplayLabel returns a human-readable identifier for a resource,
// preferring its name, then its id, for use in error messages.
func resourceDisplayLabel(res *Resource) string {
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
func packageLabel(pkg *Package) string {
	if name, ok := pkg.Name.Str(); ok && name != "" {
		return name
	}
	if title, ok := pkg.Title.Str(); ok && title != "" {
		return title
	}
	return "<unknown>"
}

// ckanResources returns the package's upload resources as files, each still
// carrying its CKAN download URL as Path, the resource ids in the same order,
// and a note naming each resource that is no upload.
func ckanResources(pkg *Package) ([]model.File, []string, []model.Message, error) {
	files := []model.File{}
	ids := []string{}
	var notes []model.Message
	pkgName := packageLabel(pkg)

	for _, res := range pkg.Resources {
		if res == nil {
			continue
		}

		// A resource missing BOTH url_type and url is malformed: stop collection
		// and tell the user exactly which resource so they can fix it.
		if res.URLType.empty() && res.URL.empty() {
			return nil, nil, nil, &MalformedResourceError{Msg: fmt.Sprintf(
				"The resource '%s' in package '%s' is malformed and can not be processed. "+
					"The url_type is missing. Files should have a URL type 'upload', "+
					"external links should carry a URL, and DataStore resources use 'datastore'. "+
					"Something must have gone wrong creating this resource. Please recreate/reupload it.",
				resourceDisplayLabel(res), pkgName,
			)}
		}

		if urlType, _ := res.URLType.Str(); urlType != "upload" {
			notes = append(notes, model.NewNote(model.Repository{}, model.Resource, model.Cause{Reason: model.ReasonLinkResource, Name: resourceDisplayLabel(res)}))
		} else {
			// An "upload" resource must carry name, url and size.
			name, okName := res.Name.Str()
			resURL, okURL := res.URL.Str()
			size, okSize := res.Size.number()
			if !okName || !okURL || !okSize {
				return nil, nil, nil, &MalformedResourceError{Msg: fmt.Sprintf(
					"The resource '%s' in package '%s' is an upload but is missing required "+
						"metadata (name, url or size) and can not be processed. "+
						"Something must have gone wrong creating this resource. Please recreate/reupload it.",
					resourceDisplayLabel(res), pkgName,
				)}
			}
			// Use NewNamedFile to preserve CKAN resource name as DisplayName
			file := model.NewNamedFile(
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
	return files, ids, notes, nil
}

// localPath translates a CKAN resource download URL into the local
// FileStore path (resources/<id[:3]>/<id[3:6]>/<id[6:]>).
func localPath(resourceURL string, ckanStoragePath string) (string, error) {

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

	rsc1 := resourceID[:3]
	rsc2 := resourceID[3:6]
	rsc3 := resourceID[6:]

	localResourcePath := fmt.Sprintf("%s/%s/%s", rsc1, rsc2, rsc3)

	// CKANConfig.Validate (CollectCKAN) already refuses such a root; checked
	// again here as a second layer: an empty, relative or filesystem root would
	// let resource paths resolve outside any mounted share.
	root := filepath.Clean(ckanStoragePath)
	if !filepath.IsAbs(root) || filepath.Dir(root) == root {
		return "", fmt.Errorf(
			"storage root %q is not an absolute path below the filesystem root: %w",
			ckanStoragePath, ErrResourceUnreadable,
		)
	}
	if !strings.HasSuffix(root, "resources") {
		root = filepath.Join(root, "resources")
	}
	resolved := root + "/" + localResourcePath

	// Path containment: clean the resolved path and verify it stays
	// under the storage root.
	clean, ok := containWithinRoot(root, resolved)
	if !ok {
		return "", fmt.Errorf(
			"Resource path '%s' escapes the configured storage root '%s' and was rejected: %w",
			clean, root, ErrResourceUnreadable,
		)
	}
	return clean, nil
}

// containWithinRoot cleans resolved and reports whether it stays inside root
// (root itself, or a path under root).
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

// resolveLocalResource resolves an upload resource's local path and confirms
// the file exists on disk.
func resolveLocalResource(resourceURL, displayLabel, resourceID, ckanStoragePath string) (string, error) {
	path, err := localPath(resourceURL, ckanStoragePath)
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

// CollectCKAN maps an already-fetched package to its upload files, resolved to
// their local FileStore paths, and notes the resources that are no upload. It
// performs no network IO.
func CollectCKAN(pkg *Package, cc *config.CKANConfig) ([]model.File, []model.Message, error) {
	if err := cc.Validate(); err != nil {
		return nil, nil, err
	}

	files, ids, notes, err := ckanResources(pkg)
	if err != nil {
		return nil, nil, err
	}
	for i, file := range files {
		localPath, err := resolveLocalResource(file.Path, file.Label(), ids[i], cc.StoragePath)
		if err != nil {
			return nil, nil, err
		}
		files[i].Path = localPath
	}
	return files, notes, nil
}
