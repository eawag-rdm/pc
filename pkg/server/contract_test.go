package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/eawag-rdm/pc/internal/outputtest"
	"github.com/eawag-rdm/pc/pkg/checks"
	"github.com/eawag-rdm/pc/pkg/metadata"
	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// The server's response body: the report document, compact. Rewrite the
// golden with `go test ./pkg/server -run TestServerBodyGolden -update`.
//
// The fixture's files are not the package's (its file list is report.pdf
// alone), so its archive members name their archive by display name: the
// report's fallback for an archive it was not handed. No real run has that.

// serverNotes name the known flaws where the server golden shows them.
var serverNotes = []outputtest.Note{
	{After: `"files": [`, Contains: `"name": "results.csv"`,
		Text: "two CKAN resources named results.csv have the same name and path; only their order (by FileStore path) tells them apart (plan-output-json.md, open point 1)."},
}

// contractResourceID is the id of the contract package's one resource.
const contractResourceID = "abcdef0123456789"

// contractCKAN serves one package whose only upload resource is a file named
// report.pdf in a temp FileStore, and a search index that vouches for it. The
// package has no metadata fields set, so its metadata findings are the
// server's own.
func contractCKAN(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	storage := t.TempDir()
	const resourceID = contractResourceID
	dir := filepath.Join(storage, "resources", resourceID[:3], resourceID[3:6])
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, resourceID[6:]), []byte("%PDF-1.4\n%%EOF\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const mm = "2026-11-26T10:00:00.000000"
	url := fmt.Sprintf("https://ckan.example.org/dataset/x/resource/%s/download/report.pdf", resourceID)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if isPackageSearch(r) {
			io.WriteString(w, `{"success":true,"result":{"count":1,"results":[{"id":"golden-pkg","metadata_modified":"`+mm+`"}]}}`)
			return
		}
		io.WriteString(w, fmt.Sprintf(`{"success":true,"result":{"name":"golden-pkg","metadata_modified":"%s","resources":[`+
			`{"url_type":"upload","url":%q,"name":"report.pdf","size":15}]}}`, mm, url))
	}))
	t.Cleanup(srv.Close)
	return srv, storage
}

// fixturePlan hands the fixture's file and repository messages to the engine:
// one repository entry per check name, since the engine stamps each message
// with its entry's name. The first entry also emits the fixture's diagnostics
// through the buffered GlobalLogger, the way pkg/readers and pkg/checks do.
// Metadata messages are left out: the server makes its own from the package.
func fixturePlan(f outputtest.Fixture) *checks.Plan {
	var order []string
	byCheck := map[string][]structs.Message{}
	for _, m := range f.Messages {
		if _, isMeta := m.Source.(*metadata.Entity); isMeta {
			continue
		}
		if _, seen := byCheck[m.TestName]; !seen {
			order = append(order, m.TestName)
		}
		byCheck[m.TestName] = append(byCheck[m.TestName], m)
	}
	var entries []checks.PlanEntry
	for i, name := range order {
		emitDiags := i == 0
		msgs := byCheck[name]
		def := &checks.CheckDef{
			Name:   name,
			Scopes: checks.ScopesOf(checks.ScopeRepository),
			RunRepository: func(context.Context, structs.Repository, *checks.Batch, []*checks.BoundRule) []structs.Message {
				if emitDiags {
					for _, d := range f.Diagnostics {
						// The global logger's per-file diagnostics are all
						// warnings; the response does not show the level.
						switch {
						case d.File != nil:
							output.GlobalLogger.FileWarningOf(*d.File, "%s", d.Message)
						case d.Level == structs.DiagError:
							output.GlobalLogger.Error("%s", d.Message)
						case d.Level == structs.DiagWarning:
							output.GlobalLogger.Warning("%s", d.Message)
						default:
							output.GlobalLogger.Info("%s", d.Message)
						}
					}
				}
				return append([]structs.Message(nil), msgs...)
			},
		}
		entries = append(entries, checks.PlanEntry{Def: def, Batch: &checks.Batch{}, Rules: []*checks.BoundRule{{Rule: name}}})
	}
	return checks.NewPlan(map[checks.Scope][]checks.PlanEntry{checks.ScopeRepository: entries})
}

// contractHandler serves the fixture from the CKAN FileStore at storage.
// cacheable clears its one Transient skip, which would otherwise keep the
// result out of the cache.
func contractHandler(t *testing.T, cacheable bool) (h *Handler, storage string) {
	t.Helper()
	f := outputtest.Build()
	if cacheable {
		for i := range f.Messages {
			f.Messages[i].Transient = false
		}
	}
	output.GlobalLogger.SetJSONMode(true)
	output.GlobalLogger.ClearMessages()
	t.Cleanup(output.GlobalLogger.ClearMessages)
	ckan, storage := contractCKAN(t)
	cfg := ckanPCConfig(ckan.URL)
	cfg.Collectors["CkanCollector"].Attrs["ckan_storage_path"] = storage
	return NewHandler(cfg, Config{}, discardLogger(), fixturePlan(f)), storage
}

// fixturePaths is every File.Path the fixture hands the server: its files,
// PDFs, message sources and diagnostic files.
func fixturePaths(f outputtest.Fixture) []string {
	var paths []string
	add := func(file structs.File) { paths = append(paths, file.Path) }
	for _, file := range f.Files {
		add(file)
	}
	for _, file := range f.PDFs {
		add(file)
	}
	for _, m := range f.Messages {
		if file, ok := m.Source.(structs.File); ok {
			add(file)
		}
	}
	for _, d := range f.Diagnostics {
		if d.File != nil {
			add(*d.File)
		}
	}
	return paths
}

// TestServerBodyGolden pins the response body for the fixture, in its own
// order, the timestamp masked. No path is absolute, errors and warnings are
// empty, and each file a diagnostic named got one Readability skip.
func TestServerBodyGolden(t *testing.T) {
	handler, storage := contractHandler(t, false)
	rr := analyzeWithToken(handler, "golden-pkg", "tok")
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d, body %s", rr.Code, rr.Body.String())
	}
	// Anywhere in the body, texts included: no input path, no FileStore
	// path, no resource id.
	leaks := append(fixturePaths(outputtest.Build()), storage, contractResourceID, "/scan/", "/store/", `"path":"/`, `"archive":"/`)
	for _, leak := range leaks {
		if bytes.Contains(rr.Body.Bytes(), []byte(leak)) {
			t.Errorf("%q reached the response: %s", leak, rr.Body.String())
		}
	}
	ordered, err := outputtest.OrderedJSON(rr.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	outputtest.Golden(t, "testdata/body.golden", string(ordered), serverNotes)
}

// TestServerCacheHitByteIdentical pins that a cache hit serves the very bytes
// of the analysis that stored them: same request id, so the bodies must be
// equal byte for byte, timestamp and array order included.
func TestServerCacheHitByteIdentical(t *testing.T) {
	handler, _ := contractHandler(t, true)
	cache, err := newResultCache(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	handler.cache = cache

	first := analyzeWithToken(handler, "golden-pkg", "tok")
	second := analyzeWithToken(handler, "golden-pkg", "tok")
	if first.Code != http.StatusOK || second.Code != http.StatusOK {
		t.Fatalf("status %d then %d", first.Code, second.Code)
	}
	if got := second.Header().Get("X-PC-Cache"); got != "hit" {
		t.Fatalf("second X-PC-Cache = %q, want hit", got)
	}
	if !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Errorf("cache hit body differs from the stored analysis:\nfirst:  %s\nsecond: %s", first.Body.String(), second.Body.String())
	}
}
