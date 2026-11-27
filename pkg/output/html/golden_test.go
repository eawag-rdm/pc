package html

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	jsonformatter "github.com/eawag-rdm/pc/pkg/output/json"
)

// The HTML report for the shared fixture: what the template is handed, that
// its script parses, and that it shows each file by its index.

// TestHTMLGolden generates the report for the fixture and pins: the JSON
// document embedded verbatim, the title, the generation stamp's format, and
// a script that looks nothing up by name.
func TestHTMLGolden(t *testing.T) {
	r := fixtureReport()
	want, err := jsonformatter.Render(r)
	if err != nil {
		t.Fatal(err)
	}
	page := generate(t, r)

	const open, end = "const scanData = ", ";\n"
	start := strings.Index(page, open)
	if start < 0 {
		t.Fatal("no scanData in the page")
	}
	embedded := page[start+len(open):]
	stop := strings.Index(embedded, end)
	if stop < 0 {
		t.Fatalf("scanData is not followed by %q", end)
	}
	if embedded = embedded[:stop]; embedded != string(want) {
		t.Errorf("the page does not embed the JSON verbatim:\n%s", embedded)
	}
	for _, want := range []string{
		"<title>Package Checker Scanner Report</title>",
		"<h1>Package Checker Scanner Report</h1>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	stamp := regexp.MustCompile(`Generated on (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)</div>`)
	if !stamp.MatchString(page) {
		t.Error("page lacks the \"Generated on YYYY-MM-DD hh:mm:ss\" stamp")
	}
	// Same-named files (two data.zip > readme.txt) stay apart only while the
	// page selects files by index and never by a name.
	for _, gone := range []string{".subject", ".name ===", "find(s =>", "details_subject_focused", "scanData.scanned"} {
		if strings.Contains(htmlTemplate, gone) {
			t.Errorf("the script still contains %q: a lookup by name or a legacy key", gone)
		}
	}
	if !strings.Contains(htmlTemplate, "files[Number(itemId)]") {
		t.Error("the script no longer selects a file by its index")
	}
}

// script returns the page's inline script, written to a file in dir.
func script(t *testing.T, dir, page string) string {
	t.Helper()
	start := strings.Index(page, "<script>")
	stop := strings.LastIndex(page, "</script>")
	if start < 0 || stop < start {
		t.Fatal("no inline script in the page")
	}
	path := filepath.Join(dir, "page.js")
	if err := os.WriteFile(path, []byte(page[start+len("<script>"):stop]), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func node(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not on PATH")
	}
	return bin
}

// TestHTMLScriptParses runs `node --check` on the page's script.
func TestHTMLScriptParses(t *testing.T) {
	bin := node(t)
	js := script(t, t.TempDir(), generate(t, fixtureReport()))
	if out, err := exec.Command(bin, "--check", js).CombinedOutput(); err != nil {
		t.Fatalf("node --check: %v\n%s", err, out)
	}
}

// domHarness runs the page's script against a minimal DOM stub, then shows
// both data.zip > readme.txt members, every simple section, and prints what
// the page wrote as JSON.
const domHarness = `
const fs = require('fs'), vm = require('vm');
const els = {};
const el = () => ({ textContent: '', innerHTML: '', value: '', dataset: {},
  classList: { add() {}, remove() {}, contains() { return false; } },
  addEventListener() {}, setAttribute() {}, getAttribute() { return 'light'; }, focus() {},
  querySelector() { return null; }, querySelectorAll() { return []; } });
const ready = [];
const document = { body: el(),
  getElementById: id => els[id] || (els[id] = el()),
  querySelector: () => el(), querySelectorAll: () => [],
  addEventListener: (type, fn) => { if (type === 'DOMContentLoaded') ready.push(fn); },
  createElement: () => { let t = ''; return { set textContent(v) { t = String(v); },
    get innerHTML() { return t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); } }; } };
const ctx = vm.createContext({ document, console: { log() {} },
  localStorage: { getItem() { return null; }, setItem() {} } });
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
ready.forEach(fn => fn());
const out = vm.runInContext(` + "`" + `(() => {
  const details = () => document.getElementById('contentDetails').innerHTML;
  const show = label => { showItemDetails('files', String(files.findIndex(f => fileLabel(f) === label))); return details(); };
  const out = { a: show('a/data.zip > readme.txt'), b: show('b/data.zip > readme.txt'),
    nav: document.getElementById('files-content').innerHTML, stats: document.getElementById('statsBar').innerHTML,
    skippedCount: String(document.getElementById('skipped-count').textContent) };
  ['metadata', 'rules', 'pdfs', 'skipped', 'warnings', 'errors'].forEach(s => { showAllDetails(s); out[s] = details(); });
  return out;
})()` + "`" + `, ctx);
process.stdout.write(JSON.stringify(out));
`

// TestHTMLScriptRuns loads the page's script with the fixture into a DOM stub:
// the two same-named members show their own findings, and every section
// renders without throwing.
func TestHTMLScriptRuns(t *testing.T) {
	bin := node(t)
	dir := t.TempDir()
	js := script(t, dir, generate(t, fixtureReport()))
	harness := filepath.Join(dir, "harness.js")
	if err := os.WriteFile(harness, []byte(domHarness), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command(bin, harness, js).Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("harness output: %v\n%s", err, raw)
	}
	for _, c := range []struct{ key, want, not string }{
		{"a", "Found keyword &#39;password&#39; in line 1", "token"},
		{"b", "Found keyword &#39;token&#39; in line 2", "password"},
		{"nav", `data-id="repository"`, "undefined"},
		{"stats", `<span class="stat-number scanned">12</span><span>Files</span>`, "undefined"},
		{"b", "keywords-strict: These words must never appear in a published file.", "undefined"},
		{"rules", "b/data.zip &gt; readme.txt:", "undefined"},
		{"rules", "Use descriptive file names, e.g. 2024_lake_temperature.csv instead of data.csv.", "undefined"},
		{"skipped", "Repository", "undefined"},
		{"skippedCount", "4", "undefined"}, // files_skipped, not the skip notices
		{"pdfs", "a/data.zip &gt; docs/guide.pdf", "undefined"},
		{"errors", "<strong>File:</strong> results.csv", "undefined"},
		{"metadata", "package: pkg-one", "undefined"},
	} {
		if !strings.Contains(got[c.key], c.want) {
			t.Errorf("%s lacks %q:\n%s", c.key, c.want, got[c.key])
		}
		if strings.Contains(got[c.key], c.not) {
			t.Errorf("%s contains %q:\n%s", c.key, c.not, got[c.key])
		}
	}
}
