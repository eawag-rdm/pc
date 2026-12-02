package html

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	jsonformatter "github.com/eawag-rdm/pc/output/json"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/outputtest"
	"github.com/eawag-rdm/pc/testkit"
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
	// A row carries its position and nothing else; a file is shown by its index.
	for _, want := range []string{`data-p="' + p + '"`, "select(Number(button.dataset.p))", "select(Number(link.dataset.p))"} {
		if !strings.Contains(htmlTemplate, want) {
			t.Errorf("the script lacks %q: rows are no longer selected by position", want)
		}
	}
}

// pageScript returns the page's inline script, written to a file in dir.
func pageScript(t *testing.T, dir, page string) string {
	t.Helper()
	start := strings.Index(page, "<script>")
	stop := strings.LastIndex(page, "</script>")
	if start < 0 || stop < start {
		t.Fatal("no inline script in the page")
	}
	path := filepath.Join(dir, "page.js")
	testkit.WriteFile(t, path, []byte(page[start+len("<script>"):stop]))
	return path
}

func node(t *testing.T) string {
	t.Helper()
	return testkit.Tool(t, "node")
}

// domHarness runs the page's script against a minimal DOM stub and prints what the page wrote
// as JSON. Elements are made on demand by id; listeners are recorded, so clicks, typing and keys
// go through the page's own handlers. Timers are queued and run in order after the load report.
const domHarness = `
const fs = require('fs'), vm = require('vm');
const cfg = JSON.parse(process.argv[3]);
let focused = -1, scrolled = -1, at = 0;
const els = {}, queue = [];
function el() {
  const classes = new Set();
  const e = { textContent: '', innerHTML: '', value: '', hidden: false, dataset: {}, rows: [], listeners: {}, attrs: {},
    classList: {
      add(c) { classes.add(c); },
      remove(c) { classes.delete(c); },
      toggle(c, on) { if (on === undefined) on = !classes.has(c); if (on) this.add(c); else classes.delete(c); return on; },
      contains(c) { return classes.has(c); } },
    addEventListener(type, fn) { e.listeners[type] = fn; },
    setAttribute(name, value) { e.attrs[name] = String(value); }, removeAttribute(name) { delete e.attrs[name]; },
    focus() {}, scrollIntoView() {}, querySelector() { return null; },
    querySelectorAll(sel) {
      if (sel !== 'li.row') return [];
      const ps = Array.from(e.innerHTML.matchAll(/<li class="row[^"]*"><button type="button" data-p="(\d+)"/g), m => Number(m[1]));
      while (e.rows.length < ps.length) {
        const row = el(), p = ps[e.rows.length];
        row.scrollIntoView = () => { scrolled = p; };
        row.firstElementChild = { dataset: { p: String(p) }, focus() { focused = p; }, closest() { return this; } };
        e.rows.push(row);
      }
      return e.rows;
    } };
  return e;
}
const byId = id => els[id] || (els[id] = el());
const document = { documentElement: el(), body: el(), getElementById: byId,
  querySelector: () => null, querySelectorAll: () => [], addEventListener() {},
  createElement: () => { let t = ''; return { set textContent(v) { t = String(v); },
    get innerHTML() { return t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); } }; } };
const ctx = vm.createContext({ document, console: { log() {} },
  setTimeout: fn => queue.push(fn),
  clearTimeout: id => { if (id) queue[id - 1] = null; },
  localStorage: { getItem() { return null; }, setItem() {} } });
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);

const page = expr => vm.runInContext(expr, ctx);
const rows = () => byId('list').querySelectorAll('li.row');
const picked = (sel, hit) => ({ closest: s => (s === sel ? hit : null) });
const api = {
  // step runs the next n timers that are still due; drain runs all of them
  step(n) { for (; n > 0 && at < queue.length; at++) if (queue[at]) { queue[at](); n--; } },
  drain() { api.step(1e6); },
  click(p) { byId('rows').listeners.click({ target: rows()[p].firstElementChild }); },
  key(p, key) { byId('rows').listeners.keydown({ key, target: rows()[p].firstElementChild, preventDefault() {} }); },
  type(text) { byId('q').value = text; byId('q').listeners.input(); },
  mode(m) { byId('filt').listeners.click({ target: picked('[data-mode]', { dataset: { mode: m } }) }); },
  // link clicks a row's name in one of the views below the list
  link(p) { byId('panel').listeners.click({ target: picked('.lnk', { dataset: { p: String(p) } }) }); },
  tab(s) { byId('tabs').listeners.click({ target: picked('[role=tab]', { dataset: { s } }) }); return byId('panel').innerHTML; },
  // open opens the list of check or rule n the way its details element does; all presses its "Show all"
  open(kind, n, all) {
    const box = { dataset: {}, innerHTML: '' };
    const dataset = { kind, n: String(n) };
    byId('panel').listeners.toggle({ target: { open: true, dataset, querySelector: () => box } });
    if (all && box.innerHTML.includes('class="more"')) {
      byId('panel').listeners.click({ target: picked('.more', { dataset, closest: () => box }) });
    }
    return box.innerHTML;
  },
  row: label => { ctx.wanted = label; return page('entries.findIndex((e, p) => fullLabel(p) === wanted)'); },
  state() {
    const all = rows(), nums = keep => all.map((r, p) => (keep(r) ? p : -1)).filter(p => p >= 0);
    return { visible: nums(r => !r.hidden), sel: nums(r => r.classList.contains('sel')), focused, scrolled,
      insp: byId('insp').innerHTML, shown: byId('shown').textContent, q: byId('q').value };
  } };

const out = { timers: queue.length, rows: rows().length, overview: byId('insp').innerHTML };
if (cfg.script) out.custom = new Function('api', cfg.script)(api);
api.drain();
const html = out.html = { list: byId('list').innerHTML,
  stats: byId('sum').innerHTML, priorities: byId('pri').innerHTML, skippedCount: String(byId('n-skipped').textContent),
  counts: [byId('cTot'), byId('cFind'), byId('cSkip'), byId('cPart')].map(e => e.textContent).join('/') };
Object.keys(cfg.show || {}).forEach(key => { api.click(api.row(cfg.show[key])); html[key] = byId('insp').innerHTML; });
api.click(rows().length - 1);
html.repository = byId('insp').innerHTML;
['checks', 'rules', 'metadata', 'skipped', 'incomplete', 'pdfs', 'warnings', 'errors'].forEach(s => { html[s] = api.tab(s); });
html.byCheck = page('checks').map((c, n) => api.open('check', n, false)).join('');
html.byRule = page('rules').map((r, n) => api.open('rule', n, true)).join('');
process.stdout.write(JSON.stringify(out));
`

// pageRun is what domHarness reports.
type pageRun struct {
	Timers   int               `json:"timers"`   // timers the page left pending at load
	Rows     int               `json:"rows"`     // rows in the list at load
	Overview string            `json:"overview"` // the evidence panel at load
	HTML     map[string]string `json:"html"`
	Custom   json.RawMessage   `json:"custom"` // what the test's own script returned
}

// rowState is the harness's api.state(): the rows not hidden, the rows marked
// selected, the row whose button has the focus, the row last scrolled into
// view, and what the panel and the filter show.
type rowState struct {
	Visible  []int  `json:"visible"`
	Sel      []int  `json:"sel"`
	Focused  int    `json:"focused"`
	Scrolled int    `json:"scrolled"`
	Insp     string `json:"insp"`
	Shown    string `json:"shown"`
	Q        string `json:"q"`
}

// states decodes the object of states a test's script returned.
func states(t *testing.T, got pageRun) map[string]rowState {
	t.Helper()
	var out map[string]rowState
	if err := json.Unmarshal(got.Custom, &out); err != nil {
		t.Fatalf("script result: %v\n%s", err, got.Custom)
	}
	return out
}

// runPage loads r's page into the DOM stub. show maps a key of the result's
// HTML to the label of a row to click; script, when not empty, is run right
// after load.
func runPage(t *testing.T, r *report.Report, show map[string]string, script string) pageRun {
	t.Helper()
	bin := node(t)
	dir := t.TempDir()
	js := pageScript(t, dir, generate(t, r))
	harness := filepath.Join(dir, "harness.js")
	testkit.WriteFile(t, harness, []byte(domHarness))
	cfg, err := json.Marshal(map[string]any{"show": show, "script": script})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command(bin, harness, js, string(cfg)).Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Fatalf("node: %v\n%s", err, exit.Stderr)
		}
		t.Fatalf("node: %v", err)
	}
	var got pageRun
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("harness output: %v\n%s", err, raw)
	}
	return got
}

// TestHTMLScriptRuns loads the page's script with the fixture into a DOM stub:
// the two same-named members show their own findings, and every view renders
// without throwing and without an "undefined".
func TestHTMLScriptRuns(t *testing.T) {
	got := runPage(t, fixtureReport(), map[string]string{
		"a": "a/data.zip > readme.txt", "b": "b/data.zip > readme.txt", "xlsx": "tables/big.xlsx", "zipA": "a/data.zip", "guide": "a/data.zip > docs/guide.pdf",
	}, "")
	for key, text := range got.HTML {
		if text == "" || strings.Contains(text, "undefined") || strings.Contains(text, "NaN") {
			t.Errorf("%s is empty or holds an undefined value:\n%s", key, text)
		}
	}
	for _, c := range []struct{ key, want, not string }{
		{"a", "Found keyword &#39;password&#39; in line 1", "token"},
		{"b", "Found keyword &#39;token&#39; in line 2", "password"},
		{"b", "<b>IsFreeOfKeywords</b>", ""},
		{"b", "Rules: keywords, keywords-strict", ""},
		{"b", "keywords-strict: These words must never appear in a published file.", ""},
		{"b", "<dt>Archive</dt><dd>b/data.zip</dd>", ""},
		{"xlsx", `<li class="sk"><i>skipped</i><div><b>IsFreeOfSecrets</b><span>Secrets scan skipped: the document could not be read as docx/xlsx.</span>`, "finding</i>"},
		{"repository", "No ReadMe file found in the package.", ""},
		{"repository", "Secrets scan skipped for 1 file", ""},
		// Members sit under their archive, each row named by its position.
		{"list", `<li class="row"><button type="button" data-p="0" title="a/data.zip">`, ""},
		{"list", `<li class="row mem"><button type="button" data-p="7" title="readme.txt"><span class="pth">readme.txt</span><span class="tgs"><span class="tg f">1 finding</span></span>`, ""},
		{"list", `<span class="tg sk">skipped</span>`, ""},
		{"list", `<li class="row repo">`, ""},
		{"stats", `<li class=""><b>12</b><span>Files</span></li>`, ""},
		{"stats", `<li class="s"><b>4</b><span>Skipped files</span></li>`, ""},
		// The findings per priority, the levels coloured by position.
		{"priorities", `<li class="p0"><b>5</b><span>Must fix</span></li><li class="p1"><b>6</b><span>Should fix</span></li><li class="p2"><b>4</b><span>Recommended to fix</span></li>`, ""},
		{"a", `<b>IsFreeOfKeywords</b><em class="pr p1">Should fix</em><span>`, ""},
		{"b", `<b>IsFreeOfKeywords</b><em class="pr p0">Must fix</em><span>`, ""},
		{"metadata", `<b>Required</b><em class="pr p0">Must fix</em>`, ""},
		{"rules", `<code>IsValidName</code><em class="pr p2">Recommended to fix</em></span>`, ""},
		{"skippedCount", "4", ""}, // files_skipped, not the skip notices
		{"checks", `data-kind="check" data-n="0"`, ""},
		{"byCheck", "No ReadMe file found in the package.", ""},
		{"rules", "Use descriptive file names, e.g. 2024_lake_temperature.csv instead of data.csv.", ""},
		{"byRule", "b/data.zip &gt; readme.txt</button>", ""},
		{"skipped", ">Repository</button>", ""},
		{"skipped", "member could not be read", ""},
		{"guide", `<li class="sk"><i>in part</i><div><b>IsFreeOfKeywords</b><span>Content scan incomplete: the PDF text`, ""},
		{"guide", "archive member · 0 findings · 0 skips · scanned in part", ""},
		{"list", `<span class="tg sk">in part</span>`, ""},
		{"incomplete", ">a/data.zip &gt; docs/guide.pdf</button>", ""},
		{"zipA", `<li class="sk"><i>skipped</i><div><span>Member-name checks skipped: the zip&#39;s file list`, ""},
		{"skipped", "Member-name checks skipped: the zip&#39;s file list", `<span class="rl"></span>`},
		{"pdfs", "a/data.zip &gt; docs/guide.pdf", ""},
		{"errors", "<b>File: results.csv</b>", ""},
		{"errors", "Secrets scan could not start the scanner", ""},
		{"warnings", "CKAN answered slowly", ""},
		{"metadata", "package: pkg-one", ""},
	} {
		if !strings.Contains(got.HTML[c.key], c.want) {
			t.Errorf("%s lacks %q:\n%s", c.key, c.want, got.HTML[c.key])
		}
		if c.not != "" && strings.Contains(got.HTML[c.key], c.not) {
			t.Errorf("%s contains %q:\n%s", c.key, c.not, got.HTML[c.key])
		}
	}
}

// manyFiles is a report of n files with one finding each: two thirds at the
// top level, the rest members of an archive that is itself not listed.
func manyFiles(n int) *report.Report {
	r := &report.Report{Summary: report.Summary{Files: n}}
	for i := range n {
		s := report.Subject{
			Name:     fmt.Sprintf("file_%04d.txt", i),
			Path:     fmt.Sprintf("data/file_%04d.txt", i),
			Findings: []report.Finding{{Check: "IsFreeOfKeywords", Message: "Found keyword 'x'", Rules: []string{"keywords"}}},
		}
		if i >= n*2/3 {
			s.Archive = "z.zip"
		}
		r.Files = append(r.Files, s)
	}
	r.Checks = []report.Count{{Check: "IsFreeOfKeywords", Findings: n}}
	r.Rules = []report.RuleCount{{Rule: "keywords", Check: "IsFreeOfKeywords", Findings: n}}
	return r
}

// TestHTMLScriptCompleteAtLoad: the page is in its final state when its script
// has run. Every row is in the list, the panel shows the overview, and no
// timer is pending: nothing is animated, replayed or filled in later.
func TestHTMLScriptCompleteAtLoad(t *testing.T) {
	got := runPage(t, fixtureReport(), nil, "")
	if got.Timers != 0 {
		t.Errorf("the page left %d timers pending at load, want none", got.Timers)
	}
	if got.Rows != len(fixtureRows) {
		t.Errorf("%d rows in the list at load, want %d", got.Rows, len(fixtureRows))
	}
	for _, want := range []string{"<h3>Overview</h3>", "12 findings in 8 files, 1 finding for the package, 4 files skipped, 1 file scanned in part.", "2 errors and 3 warnings"} {
		if !strings.Contains(got.Overview, want) {
			t.Errorf("the panel at load lacks %q:\n%s", want, got.Overview)
		}
	}
	if got.HTML["counts"] != "15/13/7/1" { // rows, findings, skip and part notes of the rows
		t.Errorf("the list's counts are %s, want 15/13/7/1", got.HTML["counts"])
	}
}

// TestHTMLScriptManyFiles: a report with 3,000 files draws every row at load,
// still without a timer; a view's list draws its first 200 entries (the
// script's CAP) and all of them on request.
func TestHTMLScriptManyFiles(t *testing.T) {
	const files = 3000
	got := runPage(t, manyFiles(files), nil, `
		return { capped: api.open('check', 0, false), all: api.open('check', 0, true) };`)
	if got.Timers != 0 {
		t.Errorf("the page left %d timers pending at load, want none", got.Timers)
	}
	if want := files + 2; got.Rows != want { // the archive's own row and the repository
		t.Errorf("%d rows in the list at load, want %d", got.Rows, want)
	}
	if want := fmt.Sprintf("%d/%d/0/0", files+2, files); got.HTML["counts"] != want {
		t.Errorf("the list's counts are %s, want %s", got.HTML["counts"], want)
	}
	var lists map[string]string
	if err := json.Unmarshal(got.Custom, &lists); err != nil {
		t.Fatalf("script result: %v\n%s", err, got.Custom)
	}
	if n := strings.Count(lists["capped"], `<li class="f">`); n != 200 || !strings.Contains(lists["capped"], ">Show all 3000</button>") {
		t.Errorf("the check's list draws %d findings at first, want 200 and a \"Show all 3000\" button", n)
	}
	if n := strings.Count(lists["all"], `<li class="f">`); n != files || strings.Contains(lists["all"], "Show all") {
		t.Errorf("the check's full list draws %d findings, want %d and no button", n, files)
	}
}

// TestHTMLScriptEscapes: text that looks like markup reaches no view as markup.
func TestHTMLScriptEscapes(t *testing.T) {
	// The name ends in a right-to-left override and an isolate: shown raw, the
	// characters after them would be displayed in another order.
	const evil = `x</script><b>bold</b><img src=x onerror=alert(1)>"q'` + "\u202Egpj.exe\u2066\u200F"
	finding := report.Finding{Check: evil, Message: evil, Rules: []string{evil}}
	r := &report.Report{
		Summary:    report.Summary{Files: 2, FilesSkipped: 1},
		Files:      []report.Subject{{Name: evil, Path: evil, Archive: evil, Findings: []report.Finding{finding}, Skipped: []report.Note{{Check: evil, Reason: evil}}, Incomplete: []report.Note{{Check: evil, Reason: evil}}}},
		Repository: report.Block{Findings: []report.Finding{finding}},
		Metadata:   []report.Entity{{Kind: evil, Name: evil, Findings: []report.Finding{finding}}},
		Checks:     []report.Count{{Check: evil, Findings: 2}},
		Rules:      []report.RuleCount{{Rule: evil, Check: evil, Findings: 2, Message: evil}},
		PDFFiles:   []report.Ref{{Name: evil, Path: evil, Archive: evil}},
		Errors:     []report.Notice{{Message: evil, Timestamp: evil, Name: evil, Path: evil}},
		Warnings:   []report.Notice{{Message: evil, Timestamp: evil, Name: evil}},
	}
	got := runPage(t, r, map[string]string{"file": evil + " > " + evil}, "")
	const safe = `x&lt;/script&gt;&lt;b&gt;bold&lt;/b&gt;&lt;img src=x onerror=alert(1)&gt;&quot;q&#39;` + "\u27E8U+202E\u27E9gpj.exe\u27E8U+2066\u27E9\u27E8U+200F\u27E9"
	for _, key := range []string{"file", "list", "repository", "checks", "byCheck", "rules", "byRule", "metadata", "skipped", "incomplete", "pdfs", "warnings", "errors"} {
		text := got.HTML[key]
		if !strings.Contains(text, safe) {
			t.Errorf("%s does not show the escaped text:\n%s", key, text)
		}
		for _, raw := range []string{"</script>", "<b>bold", "<img", `"q'`, `q'`, "\u202E", "\u2066", "\u200F"} {
			if strings.Contains(text, raw) {
				t.Errorf("%s contains the raw %q:\n%s", key, raw, text)
			}
		}
	}
}

// TestHTMLPolicy: the page forbids itself every load and every script or
// style that is not its own inline one.
func TestHTMLPolicy(t *testing.T) {
	const policy = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:">`
	if page := generate(t, fixtureReport()); !strings.Contains(page, policy) {
		t.Errorf("page lacks %s", policy)
	}
}

// The fixture's rows by position, for the tests below:
var fixtureRows = []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}

// TestHTMLScriptFilter types into the filter box and presses the mode buttons: the right rows are
// hidden, the arrow keys step over hidden rows, and a selected row shows its evidence.
func TestHTMLScriptFilter(t *testing.T) {
	got := states(t, runPage(t, fixtureReport(), nil, `
		const out = {};
		api.click(7); out.clicked = api.state();
		api.type('SECRET.txt'); out.typed = api.state(); api.drain(); out.term = api.state();
		api.type(''); api.drain(); out.cleared = api.state();
		api.mode('f'); out.findings = api.state();
		api.mode('s'); out.skipped = api.state();
		api.key(3, 'ArrowDown'); out.down = api.state();
		api.key(8, 'ArrowUp'); out.up = api.state();
		api.mode('i'); out.part = api.state();
		api.type('zip'); api.link(6); out.linked = api.state(); api.drain(); out.later = api.state();
		return out;`))
	for _, c := range []struct {
		state   string
		visible []int
		shown   string
	}{
		{"typed", fixtureRows, ""}, // the filter waits for the typing to pause
		{"term", []int{0, 3}, "2 of 15 rows"},
		{"cleared", fixtureRows, ""},
		{"findings", []int{0, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14}, "12 of 15 rows"},
		{"skipped", []int{0, 3, 8, 10, 13, 14}, "6 of 15 rows"},
		{"part", []int{0, 1}, "2 of 15 rows"}, // its member 1 keeps the archive 0
		{"linked", fixtureRows, ""},
		{"later", fixtureRows, ""}, // the filter that was being typed is dropped too
	} {
		s := got[c.state]
		if !slices.Equal(s.Visible, c.visible) || s.Shown != c.shown {
			t.Errorf("%s: rows %v shown, count %q; want %v, %q", c.state, s.Visible, s.Shown, c.visible, c.shown)
		}
	}
	if s := got["clicked"]; !slices.Equal(s.Sel, []int{7}) || s.Scrolled != 7 || !strings.Contains(s.Insp, "<h3>b/data.zip &gt; readme.txt</h3>") || !strings.Contains(s.Insp, "Found keyword &#39;token&#39; in line 2") {
		t.Errorf("click on row 7: selected %v, scrolled to %d, panel:\n%s", s.Sel, s.Scrolled, s.Insp)
	}
	// In the Skipped mode rows 4 to 7 are hidden: down from 3 lands on 8.
	if s := got["down"]; !slices.Equal(s.Sel, []int{8}) || s.Focused != 8 || s.Scrolled != 8 || !strings.Contains(s.Insp, "file could not be read") {
		t.Errorf("ArrowDown from row 3: selected %v, focus on %d, scrolled to %d, panel:\n%s", s.Sel, s.Focused, s.Scrolled, s.Insp)
	}
	if s := got["up"]; !slices.Equal(s.Sel, []int{3}) || s.Focused != 3 {
		t.Errorf("ArrowUp from row 8: selected %v, focus on %d; want row 3", s.Sel, s.Focused)
	}
	if s := got["linked"]; !slices.Equal(s.Sel, []int{6}) || s.Q != "" || !strings.Contains(s.Insp, "config/.env") {
		t.Errorf("a row's name in a view: selected %v, filter box %q, panel:\n%s", s.Sel, s.Q, s.Insp)
	}
}

// generate writes the page for r into a temporary file and returns it.
func generate(t *testing.T, r *report.Report) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.html")
	if err := New().GenerateReport(r, path); err != nil {
		t.Fatalf("GenerateReport failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("Failed to read generated HTML file: %v", err)
	}
	return string(raw)
}

func fixtureReport() *report.Report {
	f := outputtest.Build()
	return report.Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, time.Time{})
}

func TestGenerateReport_EmptyData(t *testing.T) {
	htmlContent := generate(t, report.Build(nil, nil, nil, nil, nil, time.Time{}))

	if !strings.Contains(htmlContent, "Package Checker Scanner Report") {
		t.Error("Generated HTML with empty data is missing title")
	}
	// Empty lists are written as [], so the script never meets null.
	if !strings.Contains(htmlContent, `"files": []`) {
		t.Error("Generated HTML with empty data does not embed an empty files list")
	}
}

func TestGenerateReport_InvalidOutputPath(t *testing.T) {
	// /dev/null is a device, not a directory, so /dev/null/anything will always fail
	if err := New().GenerateReport(&report.Report{}, "/dev/null/report.html"); err == nil {
		t.Error("Expected error for invalid output path, but got none")
	}
}

func TestGenerateReport_DirectoryCreation(t *testing.T) {
	// Create nested directory path that doesn't exist yet
	outputPath := filepath.Join(t.TempDir(), "reports", "2023", "test_report.html")

	if err := New().GenerateReport(&report.Report{}, outputPath); err != nil {
		t.Fatalf("GenerateReport failed to create nested directories: %v", err)
	}
	if _, err := os.Stat(outputPath); os.IsNotExist(err) {
		t.Fatal("HTML report file was not created in nested directory")
	}
}

// Pins the report template's script text only; TestHTMLScriptRuns executes
// it against a DOM stub.
func TestTemplateScript_NoInlineHandlerOrSelectorConcat(t *testing.T) {
	// No inline handler whose value is concatenated with a JS expression.
	if m := regexp.MustCompile(`\bon[a-z]+="[^"]*'\s*\+`).FindString(htmlTemplate); m != "" {
		t.Errorf("inline event handler interpolates a value: %q", m)
	}
	// No attribute selector concatenated from a data value.
	if m := regexp.MustCompile(`\[data-[a-z-]+="'\s*\+`).FindString(htmlTemplate); m != "" {
		t.Errorf("selector is built by concatenating a data value: %q", m)
	}

	// escapeHtml must escape both quote characters (attribute breakout).
	start := strings.Index(htmlTemplate, "function escapeHtml(")
	if start < 0 {
		t.Fatal("function escapeHtml( not found in htmlTemplate")
	}
	end := strings.Index(htmlTemplate[start:], "\n}")
	if end < 0 {
		t.Fatal("end of escapeHtml body not found in htmlTemplate")
	}
	body := htmlTemplate[start : start+end]
	for _, call := range []string{`.replace(/"/g, '&quot;')`, `.replace(/'/g, '&#39;')`} {
		if !strings.Contains(body, call) {
			t.Errorf("escapeHtml body lacks %s", call)
		}
	}
}
