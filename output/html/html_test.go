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

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/testkit"
)

func TestHTMLPage(t *testing.T) {
	page := generate(t, fixtureReport())
	for _, want := range []string{
		`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:">`,
		"<title>Package Checker Scanner Report</title>",
		"<h1>Package Checker Scanner Report</h1>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if !regexp.MustCompile(`Generated on \d{4}-\d\d-\d\d \d\d:\d\d:\d\d</div>`).MatchString(page) {
		t.Error("page lacks the \"Generated on YYYY-MM-DD hh:mm:ss\" stamp")
	}
	var tabs []string
	for _, m := range regexp.MustCompile(`role="tab" data-s="(\w+)"`).FindAllStringSubmatch(page, -1) {
		tabs = append(tabs, m[1])
	}
	if want := []string{"checks", "rules", "metadata", "pdfs", "warnings", "errors"}; !slices.Equal(tabs, want) {
		t.Errorf("tabs %v, want %v", tabs, want)
	}
	if n := strings.Count(page, `class="sum"`); n != 1 {
		t.Errorf("%d rows of numbers above the list, want 1: the findings per priority", n)
	}
}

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
    focus() {}, scrollIntoView() {}, querySelector(sel) { return e.parts ? e.parts[sel] : null; },
    querySelectorAll(sel) {
      if (sel !== 'li.row') return [];
      const ps = Array.from(e.innerHTML.matchAll(/<li class="row[^"]*">(<button [^>]*data-fold[^>]*><\/button>)?<button type="button" data-p="(\d+)"/g), m => [Number(m[2]), !!m[1]]);
      while (e.rows.length < ps.length) {
        const row = el(), [p, arc] = ps[e.rows.length];
        row.scrollIntoView = () => { scrolled = p; };
        const button = { dataset: { p: String(p) }, focus() { focused = p; }, closest(s) { return s.includes('button[data-p]') ? this : null; } };
        const fold = arc ? Object.assign(el(), { dataset: { fold: String(p) }, closest(s) { return s.includes('button[data-fold]') ? this : null; } }) : null;
        row.parts = { '[data-p]': button, '.fold': fold, '.tgs': el() };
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
  click(p) { byId('rows').listeners.click({ target: rows()[p].parts['[data-p]'] }); },
  fold(p) { byId('rows').listeners.click({ target: rows()[p].parts['.fold'] }); },
  foldAll() { byId('foldAll').listeners.click(); },
  key(p, key, part) { byId('rows').listeners.keydown({ key, target: rows()[p].parts[part || '[data-p]'], preventDefault() {} }); },
  type(text) { byId('q').value = text; byId('q').listeners.input(); },
  mode(m) { byId('filt').listeners.click({ target: picked('[data-mode]', { dataset: { mode: m } }) }); },
  // link clicks a row's name in one of the views below the list; member a member's name or,
  // without p, "Show all" in the evidence panel
  link(p) { byId('panel').listeners.click({ target: picked('.lnk', { dataset: { p: String(p) } }) }); },
  member(p) { byId('insp').listeners.click({ target: picked('.lnk', { dataset: p === undefined ? { all: '1' } : { p: String(p) } }) }); },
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
      insp: byId('insp').innerHTML, cnt: byId('cnt').innerHTML, q: byId('q').value,
      folds: all.filter(r => r.parts['.fold']).map(r => r.parts['.fold'].attrs['aria-expanded'] + ' ' + r.parts['.tgs'].innerHTML),
      foldAll: byId('foldAll').textContent };
  } };

const out = { timers: queue.length, rows: rows().length, overview: byId('insp').innerHTML };
if (cfg.script) out.custom = new Function('api', cfg.script)(api);
api.drain();
const html = out.html = { list: byId('list').innerHTML,
  priorities: byId('pri').innerHTML, tabCounts: byId('n-warnings').textContent + '/' + byId('n-errors').textContent, counts: byId('cnt').innerHTML };
Object.keys(cfg.show || {}).forEach(key => { api.click(api.row(cfg.show[key])); html[key] = byId('insp').innerHTML; });
api.click(rows().length - 1);
html.repository = byId('insp').innerHTML;
['checks', 'rules', 'metadata', 'warnings', 'errors', 'pdfs'].forEach(s => { html[s] = api.tab(s); });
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
	Visible  []int    `json:"visible"`
	Sel      []int    `json:"sel"`
	Focused  int      `json:"focused"`
	Scrolled int      `json:"scrolled"`
	Insp     string   `json:"insp"`
	Cnt      string   `json:"cnt"`
	Q        string   `json:"q"`
	Folds    []string `json:"folds"`
	FoldAll  string   `json:"foldAll"`
}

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
		{"xlsx", `<li class="e"><i>error</i><div><b>IsFreeOfSecrets</b><span>Secrets scan failed: the document could not be read as docx/xlsx.</span>`, "warning</i>"},
		{"repository", "No ReadMe file found in the package.", ""},
		{"repository", "Secrets scan skipped for 1 file: the scanner took longer", ""},
		// Members sit under their archive, each row named by its position.
		{"list", `<li class="row arc"><button type="button" class="fold" data-fold="0" title="3 members of a/data.zip" aria-label="3 members of a/data.zip"></button><button type="button" data-p="0" title="a/data.zip">`, ""},
		{"list", `<li class="row mem"><button type="button" data-p="7" title="readme.txt"><span class="pth">readme.txt</span><span class="tgs"><span class="tg f p0" title="Most urgent: Must fix">1 finding</span></span>`, ""},
		{"list", `<span class="tg w">warning</span>`, ""},
		{"list", `<li class="row repo">`, ""},
		{"a", `<b>IsFreeOfKeywords</b><em class="pr p1">Should fix</em><span>`, ""},
		{"b", `<b>IsFreeOfKeywords</b><em class="pr p0">Must fix</em><span>`, ""},
		{"metadata", `<b>MetadataField</b><em class="pr p0">Must fix</em>`, ""},
		{"rules", `<code>IsValidName</code><em class="pr p2">Recommended to fix</em></span>`, ""},
		{"tabCounts", "5/4", ""}, // the notes listed, the package's warning among them
		{"checks", `data-kind="check" data-n="0"`, ""},
		{"checks", `<b>IsFreeOfKeywords</b><span class="tg f p0" title="Most urgent: Must fix">7 findings</span>`, ""},
		{"checks", `<b>IsValidName</b><span class="tg f p2" title="Most urgent: Recommended to fix">4 findings</span>`, ""},
		{"rules", `<em class="pr p2">Recommended to fix</em></span><span class="tg f p2">`, ""},
		{"byCheck", "No ReadMe file found in the package.", ""},
		{"rules", "Use descriptive file names, e.g. 2024_lake_temperature.csv instead of data.csv.", ""},
		{"byRule", "b/data.zip &gt; readme.txt</button>", ""},
		{"checks", `<b>MetadataField</b><span class="tg f p0" title="Most urgent: Must fix">2 findings</span>`, ""},
		{"byCheck", `<b>resource: results.csv</b><em class="pr p1">Should fix</em>`, ""},
		{"byRule", `<b>package: pkg-one</b><span class="rl">MetadataField</span>`, ""},
		{"warnings", ">Repository</button>", ""},
		{"errors", `<li class="e"><i>error</i><div><button type="button" class="lnk" data-p="3">`, "warning</i>"},
		{"warnings", "A warning means", ""},
		{"errors", "An error means", ""},
		{"guide", `<li class="w"><i>warning</i><div><b>IsFreeOfKeywords</b><span>Content scan incomplete: page 4 has`, ""},
		{"guide", "archive member · 0 findings · 1 warning<", ""},
		{"list", `<span class="tg e">error</span>`, ""},
		{"zipA", `<li class="w"><i>warning</i><div><span>Member-name checks skipped: the zip&#39;s file list`, ""},
		{"warnings", "Member-name checks skipped: the zip&#39;s file list", `<span class="rl"></span>`},
		{"pdfs", "a/data.zip &gt; docs/guide.pdf", ""},
		{"metadata", "package: pkg-one", ""},
	} {
		if !strings.Contains(got.HTML[c.key], c.want) {
			t.Errorf("%s lacks %q:\n%s", c.key, c.want, got.HTML[c.key])
		}
		if c.not != "" && strings.Contains(got.HTML[c.key], c.not) {
			t.Errorf("%s contains %q:\n%s", c.key, c.not, got.HTML[c.key])
		}
	}
	// Complete at load: every row drawn, the overview shown, no timer left.
	if got.Timers != 0 || got.Rows != len(fixtureRows) {
		t.Errorf("at load: %d timers pending, %d rows; want 0 and %d", got.Timers, got.Rows, len(fixtureRows))
	}
	for _, want := range []string{"<h3>Overview</h3>", "12 findings in 8 files, 1 finding for the package, 3 files with warnings, 1 warning for the package, 3 files with errors."} {
		if !strings.Contains(got.Overview, want) {
			t.Errorf("the panel at load lacks %q:\n%s", want, got.Overview)
		}
	}
	if want := `<li class="p0"><b>4</b><span>Must fix</span></li><li class="p1"><b>7</b><span>Should fix</span></li><li class="p2"><b>4</b><span>Recommended to fix</span></li>`; got.HTML["priorities"] != want {
		t.Errorf("the numbers above the list are\n%s\nwant\n%s", got.HTML["priorities"], want)
	}
	if want := `rows <b>15</b> · <span class="cf">findings <b>13</b></span> · <span class="cw">warnings <b>5</b></span> · <span class="ce">errors <b>4</b></span>`; got.HTML["counts"] != want {
		t.Errorf("the list's counts are\n%s\nwant\n%s", got.HTML["counts"], want)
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

func TestHTMLScriptManyFiles(t *testing.T) {
	const files = 3000
	got := runPage(t, manyFiles(files), nil, `
		return { capped: api.open('check', 0, false), all: api.open('check', 0, true) };`)
	if want := files + 2; got.Rows != want { // the archive's own row and the repository
		t.Errorf("%d rows in the list at load, want %d", got.Rows, want)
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
	if !strings.Contains(got.HTML["list"], `Repository</span><span class="tgs"><span class="tg op">0 findings</span>`) {
		t.Errorf("the package's empty row in a run with findings is not shown with 0 findings:\n%s", got.HTML["list"][len(got.HTML["list"])-300:])
	}
}

func TestHTMLScriptCleanRun(t *testing.T) {
	got := runPage(t, &report.Report{}, nil, "")
	if !strings.Contains(got.HTML["list"], `<span class="tg ok">clean</span>`) || !strings.Contains(got.HTML["repository"], "No warnings or errors.") {
		t.Errorf("a run without findings, warnings or errors is not called clean:\n%s\n%s", got.HTML["list"], got.HTML["repository"])
	}
	got = runPage(t, &report.Report{Files: []report.Subject{{Name: "x.csv", Path: "x.csv", Errors: []report.Note{{Reason: "failed"}}}}}, nil, "")
	if strings.Contains(got.HTML["list"], "clean") || strings.Contains(got.HTML["repository"], "clean") {
		t.Errorf("a run with an error is called clean:\n%s\n%s", got.HTML["list"], got.HTML["repository"])
	}
}

func TestHTMLScriptEscapes(t *testing.T) {
	// The name ends in a right-to-left override and an isolate: shown raw, the
	// characters after them would be displayed in another order.
	const evil = `x</script><b>bold</b><img src=x onerror=alert(1)>"q'` + "\u202Egpj.exe\u2066\u200F"
	finding := report.Finding{Check: evil, Message: evil, Rules: []string{evil}}
	r := &report.Report{
		Summary:    report.Summary{Files: 2, FilesWithWarnings: 1, FilesWithErrors: 1},
		Files:      []report.Subject{{Name: evil, Path: evil, Archive: evil, Findings: []report.Finding{finding}, Warnings: []report.Note{{Check: evil, Reason: evil}}, Errors: []report.Note{{Check: evil, Reason: evil}}}},
		Repository: report.Block{Findings: []report.Finding{finding}},
		Metadata:   []report.Entity{{Kind: evil, Name: evil, Findings: []report.Finding{finding}}},
		Checks:     []report.Count{{Check: evil, Findings: 2}},
		Rules:      []report.RuleCount{{Rule: evil, Check: evil, Findings: 2, Message: evil}},
		PDFFiles:   []report.Ref{{Name: evil, Path: evil, Archive: evil}},
	}
	if n := strings.Count(generate(t, r), "</script>"); n != 1 {
		t.Errorf("the page has %d </script>, want 1: a name ends the script early", n)
	}
	got := runPage(t, r, map[string]string{"file": evil + " > " + evil}, "")
	const safe = `x&lt;/script&gt;&lt;b&gt;bold&lt;/b&gt;&lt;img src=x onerror=alert(1)&gt;&quot;q&#39;` + "\u27E8U+202E\u27E9gpj.exe\u27E8U+2066\u27E9\u27E8U+200F\u27E9"
	for _, key := range []string{"file", "list", "repository", "checks", "byCheck", "rules", "byRule", "metadata", "warnings", "errors", "pdfs"} {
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
	if !strings.Contains(got.HTML["list"], `aria-label="1 member of `+safe+`"`) {
		t.Errorf("the fold button does not name the archive:\n%s", got.HTML["list"])
	}
	if !strings.Contains(got.HTML["list"], `<span class="tg w">warning</span><span class="tg e">error</span>`) {
		t.Errorf("the row with a warning and an error lacks one of the tags:\n%s", got.HTML["list"])
	}
}

var fixtureRows = []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}

func TestHTMLScriptFilter(t *testing.T) {
	got := states(t, runPage(t, fixtureReport(), nil, `
		const out = {};
		api.click(8); api.mode('e'); out.errors = api.state();
		api.key(3, 'ArrowDown'); out.down = api.state();
		api.key(8, 'ArrowUp'); out.up = api.state();
		api.click(8); api.member(); out.all = api.state();
		api.click(4); api.mode('w'); out.dropped = api.state();
		api.type('zip'); api.link(6); out.linked = api.state(); api.drain(); out.later = api.state();
		return out;`))
	if s := got["errors"]; !slices.Equal(s.Visible, []int{0, 3, 8, 13}) || !slices.Equal(s.Sel, []int{8}) ||
		!strings.Contains(s.Insp, "file could not be read") || strings.Contains(s.Insp, "<i>finding</i>") ||
		!strings.Contains(s.Insp, `Showing only errors. This file also has 1 finding. <button type="button" class="lnk" data-all="1">Show all</button>`) ||
		s.Cnt != `rows <b>4</b> of 15 · <span class="ce">errors <b>4</b></span> · findings and warnings hidden` {
		t.Errorf("Errors on row 8: rows %v, selected %v, count %q, panel:\n%s", s.Visible, s.Sel, s.Cnt, s.Insp)
	}
	if s := got["down"]; !slices.Equal(s.Sel, []int{8}) || s.Focused != 8 || s.Scrolled != 8 {
		t.Errorf("ArrowDown from row 3: selected %v, focus on %d, scrolled to %d", s.Sel, s.Focused, s.Scrolled)
	}
	if s := got["up"]; !slices.Equal(s.Sel, []int{3}) || s.Focused != 3 {
		t.Errorf("ArrowUp from row 8: selected %v, focus on %d; want row 3", s.Sel, s.Focused)
	}
	if s := got["all"]; !strings.Contains(s.Insp, "<i>finding</i>") || strings.Contains(s.Insp, "Showing only") {
		t.Errorf("Show all still filters the panel:\n%s", s.Insp)
	}
	if s := got["dropped"]; len(s.Sel) != 0 || !strings.Contains(s.Insp, "<h3>Overview</h3><p class=\"kind\">Showing only warnings</p><p>5 warnings: 3 files with warnings, 1 warning for the package.") {
		t.Errorf("Warnings drop row 4: selected %v, panel:\n%s", s.Sel, s.Insp)
	}
	if s := got["linked"]; !slices.Equal(s.Sel, []int{6}) || s.Q != "" || !strings.Contains(s.Insp, "config/.env") || !slices.Equal(s.Visible, []int{0, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}) {
		t.Errorf("a row's name in a view: rows %v, selected %v, filter box %q, panel:\n%s", s.Visible, s.Sel, s.Q, s.Insp)
	}
	if s := got["later"]; !slices.Equal(s.Visible, got["linked"].Visible) { // the filter that was being typed is dropped too
		t.Errorf("after the typing pause rows %v are shown, want %v", s.Visible, got["linked"].Visible)
	}
}

func TestHTMLScriptFold(t *testing.T) {
	got := states(t, runPage(t, fixtureReport(), nil, `
		const out = { start: api.state() };
		api.fold(5); out.unfolded = api.state();
		api.click(6); api.fold(5); out.refolded = api.state();
		api.key(5, 'ArrowDown', '.fold'); out.down = api.state();
		api.foldAll(); out.all = api.state();
		api.foldAll(); api.type('SECRET.txt'); out.typed = api.state(); api.drain(); out.found = api.state();
		api.click(3); api.type(''); api.drain(); out.ended = api.state();
		api.type('guide'); api.drain(); api.click(0); out.members = api.state();
		api.fold(0); out.closed = api.state();
		return out;`))
	folded := []int{0, 4, 5, 8, 9, 10, 11, 12, 13, 14}
	for _, c := range []struct {
		state, foldAll string
		visible, sel   []int
		folds          []string
	}{
		{"start", "Unfold all", folded, nil, []string{
			`false <span class="tg f p1" title="Most urgent: Should fix">2 findings</span><span class="tg w">warning</span><span class="tg e">error</span>`,
			`false <span class="tg f p0" title="Most urgent: Must fix">3 findings</span>`}},
		{"unfolded", "Unfold all", []int{0, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}, nil, []string{
			`false <span class="tg f p1" title="Most urgent: Should fix">2 findings</span><span class="tg w">warning</span><span class="tg e">error</span>`,
			`true <span class="tg f p2" title="Most urgent: Recommended to fix">1 finding</span>`}},
		{"refolded", "Unfold all", folded, []int{5}, nil},
		{"down", "Unfold all", folded, []int{8}, nil},
		{"all", "Fold all", fixtureRows, []int{8}, nil},
		{"typed", "Unfold all", folded, []int{8}, nil}, // the filter waits for the typing to pause
		{"found", "Unfold all", []int{0, 3}, nil, nil},
		{"ended", "Unfold all", []int{0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 14}, []int{3}, nil},
		{"members", "Unfold all", []int{0, 1}, []int{0}, nil},
		{"closed", "Unfold all", []int{0}, []int{0}, nil},
	} {
		s := got[c.state]
		if !slices.Equal(s.Visible, c.visible) || !slices.Equal(s.Sel, c.sel) || s.FoldAll != c.foldAll || (c.folds != nil && !slices.Equal(s.Folds, c.folds)) {
			t.Errorf("%s: rows %v, selected %v, button %q, archives %q; want %v, %v, %q, %q", c.state, s.Visible, s.Sel, s.FoldAll, s.Folds, c.visible, c.sel, c.foldAll, c.folds)
		}
	}
	if s := got["down"]; s.Focused != 8 {
		t.Errorf("ArrowDown on the fold button of row 5 moves the focus to row %d, want 8", s.Focused)
	}
	if s := got["members"]; !strings.Contains(s.Insp, `Members with findings, warnings or errors (1 of 3)</p><ul class="mems"><li><button type="button" class="lnk" data-p="1">docs/guide.pdf</button><span class="tgs"><span class="tg w">warning</span></span></li></ul>`) {
		t.Errorf("the archive's details do not list only the member the search keeps:\n%s", s.Insp)
	}
}

func TestHTMLScriptPriority(t *testing.T) {
	finding := func(p model.Priority, message string) report.Finding {
		return report.Finding{Check: "IsFreeOfKeywords", Priority: p, Message: message}
	}
	r := &report.Report{Files: []report.Subject{{Name: "x.csv", Path: "x.csv",
		Findings: []report.Finding{finding(model.PriorityRecommended, "later"), finding(model.PriorityMust, "first")}}}}
	got := runPage(t, r, map[string]string{"file": "x.csv"}, "")
	if !strings.Contains(got.HTML["list"], `<span class="tg f p0" title="Most urgent: Must fix">2 findings</span>`) {
		t.Errorf("the row's tag is not in the colour of its most urgent finding:\n%s", got.HTML["list"])
	}
	if first, later := strings.Index(got.HTML["file"], "first"), strings.Index(got.HTML["file"], "later"); first < 0 || later < first {
		t.Errorf("the panel does not list the most urgent finding first:\n%s", got.HTML["file"])
	}
}

func generate(t *testing.T, r *report.Report) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "new", "report.html") // Write creates the folder
	if err := Write(r, path); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("Failed to read generated HTML file: %v", err)
	}
	return string(raw)
}

func fixtureReport() *report.Report {
	f := testkit.Build()
	return report.Build(f.Messages, f.Files, f.PDFs, f.Rules, time.Time{})
}
