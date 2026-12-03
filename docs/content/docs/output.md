---
title: "Output format"
weight: 60
lede: "One scan gives one result. The CLI shows it as a terminal view, as plain text, as JSON or as an HTML report. The server returns the JSON."
---

## The parts of a result

All four outputs show the same data:

- **Findings.** What the checks report. A finding belongs to a file, to an archive member or to the package as a whole. It names its check, the rules that produced it and its priority.
- **Skips.** What was not checked, with the reason. A skipped file is not clean.
- **Scanned in part.** What was checked only in part, with what was not done. Such a file is not clean either.
- **Counts.** Per check, per rule and per priority.
- **Rule messages.** The `message` texts from `pc.toml`.
- **Metadata findings.** For CKAN packages only.
- **Warnings and errors** of the scan itself, for example a file that could not be opened.

The examples on this page are the real output for the [demo package](../getting-started/#try-it-on-the-demo-package). You can open the generated files: [result.json](../../demo/result.json), [plain.txt](../../demo/plain.txt), [report.html](../../demo/report.html).

## JSON

`pc -json` prints one JSON document to stdout. The server returns the same document for `POST /api/v1/analyze`, in compact form and with one more key, `request_id`.

| Key | Type | Content |
|---|---|---|
| `timestamp` | string | When the result was built. RFC 3339, UTC. |
| `summary` | object | Seven counts and the findings per priority. See [summary](#summary). |
| `files` | list | One entry for each file and archive member that has a finding, a skip or a part scan. See [files](#files). |
| `repository` | object | Findings, skips and part scans of the checks that look at the whole package. |
| `metadata` | list | CKAN only: metadata findings per package and resource. |
| `checks` | list | Number of findings per check. |
| `rules` | list | Number of findings per rule, and the rule's priority and message. |
| `pdf_files` | list | The PDF files of the package. |
| `errors` | list | Errors of the scan itself. |
| `warnings` | list | Warnings of the scan itself, and [warnings about rules](../rules/#warnings-about-rules). |

Every list is written as `[]` when it is empty, never as `null`. Keys marked *optional* below are left out when they have no value.

### summary

{{< demo file="result.json" start="\"summary\": {" until="  }," dedent="2" lang="json" title="pc -json: summary" >}}

| Key | Meaning |
|---|---|
| `files` | Number of collected files. Folders and archive members are not counted. |
| `files_with_findings` | Number of top-level files with at least one finding. A finding in an archive member counts for the archive. |
| `file_findings` | Number of findings in files, folders and archive members. |
| `repository_findings` | Number of findings for the package as a whole. |
| `metadata_findings` | Number of metadata findings. |
| `files_skipped` | Number of top-level files with at least one skip. A skipped archive member counts for the archive. |
| `files_incomplete` | Number of top-level files with at least one part scan, counted as `files_skipped`. |
| `by_priority` | Number of findings per priority: one entry `{"priority", "findings"}` for each level, most urgent first, also when it is 0. The numbers add up to all findings. |

The package has problems when `file_findings`, `repository_findings` or `metadata_findings` is above 0.

### files

Each entry is one file or one archive member. Files without findings, skips and part scans are not listed.

{{< demo file="result.json" start="\"name\": \"report final (2).pdf\"" before="1" until="    }," dedent="4" lang="json" title="pc -json: a file with a finding and two skips" >}}

{{< demo file="result.json" start="\"name\": \"cast 02 copy.csv\"" before="1" until="    }," dedent="4" lang="json" title="pc -json: an archive member" >}}

| Key | Meaning |
|---|---|
| `name` | The file name without folders. |
| `path` | For a local file: the path relative to the scanned folder. For a CKAN resource: the resource name. For an archive member: the path inside the archive. |
| `archive` | *Optional.* Only for archive members: the `path` of the archive. |
| `findings` | List of findings. |
| `skipped` | List of notes on what was not checked. |
| `incomplete` | List of notes on what was checked only in part. |

A **finding** has these keys:

| Key | Meaning |
|---|---|
| `check` | The check, for example `HasOnlyASCII`. |
| `rules` | *Optional.* The names of the rules that produced the finding. Left out when the finding comes from a built-in `default:` rule. Metadata findings have no `rules`. |
| `priority` | How urgent the finding is: `must`, `should` or `recommended`. See [priority](#priority). |
| `message` | The text of the finding, as the check wrote it. |

A **note** in `skipped` or `incomplete` has these keys:

| Key | Meaning |
|---|---|
| `type` | `Skipped` or `Incomplete`, then what: `ContentScan`, `SecretsScan`, `NameChecks`, `ContentAndNameChecks`, `TOCCheck`, `AllChecks` or `SomeChecks`. `SkippedCheck` is a check that stopped on an internal error. `SkippedFolderContents` is a folder pc did not enter because of `maxFolderDepth`. `SkippedResource` is a CKAN resource that is not an uploaded file, usually a link. |
| `check` | *Optional.* The check that could not finish. Left out when pc itself or a limit stopped the work, for example the package total of an archive type. |
| `reason` | The full sentence: what, why and, for a part scan, what was not done. |

No `name`, `path` or `archive` is ever an absolute path.

### repository

The findings and notes that belong to the package as a whole, in the same form as for a file:

{{< demo file="result.json" start="\"repository\": {" until="  }," dedent="2" lang="json" title="pc -json: repository" >}}

`IsFreeOfSecrets` runs on the whole package too, but its findings are listed under the file that contains the secret.

### metadata

Only for CKAN packages. Each entry has `kind` (`"package"` or `"resource"`), `name` and `findings`. For a local folder the list is empty.

### checks and rules

`checks` counts the findings per check, over files, archive members and the package. Metadata findings are not counted in it. `rules` counts the findings per rule.

{{< demo file="result.json" start="  \"rules\": [" until="    }," lang="json" title="pc -json: start of rules" >}}

| Key | Meaning |
|---|---|
| `rule` | The rule's name from `pc.toml`. |
| `check` | The check the rule runs. |
| `priority` | The rule's `priority` from `pc.toml`; `should` when the rule sets none. |
| `findings` | Number of findings that name this rule. |
| `message` | *Optional.* The rule's `message` from `pc.toml`. |

- Only checks and rules with at least one finding are listed.
- The built-in `default:` rules are never listed.
- A finding that names two rules counts for both. So the numbers in `rules` can add up to more than the total. The numbers in `checks` add up to `file_findings` plus `repository_findings`. For a CKAN package that is less than all findings, because `metadata_findings` comes on top.

### priority

Each finding has one of three priorities, most urgent first:

| Value | Shown as |
|---|---|
| `must` | Must fix |
| `should` | Should fix |
| `recommended` | Recommended to fix |

- A finding has the `priority` of its rule. A finding that names several rules has the most urgent of their priorities.
- A finding of a built-in `default:` rule, and of a rule without `priority`, is `should`.
- Metadata findings are always `must`.
- Skips and part scans have no priority.

The priority does not change the order of any list.

### pdf_files

One entry per PDF file in the package, with `name`, `path` and, for a PDF inside an archive, `archive`.

### errors and warnings

Notices about the scan itself. Each has `message` and `timestamp`. A notice about one file also has `name`, `path` and, if it applies, `archive`.

In a response of the server both lists are always empty. The server writes these notices to its log instead.

### Order

Files, findings, checks and rules keep a fixed order, so two results can be compared on their findings:

- `files`: by path, without regard to case. The members of an archive follow directly after the archive.
- `findings`: by check, then in the order the check reported them.
- `checks` and `rules`: by name.
- `errors` and `warnings`: in the order they happened; the warnings about the rules come last, after the scan. Each notice has its own `timestamp`. This order can differ between two runs with the same input, so compare these lists as a set.

### When the scan fails

If pc cannot produce a result, it prints a small JSON object with `error` and `timestamp` and exits with status 1. See [exit codes](../cli/#exit-codes). The error format of the server is different; see [Errors](../server/#errors).

## Plain text

`pc -plain` prints a text summary to stdout. It is meant for reading and for pasting into an e-mail. Do not parse it in a program; use `-json` for that.

{{< demo file="plain.txt" title="pc -config demo.toml -location demo-package -plain" >}}

The blocks, from top to bottom:

1. **Header.** The location and the number of files.
2. **Findings per file.** Each finding starts with its priority in square brackets, e.g. `[Must fix]`. Archive members are written as `archive > member`. Several findings of one check in one file are grouped.
3. **Repository Issues.** Findings for the package as a whole.
4. **What the rules mean.** The `message` of each rule that has findings and a message.
5. **Summary.** The counts of `summary` with the findings per priority, then findings per check ("Issue types") and per rule with the rule's priority.
6. **Skipped.** Each skip with its check in square brackets and the reason. A note of pc itself has no check.
7. **Scanned in part.** The same for each part scan.
8. **Diagnostics.** Only when there are warnings or errors.

## Terminal view

`pc` without `-plain`, `-json` or `-no-tui` opens an interactive view. While the scan runs, the line under the panes shows a spinner, a progress bar, the tests done of the total, the step and the time so far. The result appears when the scan is done.

[![Recording of the pc terminal view on the demo package: a scan runs; the Files list shows each file with its number of findings; the cursor moves onto an archive and Space unfolds its members; then the details, the checks and rules views and the summary.](../../img/tui.gif)](../../img/tui.gif)

The recording above is the demo package; the screen below is the same result as text, with `raw.zip` unfolded.

```text
┌ pc: demo-package ────────────────────────────────────────────────────────────┐
│ Must fix 2    Should fix 5    Recommended to fix 1   2026-12-01T08:22:53Z    │
│Files 9  Files with findings 5  File findings 7  Repository findings 1        │
│Metadata findings 0  Skipped files 1  Scanned in part 0  Warnings 0  Errors 0 │
└──────────────────────────────────────────────────────────────────────────────┘
Files 7  Checks 7  Rules 7  Metadata 0  Skipped 1  Scanned in part 0  PDFs 1
Warnings 0  Errors 0
╔ Files ═══════════════════════╗┌ Details ─────────────────────────────────────┐
║docs/report final (2).pdf   1 ║│raw.zip                                       │
║Messdaten_Zürichsee.csv     1 ║│                                              │
║▾ raw.zip                   3 ║│Findings (0)                                  │
║  └ ctd/cast 02 copy.csv    1 ║│                                              │
║  └ ctd/export_log.txt      2 ║│Members with findings or notes (2)            │
║scripts/.Rhistory           1 ║│                                              │
║scripts/upload.py           1 ║│1. ctd/cast 02 copy.csv  1 finding            │
║Repository                  1 ║│2. ctd/export_log.txt  2 findings             │
║                              ║│                                              │
║                              ║│                                              │
║                              ║│                                              │
║                              ║│                                              │
║                              ║│                                              │
╚══════════════════════════════╝└──────────────────────────────────────────────┘
Scan complete: 9 files
Tab pane  Enter details  Space fold  ←→ view  ↑↓ move  X summary  Q quit
```

The view is laid out like the [HTML report](#html-report):

- **The box at the top** counts the findings per priority and shows the same counts as the report's tiles.
- **The tab bar** names the views, each with its number of entries: Files, Checks, Rules, Metadata, Skipped, Scanned in part, PDFs, Warnings and Errors.
- **Files** is the overview and the first view. It lists every file with a finding, a skip or a part scan, then the repository. The number at the right is the file's number of findings, in the colour of the most urgent one; `skip` marks a file that was only skipped, `part` one that was only scanned in part. A list of 40 columns or more writes `2 findings`, `skipped` and `in part`. The details show the file's findings with their priority, then its skips and part scans.
- **Archives** in the Files list are one row, marked `▸`. The number counts the findings of the archive and of its members. Press `Space` on the archive: its members with a finding, a skip or a part scan unfold under it (`▾`), each with its own number. `Space` again, on the archive or on one of its members, folds it. Several archives can be unfolded at once. The view starts with all archives folded. The details of the archive list its own findings, skips and part scans, then the members. Two CKAN resources of the same name that are both archives can share one row, with the members of both.
- **Checks** lists the checks; the details show a check's findings over all files.
- **The other views** have no list. Their text takes the full width.

The details list the first 200 entries of a long view and say how many are left out. `A` shows all of them. For an archive, the 200 count its own findings, its notes and its members together.

| Key | Action |
|---|---|
| `←` `→` | Change the view. |
| `↑` `↓` | Move in the list, or scroll the details. |
| `Space` | Unfold or fold the selected archive in the list of files. |
| `Tab` | Switch between the list and the details. |
| `Enter`, `D` | Go to the details of the selected entry. |
| `F`, `S` | Go to the list of files. |
| `C` | Go to the list of checks. |
| `A` | Show all entries of a long view. |
| `X` | Open the summary and copy it to the clipboard. `Esc`, `X` or `Q` closes it. |
| `Q`, `Esc`, `Ctrl-C` | Quit. |

The view fits itself to the terminal:

| Terminal | What changes |
|---|---|
| Any width | The counts, the tab bar and the key hints wrap to the width. |
| Under 60 columns | One pane at a time: the list, or after `Tab` or `Enter` the details. |
| Under 20 rows | The counts lose their border and show two lines; the key hints are hidden. |
| Under 12 rows | Only the tab bar (its line with the open tab), the panes and the progress line stay. |

The summary that `X` opens is a text for the depositor. It has one section per priority, most urgent first, and in each the findings by check. Three keys in `[general]` shape it: `summaryIntroText`, `summaryMaxIssuesBeforeTruncation` and `summaryMinGroupSizeForTruncation`. See [Configuration](../configuration/#general).

If you quit before the scan has finished, pc exits with status 1.

The view needs a terminal. In a script or over SSH without a terminal, use `-plain` or `-json`. See [Terminal view over SSH](../cli/#terminal-view-over-ssh).

## HTML report

`pc -html FILE` writes the result as one HTML file. The file contains its styles and scripts, so you can send it by e-mail or open it without a network connection.

```bash
pc -config demo.toml -location demo-package -no-tui -html report.html
```

The report shows the same findings, skips, part scans, counts, priorities and rule messages as the other outputs. "Scanned in part" is a view of its own, next to "Skipped files". [Open the report for the demo package](../../demo/report.html).

- `-html` can be combined with every other output. With `-no-tui` pc writes the file and prints nothing to stdout.
- `-json-file FILE` and `-plain-file FILE` write the JSON document and the text summary to files in the same way. All outputs of one run come from one scan. See [The outputs](../cli/#the-outputs).
- The line `HTML report generated: report.html` goes to stderr.
- pc overwrites an existing file of that name.
