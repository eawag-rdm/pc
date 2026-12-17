---
title: "Output format"
weight: 60
lede: "One scan gives one result. The CLI shows it as a terminal view, as plain text, as JSON or as an HTML report. The server returns the JSON."
---

## The parts of a result

All four outputs show the same data:

- **Findings.** What the checks report. A finding belongs to a file, to an archive member or to the package as a whole. It names its check, the rules that produced it and its priority.
- **Warnings.** What pc left unchecked, or checked only in part: a limit was reached, or pc cannot read this kind of content. Each has a reason.
- **Errors.** What failed while pc read or checked the data, for example a file that could not be read.
- **Counts.** Per check, per rule and per priority, and the files with findings, warnings and errors.
- **Rule messages.** The `message` texts from `pc.toml`.
- **Metadata findings.** For CKAN packages only.

A file with a warning or an error is not clean: the part that pc did not check can still hold a problem.

The examples on this page are the real output for the [demo package](../getting-started/#try-it-on-the-demo-package). You can open the generated files: [result.json](../../demo/result.json), [plain.txt](../../demo/plain.txt), [report.html](../../demo/report.html).

## Warnings and errors

A **warning** says that pc left something unchecked, or checked it only in part: a limit was reached, or pc cannot read this kind of content, for example a binary file. The sentence names the limit, for example `maxFileSize`, or the content.

An **error** says that something failed while pc read or checked the data. The sentence says what failed. The system's error text behind it is not in the result: pc writes it to stderr, and the server writes it to its log. A run with the terminal view writes it after you close the view.

A warning or an error is about a file, an archive member, a folder or the package. Each has a type, the check it belongs to (if any) and one sentence:

| Type | Kind | Sentence |
|---|---|---|
| `Skipped…` | always a warning | `<What> skipped<scope>: <reason>.` Nothing of it was checked. |
| `Failed…` | always an error | `<What> failed<scope>: <reason>.` Something went wrong, and nothing of it was checked. |
| `Incomplete…` | a warning or an error | `<What> incomplete<scope>: <reason>; <what was not done>.` A part was checked, the rest was not. |

`<scope>` is mostly empty. A warning or error on the package that counts files has ` for 3 files` there, for example `Secrets scan skipped for 3 files: …`. A check that failed on the members of an archive has ` for the archive members`, for example `HasOnlyASCII failed for the archive members: internal error in the check.`

The type name does not say whether an `Incomplete…` type is a warning or an error. The list it is in says it: `warnings` or `errors`. For example, a document of which some parts could not be read is an error, a PDF page with too much text is a warning:

```text {title="an error and a warning, both IncompleteContentScan"}
Content scan incomplete: some parts of the document could not be read; the rest was scanned.
Content scan incomplete: page 4 has more than 128 KiB of text; the rest of that page was not scanned.
```

## JSON

`pc -json` prints one JSON document to stdout. The server returns the same document for `POST /api/v1/analyze`, in compact form and with one more key, `request_id`.

| Key | Type | Content |
|---|---|---|
| `timestamp` | string | When the result was built. RFC 3339, UTC. |
| `summary` | object | Seven counts and the findings per priority. See [summary](#summary). |
| `files` | list | One entry for each file, folder and archive member that has a finding, a warning or an error. See [files](#files). |
| `repository` | object | Findings, warnings and errors that belong to the package as a whole. |
| `metadata` | list | CKAN only: metadata findings per package and resource. |
| `checks` | list | Number of findings per check. |
| `rules` | list | Number of findings per rule, and the rule's priority and message. |
| `pdf_files` | list | The PDF files of the package. |

Every list is written as `[]` when it is empty, never as `null`. Keys marked *optional* below are left out when they have no value.

### summary

{{< demo file="result.json" start="\"summary\": {" until="  }," dedent="2" lang="json" title="pc -json: summary" >}}

| Key | Meaning |
|---|---|
| `files` | Number of collected files. Folders and archive members are not counted. |
| `files_with_findings` | Number of files (not archive members) with at least one finding. A finding in an archive member counts for the archive. |
| `file_findings` | Number of findings in files, folders and archive members. |
| `repository_findings` | Number of findings for the package as a whole. |
| `metadata_findings` | Number of metadata findings. |
| `files_with_warnings` | Number of files and folders (not archive members) with at least one warning. A warning on an archive member counts for the archive. Warnings on the package are not counted. |
| `files_with_errors` | Number of files and folders (not archive members) with at least one error, counted as `files_with_warnings`. |
| `by_priority` | Number of findings per priority: one entry `{"priority", "findings"}` for each level, most urgent first, also when it is 0. The numbers add up to all findings. |

The package has problems when `file_findings`, `repository_findings` or `metadata_findings` is above 0. Not everything was checked when `files_with_warnings` or `files_with_errors` is above 0, or when `repository` has a warning or an error.

Some warnings and errors of `IsFreeOfSecrets` are on the package and only count files, for example `Secrets scan skipped for 2 files: the scanner took longer than timeoutSeconds (2 min).` They do not name the files, and the files count in `files_with_warnings` or `files_with_errors` only when another check gives them a warning or an error.

### files

Each entry is one file, folder or archive member. Files without findings, warnings and errors are not listed.

{{< demo file="result.json" start="\"name\": \"report final (2).pdf\"" before="1" until="    }," dedent="4" lang="json" title="pc -json: a file with a finding and two warnings" >}}

{{< demo file="result.json" start="\"name\": \"cast 02 copy.csv\"" before="1" until="    }," dedent="4" lang="json" title="pc -json: an archive member" >}}

| Key | Meaning |
|---|---|
| `name` | The file name without folders. |
| `path` | For a local file: the path relative to the scanned folder. For a CKAN resource: the resource name. For an archive member: the path inside the archive. |
| `archive` | *Optional.* Only for archive members: the `path` of the archive. |
| `findings` | List of findings. |
| `warnings` | List of warnings. |
| `errors` | List of errors. |

A **finding** has these keys:

| Key | Meaning |
|---|---|
| `check` | The check, for example `HasOnlyASCII`. |
| `rules` | *Optional.* The names of the rules that produced the finding. Left out when the finding comes from a built-in `default:` rule. Metadata findings have no `rules`. |
| `priority` | How urgent the finding is: `must`, `should` or `recommended`. See [priority](#priority). |
| `message` | The text of the finding, as the check wrote it. |

A **warning** or an **error** has these keys:

| Key | Meaning |
|---|---|
| `type` | One of the [types](#types), for example `SkippedContentScan`. |
| `check` | *Optional.* The check that could not finish. Left out when the warning or error belongs to no single check: every `…NameChecks`, `…AllChecks`, `…FolderContents` and `SkippedResource`, and an archive over the package total of its type. |
| `reason` | The full sentence: what, why and, for an `Incomplete…` type, what was not done. |

No `name`, `path` or `archive` is ever an absolute path.

### Types {#types}

The type says what was not checked: the sentence starts with the same words, for example `SkippedContentScan` with `Content scan skipped`. These are all the types:

| Type | List | Meaning |
|---|---|---|
| `SkippedContentScan` | `warnings` | `IsFreeOfKeywords` did not read a file or member, for example one larger than `maxFileSize`, a binary file, or an archive over the package total of its type. |
| `FailedContentScan` | `errors` | `IsFreeOfKeywords` could not read a file or member, or the archive is corrupt. |
| `IncompleteContentScan` | `warnings` or `errors` | `IsFreeOfKeywords` read a file or archive in part: a limit stopped it (warning) or a part could not be read (error). |
| `SkippedSecretsScan` | `warnings` | `IsFreeOfSecrets` did not scan a file, a member or several files because of a limit, for example `maxFileSize` or `timeoutSeconds`. |
| `FailedSecretsScan` | `errors` | `IsFreeOfSecrets` could not read a file or member, or the scanner or its temporary files failed. |
| `IncompleteSecretsScan` | `warnings` or `errors` | `IsFreeOfSecrets` scanned a file or archive in part. |
| `SkippedNameChecks` | `warnings` | The name checks on the members of an archive did not run: its list of members is larger than a limit allows. |
| `FailedNameChecks` | `errors` | The list of members of an archive could not be read. |
| `IncompleteNameChecks` | `warnings` or `errors` | Only the names of the first members of an archive were checked: a limit stopped the list (warning) or the rest could not be read (error). |
| `SkippedContentAndNameChecks` | `warnings` | A `.tar.gz` over the package total `maxSizeTarGz`: neither its content nor its member names were checked. |
| `SkippedTOCCheck` | `warnings` | `ReadMeContainsTOC` did not read the ReadMe: larger than `maxFileSize`, or more than `maxMemory` allows. |
| `FailedTOCCheck` | `errors` | `ReadMeContainsTOC` could not read the ReadMe. |
| `IncompletePublisherCheck` | `errors` | `IsNotPublisherPDF` could not read a PDF and checked its name only. |
| `SkippedAllChecks` | `warnings` | The package has no files. |
| `FailedAllChecks` | `errors` | pc could not look a file up while it listed the folder. |
| `IncompleteAllChecks` | `warnings` | More files than `maxFileCount`: the remaining files were not checked. |
| `SkippedFolderContents` | `warnings` | A folder pc did not enter because of `maxFolderDepth`. |
| `FailedFolderContents` | `errors` | A folder pc could not read. |
| `SkippedResource` | `warnings` | A CKAN resource that is not an uploaded file, usually a link. |
| `FailedCheck` | `errors` | A check stopped on an internal error. The sentence starts with the name of the check. |

A file that pc cannot open is still listed and its name is checked. Each check that reads its content gives its own error: `FailedContentScan`, `FailedSecretsScan`, `IncompletePublisherCheck` for a PDF, `FailedTOCCheck` for the ReadMe.

[Checks](../checks/#warnings-and-errors) lists example sentences.

### repository

The findings, warnings and errors that belong to the package as a whole, in the same form as for a file:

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
- Warnings and errors have no priority.

The priority does not change the order of any list.

### pdf_files

One entry per PDF file in the package, with `name`, `path` and, for a PDF inside an archive, `archive`. When pc stopped reading the names of an archive early, the list has only the PDFs before the stop.

### Order

Files, findings, warnings, errors, checks and rules keep a fixed order, so two results can be compared:

- `files`: by path, without regard to case. The members of an archive follow directly after the archive.
- `findings`: by check, then in the order the check reported them.
- `warnings` and `errors`: by check, then by sentence.
- `checks` and `rules`: by name.

### When the scan fails

If pc cannot produce a result, it prints a small JSON object with `error` and `timestamp` and exits with status 1. See [exit codes](../cli/#exit-codes). The error format of the server is different; see [Errors](../server/#errors).

## Plain text

`pc -plain` prints a text summary to stdout. It is meant for reading and for pasting into an e-mail. Do not parse it in a program; use `-json` for that.

{{< demo file="plain.txt" title="pc -config demo.toml -location demo-package -plain" >}}

The blocks, from top to bottom:

1. **Header.** The location and the number of files.
2. **Findings per file.** Each finding starts with its priority in square brackets, e.g. `[Must fix]`. Archive members are written as `archive > member`. Several findings of one check in one file are grouped.
3. **Repository findings.** Findings for the package as a whole.
4. **Metadata findings.** CKAN only.
5. **What the rules mean.** The `message` of each rule that has findings and a message.
6. **Summary.** The counts of `summary` with the findings per priority, then the findings per check and per rule with the rule's priority.
7. **Warnings.** Each warning with its file, its check in square brackets and its sentence. A warning of pc itself has no check. A warning on the package is written as `Repository`.
8. **Errors.** The same for each error.

Without findings, the header says `✅ No findings.` and nothing else follows. When there are no findings but pc did not check everything, it says `No findings in what was checked. Not everything was checked: see the warnings and errors below.`, then the two counts of files with warnings and with errors, then the warnings and errors.

## Terminal view

`pc` without `-plain`, `-json` or `-no-tui` opens an interactive view. While the scan runs, the line under the panes shows a spinner, a progress bar, the tests done of the total, the step and the time so far. The result appears when the scan is done.

[![Recording of the pc terminal view on the demo package: a scan runs; the Files list shows each file with its number of findings; the cursor moves onto an archive and Space unfolds its members; then the details, the checks, rules and warnings views and the summary.](../../img/tui.gif)](../../img/tui.gif)

The recording above is the demo package; the screen below is the same result as text, with `raw.zip` unfolded.

```text
┌ pc: demo-package ────────────────────────────────────────────────────────────┐
│ Must fix 2    Should fix 5    Recommended to fix 1   2026-12-03T14:50:00Z    │
│Files 9  Files with findings 5  File findings 7  Repository findings 1        │
│Metadata findings 0  Files with warnings 1  Files with errors 0               │
└──────────────────────────────────────────────────────────────────────────────┘
Files 7  Checks 7  Rules 7  Metadata 0  PDFs 1  Warnings 2  Errors 0
╔ Files ═══════════════════════╗┌ Details ─────────────────────────────────────┐
║docs/report final (2).pdf 1 ! ║│raw.zip                                       │
║Messdaten_Zürichsee.csv   1   ║│                                              │
║▾ raw.zip                 3   ║│Findings (0)                                  │
║  └ ctd/cast 02 copy.csv  1   ║│                                              │
║  └ ctd/export_log.txt    2   ║│Listed members (2)                            │
║scripts/.Rhistory         1   ║│                                              │
║scripts/upload.py         1   ║│1. ctd/cast 02 copy.csv  1 finding            │
║Repository                1   ║│2. ctd/export_log.txt  2 findings             │
║                              ║│                                              │
║                              ║│                                              │
║                              ║│                                              │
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

- **The box at the top** counts the findings per priority, like the three numbers at the top of the report, and below them the other counts of `summary`, with the files with warnings and with errors.
- **The tab bar** names the views, each with its number of entries: Files, Checks, Rules, Metadata, PDFs, Warnings and Errors.
- **Files** is the overview and the first view. It lists every file with a finding, a warning or an error, then the repository. The number at the right is the file's number of findings, in the colour of the most urgent one. A file without findings shows `warning` or, when it has an error, `error`. A file with findings and a warning has `!` after the number, with an error `!!`. A list of 40 columns or more writes `2 findings`. The details show the file's findings with their priority, then its warnings and errors.
- **Archives** in the Files list are one row, marked `▸`. The number counts the findings of the archive and of its members. Press `Space` on the archive: its members with a finding, a warning or an error unfold under it (`▾`), each with its own number. `Space` again, on the archive or on one of its members, folds it. Several archives can be unfolded at once. The view starts with all archives folded. The details of the archive list its own findings, warnings and errors, then the members. Two CKAN resources of the same name that are both archives can share one row, with the members of both.
- **Checks** lists the checks; the details show a check's findings over all files.
- **Warnings** and **Errors** list every warning or error with its file, its check and its sentence.
- **The other views** have no list. Their text takes the full width.

The details list the first 200 entries of a long view and say how many are left out. `A` shows all of them. For an archive, the 200 count its own findings, warnings and errors and its members together.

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

The summary that `X` opens is a text for the depositor. It has one section per priority, most urgent first, and in each the findings by check. Then `## Warnings (N)` and `## Errors (N)` list each warning and error with its file, its check and its sentence. The last line counts the findings and the files with warnings and with errors. Three keys in `[general]` shape it: `summaryIntroText`, `summaryMaxIssuesBeforeTruncation` and `summaryMinGroupSizeForTruncation`. The last two shorten the lists of findings, warnings and errors alike. See [Configuration](../configuration/#general).

The system error texts are not in the view: pc writes them to stderr after you close it (see [What goes to stderr](../cli/#what-goes-to-stderr)).

If you quit before the scan has finished, pc exits with status 1.

The view needs a terminal. In a script or over SSH without a terminal, use `-plain` or `-json`. See [Terminal view over SSH](../cli/#terminal-view-over-ssh).

## HTML report

`pc -html FILE` writes the result as one HTML file. The file contains its styles and scripts, so you can send it by e-mail or open it without a network connection.

```bash
pc -config demo.toml -location demo-package -no-tui -html report.html
```

The report shows the same findings, warnings, errors, counts, priorities and rule messages as the other outputs. [Open the report for the demo package](../../demo/report.html).

- The three numbers at the top count the findings per priority: `Must fix`, `Should fix` and `Recommended to fix`. Each has a bar in the colour of its priority, from dark blue for `Must fix` to light blue for `Recommended to fix`. A priority without findings has a grey bar and a grey number.
- The line above the list counts the rows, findings, warnings and errors that the search and the filter keep, followed by `of` and the total when they hide some. `rows` counts the members of a folded archive too.
- Each row in the list of files has a tag for its findings, such as `2 findings`, in the colour of its most urgent finding, and a `warning` tag (orange) or an `error` tag (purple) when it has one. The tags are filled with their colour, and the word is always there too. Point at a findings tag to read its most urgent priority, for example `Most urgent: Must fix`; the tags on the Checks tab do the same.
- The buttons `All`, `Findings`, `Warnings` and `Errors` filter the list and the details beside it. With a filter, the details of a file show only that kind and say what else the file has; `Show all` shows everything again. When the selected file leaves the list, the details show what the filter keeps in the whole report.
- Archives start folded, marked `▸`. The tags of a folded archive count its members too. Click `▸` to unfold the members under it (`▾`); `Unfold all` and `Fold all` do this for every archive. A search or a filter that finds a member shows it under its archive. The details of an archive list the members that the list keeps; when a search hides some, the heading counts them, for example `(1 of 5)`. A printed report shows every archive unfolded.
- The details of a file list its findings, most urgent first, each with its priority, then its warnings and errors.
- The tabs under the list are Checks, Rules, Metadata, PDFs, Warnings and Errors.

How to write the file:

- `-html` can be combined with every other output. With `-no-tui` pc writes the file and prints nothing to stdout.
- `-json-file FILE` and `-plain-file FILE` write the JSON document and the text summary to files in the same way. All outputs of one run come from one scan. See [The outputs](../cli/#the-outputs).
- The line `HTML report generated: report.html` goes to stderr.
- pc overwrites an existing file of that name.
