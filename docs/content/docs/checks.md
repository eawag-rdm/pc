---
title: "Checks"
weight: 50
lede: "pc has eleven checks. Seven look at one file or archive member at a time. Three look at the package as a whole. One checks the metadata of a CKAN package."
---

## Overview

| Check | Looks at | Scopes | Parameters | Needs a rule |
|---|---|---|---|---|
| [`HasOnlyASCII`](#hasonlyascii) | names | `file`, `archive-file-list` | none | no |
| [`HasNoWhiteSpace`](#hasnowhitespace) | names | `archive-file-list` | none | no |
| [`HasFileNameSpecialChars`](#hasfilenamespecialchars) | names | `file`, `archive-file-list` | none | no |
| [`IsFileNameTooLong`](#isfilenametoolong) | names | `file`, `archive-file-list` | `maxLength` | no |
| [`IsValidName`](#isvalidname) | names | `file`, `archive-file-list` | `disallowed_names` | yes |
| [`IsFreeOfKeywords`](#isfreeofkeywords) | contents | `file`, `archive-member` | `keywords`, `info` | yes |
| [`IsFreeOfSecrets`](#isfreeofsecrets) | contents | `repository` | `binary`, `timeoutSeconds`, `maxProcs`, `maxFileSize` | off without one |
| [`IsNotPublisherPDF`](#isnotpublisherpdf) | contents, names | `file`, `archive-file-list` | none | off without one |
| [`HasReadme`](#hasreadme) | the package | `repository` | `readme_names` | yes |
| [`ReadMeContainsTOC`](#readmecontainstoc) | the package | `repository` | none | no |
| [`MetadataField`](#metadata) | CKAN metadata | none | `level`, `field`, one condition | does nothing without one |

"Needs a rule: no" means that the check runs with its built-in settings when `pc.toml` has no rule for it. [Rules](../rules/) explains scopes and rules.

The example findings on this page are the texts pc prints. Most come from the [demo package](../getting-started/#try-it-on-the-demo-package).

**Names in archives.** At `archive-file-list` scope a check sees the member's whole path inside the archive, for example `ctd/cast 02 copy.csv`. The character checks read the whole path, so a space in a folder name inside the archive is reported too. `IsFileNameTooLong` measures only the last part.

**Folders.** When the local collector enters subfolders (`maxFolderDepth` of 1 or more), it also lists the folders themselves. The name checks run on them like on files. A folder that [`IsValidName`](#isvalidname) reports is a junk folder: nothing below it is checked.

## HasOnlyASCII

Reports a name that contains a character outside ASCII, such as `ü`, `é` or `–`. Such names can break on other systems and in download tools.

The finding lists every non-ASCII character of the name.

```text {title="finding"}
Messdaten_Zürichsee.csv
  File name contains non-ASCII character: ü
```

## HasNoWhiteSpace

Reports a space in the name or path of an archive member.

This check runs on archive members only. For the files of the package itself it is not needed: CKAN replaces spaces in resource names when a file is downloaded.

```text {title="finding"}
raw.zip > ctd/cast 02 copy.csv
  File name contains spaces.
```

## HasFileNameSpecialChars

Reports a name that contains a control character or one of these 23 characters:

```text {title="characters"}
~ ! @ # $ % ^ & * ( ) ` ; < > ? , [ ] { } ' "
```

The ASCII control characters (codes 0 to 31, for example a tab or a line break) are refused too.

These characters have a meaning in shells, in URLs or in file systems. The finding names the first one it meets and then stops, so a name with several such characters gets one finding.

```text {title="finding"}
docs/report final (2).pdf
  File name contains invalid character: '('
```

## IsFileNameTooLong

Reports a name that is longer than `maxLength` bytes. Only the last part of a path is measured: for `ctd/export_log.txt` that is `export_log.txt`. The length is counted in bytes, so `ü` counts as two.

| Parameter | Type | Default | Meaning |
|---|---|---|---|
| `maxLength` | positive integer | 64 | Longest allowed name in bytes. |

```toml
[[rule]]
name  = "name-length"
check = "IsFileNameTooLong"
  [rule.params]
  maxLength = 64
```

```text {title="finding"}
temperature_profiles_lake_zurich_station_ZH-01_2024-05-02_to_2024-06-04_v2.csv
  File name is too long.
```

## IsValidName

Reports files and folders that do not belong in a published package, such as `.Rhistory`, `__pycache__` or `.DS_Store`. You give the list.

This check needs a rule. A rule without `disallowed_names` loads but reports nothing.

| Parameter | Type | Meaning |
|---|---|---|
| `disallowed_names` | list of strings | Names that are not allowed. Literal strings, not patterns. An empty string is refused: every name ends with it. |

A file or folder is judged by its own name, the last part of its path. An entry matches when:

- the name **equals** the entry, without regard to case. `.rhistory` matches the entry `.Rhistory`.
- the name **ends with** the entry, without regard to case. The entry `.pyc` matches `module.pyc` and `MODULE.PYC`, the entry `.xls` matches `table.xls` but not `table.xlsx`, and the entry `.egg-info` matches the folder `mypkg.egg-info/`.

**Junk folders.** A folder that a rule reports, at the top level or inside an archive, is reported once, and nothing below it is checked: no name checks, no content scan, no secrets scan, and an archive in it is not opened. Its files do not count toward `maxArchiveMemberCount`; at the top level pc does not enter the folder, so its files count neither toward the collector's `maxFileCount` nor as files scanned. A `.tar.gz` still unpacks them on the way, so they count toward `maxUnpackedSize`. The folder has to be deleted anyway, and checking its contents would waste time. A junk folder inside a junk folder is not reported on its own. Suffix matching applies to folders too: the entry `venv` also catches `devenv/`, and `.xls` catches a folder `results.xls/`; such a folder is reported like any other, never left out silently.

Contents are left out only where the folder is reported. When the list of an archive's names stops early (for example at `maxArchiveMemberCount`), the junk folders before the stop are reported and left out. A junk folder after the stop is not reported, and the content of its files is scanned as usual.

Only an enabled rule whose selector matches the folder does this. A rule that is switched off, excludes the folder, or runs only at the other scope (`file` for the top level, `archive-file-list` for archives) reports nothing for the folder and leaves its contents to the other checks. An `include` pattern written for file names, such as `\.py$`, does not match a folder.

Inside an archive, a folder is a member whose name ends with `/` (or `\`); a folder the archive stores without it is named with `/` added. When an archive stores no entry for a junk folder, pc reports the folder at its first member. A file called `venv` is a file: it gets a normal finding and nothing is left out.

```toml
[[rule]]
name    = "no-junk-files"
check   = "IsValidName"
message = "Delete tool and editor files before you publish the package."
  [rule.params]
  disallowed_names = [".Rhistory", ".RData", "__pycache__", ".pyc", ".DS_Store"]
```

```text {title="findings"}
scripts/.Rhistory
  File or Folder has an invalid name: .Rhistory
module.pyc
  File has an invalid suffix: module.pyc
proj/__pycache__
  Folder has an invalid name: __pycache__. Its contents were not checked.
```

## IsFreeOfKeywords

Searches the text of files for words you list, such as hard-coded paths, user names or project codes. This check needs a rule.

| Parameter | Type | Meaning |
|---|---|---|
| `keywords` | list of strings | The words to find. Literal strings, matched without regard to case. Not patterns. |
| `info` | string | The start of the finding's text. Say what kind of word was found. |

A group needs both parameters. Repeat `[[rule.params]]` to have several groups with different `info` texts.

```toml
[[rule]]
name  = "sensitive-content"
check = "IsFreeOfKeywords"
  [[rule.params]]
  keywords = ["/home/", "/Users/", "C:\\Users\\", "Q:"]
  info     = "Hardcoded file paths detected"
  [[rule.params]]
  keywords = ["admin", "root", "superuser"]
  info     = "Administrative accounts detected"
```

A keyword matches anywhere in the text, also inside a longer word: `root` is found in `rootstock`. Choose keywords that are specific enough.

### What is read

| File | How |
|---|---|
| Text files | Read as they are. Text saved as UTF-16 with a byte order mark, for example Excel's "Unicode Text", is read like other text, also when the file name has no text ending. So a file that starts with the bytes FF FE or FE FF is always read as UTF-16 text, also a binary file that happens to start so. UTF-16 without a byte order mark and UTF-32 are not recognised: with a text ending such a file is scanned and nothing in it matches, without one it counts as a binary file. |
| `.xlsx` | The text of the cells. |
| `.docx` | Body text, tables, headers, footers, footnotes, endnotes, comments, text boxes, tracked deletions, field instructions and the targets of external links. A finding can therefore point at text that Word does not show. |
| PDF files | The text of each page, if the PDF is within the [PDF limits](../configuration/#pdf-limits). A PDF is also found by its content when its name does not end in `.pdf`. |
| Archive members | The same, for each member within the [archive limits](../configuration/#archive-limits). |
| Other binary files | Not read. They get a warning, at the top level and inside an archive: `Content scan skipped: binary file.` |

Images are not read, also not inside PDFs: a scanned document has no text for pc.

Details for Office files:

- In a `.docx`, diagrams, charts, embedded objects and the glossary are not read. Text held in attributes, such as image names and alternative text, is not read either.
- Text in a `.docx` text box is usually reported twice, because Word stores a text box twice.
- If parts of an `.xlsx` or `.docx` cannot be read, pc scans the rest, and the file gets an error: `Content scan incomplete: some parts of the workbook could not be read; the rest was scanned.` Very long text is cut at a limit; the part before the cut is scanned, and the cut gets a warning.

### The findings

The text is the `info`, then the keywords found, in quotes. Each parameter group gives one finding per file, and that finding lists all keywords of the group that occur:

```text {title="finding"}
raw.zip > ctd/export_log.txt
  Hardcoded file paths detected 'C:\Users\'
  Administrative accounts detected 'admin'
logger.txt
  Administrative accounts detected 'admin', 'root'
```

Every file gets the same form, whatever its type:

```text
<info> '<keyword>', '<keyword>'
```

- A keyword is listed once, however often it occurs.
- A text file larger than 1 MiB is read in pieces, but reported the same way: one finding per group for the whole file.
- An `.xlsx`, `.docx` or `.pdf` gets one finding per group for the whole file, like a text file, however many sheets, paragraphs or pages hold the keywords. No sheet, paragraph or page is named.

When a limit stops the scan of a file, the check gives a warning. When reading the file fails, it gives an error. When only a part was scanned, the sentence says what was not. An archive whose scan stops before any member was scanned gets `skipped` or `failed`, not `incomplete`:

```text {title="pc -plain: the warnings and errors of IsFreeOfKeywords"}
⚠️  Warnings:
  • data.zip [IsFreeOfKeywords]: Content scan incomplete: unpacked data larger than maxUnpackedSize (2 GiB); the remaining members were not scanned.
  • docs/report final (2).pdf [IsFreeOfKeywords]: Content scan skipped: the PDF has no text (scanned images?).

❌ Errors:
  • notes.txt [IsFreeOfKeywords]: Content scan failed: the file could not be read.
```

## IsFreeOfSecrets

Finds credentials in file contents: passwords, API tokens and private keys. pc does not search for them itself. It runs the [betterleaks](https://github.com/betterleaks/betterleaks) scanner, which knows the formats of real secrets and gives fewer false alarms than a keyword list.

The check is **off unless `pc.toml` has a rule for it**. A rule turns it on, unless the rule sets `enabled = false`. `pc.toml.example` contains the rule with `enabled = false`.

```toml
[[rule]]
name    = "secret-scan"
check   = "IsFreeOfSecrets"
message = "Remove the credential from the file and revoke it with its issuer."
  [rule.params]
  binary         = "betterleaks"
  timeoutSeconds = 120
  maxProcs       = 4
  maxFileSize    = 0
```

| Parameter | Type | Default | Meaning |
|---|---|---|---|
| `binary` | string | `betterleaks` | The scanner program: a name on the `PATH` or an absolute path. |
| `timeoutSeconds` | positive integer | 120 | Time limit for the scanner, all its batches together. The server does not start if it is longer than `requestTimeoutSeconds` in `[server]`. |
| `maxProcs` | positive integer | 4 | CPU cores for the scanner. Never more than `maxCores` in `[general]`. |
| `maxFileSize` | integer, 0 or more | 0 | A larger file is not scanned by this rule. `0`: only `maxFileSize` in `[general]` applies; otherwise the lower of the two. Archives fall under the [package totals](../configuration/#package-totals) instead; their members follow `maxFileSize` in `[general]`. |

`enabled` is a key of the rule, not a parameter. pc refuses it inside `[rule.params]`.

### What you need

On the command line, `betterleaks` must be installed. The Docker image of the server contains it. The scanner runs offline: it does not check a found secret against any service, and nothing leaves the machine.

### How it works

pc writes what the scanner should read into a temporary folder: the text members of archives, the text of PDF, `.xlsx` and `.docx` files (a PDF also without the `.pdf` ending), and a UTF-8 copy of each text file saved as UTF-16. All other files outside archives are given to the scanner as they are, binary files included. A binary member of an archive never reaches the scanner. The copies may take a quarter of `maxMemory` in `[general]`. When that is full, the scanner runs over the copies so far, and pc deletes them. The rest is scanned at the end. The temporary folder is `pc-secrets-*` in the system's temp folder. pc removes it at the end of every scan, also after an error or Ctrl-C. Only a hard kill of the process (`kill -9`, out of memory) can leave it behind.

The scanner itself leaves out some of the files it gets, and pc gives no warning for this:

- Files named like images or programs, for example `.png`, `.jpg`, `.gif`, `.svg`, `.exe`, `.dll` and `.bin`, and files named `.doc`, `.xls` or `.pdf`. This holds even when the file is plain text. The extracted text of a real PDF, `.docx` or `.xlsx` file gets a `.txt` name, so it is scanned. The copy of a text file saved as UTF-16 keeps the file's name, so these names count for it too.
- Files outside archives that are in folders such as `node_modules/` or `env/lib/`, except text files saved as UTF-16: like archive members, their copies have no folder.
- Files whose first bytes show a known data format, such as an SQLite database.

Other binary files, for example data with NUL bytes, are scanned like text.

When `IsFreeOfKeywords` is on too, each file is read once for both checks, except a text file saved as UTF-16 outside archives: each check reads it on its own. If a file cannot be read completely, each of the two checks gives its own warning or error.

When `timeoutSeconds` is spent, the files not yet scanned get a warning on the package. If the scan ran in one batch, the whole scan is reported as skipped. Preparing the files falls under the `[general]` limits.

A file larger than `maxFileSize` in `[general]`, or than the rule's own `maxFileSize`, gets its own warning. Some other warnings and errors of this check are on the package and only count the files, for example `Secrets scan skipped for 2 files: the scanner took longer than timeoutSeconds (2 min).` They do not name the files, and the files get no warning or error of their own from this check: they count in `files_with_warnings` or `files_with_errors` only when another check gives them a warning or an error.

```text {title="warnings"}
Secrets scan skipped: larger than maxFileSize (20 MiB).
Secrets scan skipped for 3 files: the scanner took longer than timeoutSeconds (2 min).
Secrets scan skipped: the scanner took longer than timeoutSeconds (2 min).
```

### The finding

```text {title="finding"}
scripts/upload.py
  Possible secret detected: github-pat (line 5)
```

There is one finding per file. It names the kind of secret and the lines. **pc never prints the secret itself**, in any output. For a PDF, xlsx or docx the line number refers to the extracted text, not to a page or cell.

{{< note kind="warn" title="Not every password is found" >}}
The scanner reports an assignment such as `password = hunter2`. It does not report a very short password, such as `password = 1234`, or a password in a sentence, such as `The password is hunter2`. If you want every mention reported, add `password` as a keyword to an `IsFreeOfKeywords` rule.
{{< /note >}}

## IsNotPublisherPDF

Reports a PDF that looks like a journal article as the publisher made it: its built-in metadata names the DOI of a known publisher, or its name is a publisher's download name. A publisher's version often may not be republished. An accepted manuscript is fine.

The check is **off unless `pc.toml` has a rule for it**. A rule turns it on, unless the rule sets `enabled = false`. The check takes no parameters.

```toml
[[rule]]
name     = "publisher-pdfs"
check    = "IsNotPublisherPDF"
priority = "should"
```

```text {title="finding"}
papers/watres-2020.pdf
  Looks like the publisher's version of an article (Elsevier, DOI 10.1016/j.watres.2020.115498). Check its licence before republishing; otherwise use the accepted manuscript or a DOI link.
```

### What counts

- Only a file whose name ends in `.pdf`, in any case.
- The DOI must come from the PDF's own metadata: the document's XMP packet, the Info keys `/doi`, `/WPS-ARTICLEDOI`, `/Subject` and `/Keywords`, or a Crossmark link in the part of the file that pc reads (its first and last 256 KiB). A DOI in the text, in a reference list or in a `doi.org` link does not count, so a report that cites papers is not reported. The XMP packet of an embedded figure does not count either.
- The publisher must be in pc's built-in list of subscription and hybrid publishers, such as Elsevier, Springer Nature, Wiley, Taylor & Francis or the American Chemical Society. Open-access-only publishers (MDPI, Frontiers, PLOS, Copernicus, BMC), preprint servers and data repositories are not in the list.
- A PDF whose XMP marks it as an accepted manuscript or an author's original (`jav:journal_article_version` `AM` or `AO`) is not reported. A proof (`P`) is.

### Download names

A PDF whose name is a publisher's download name is reported too, even when its metadata names no DOI. The name is compared without regard to case, and without its folder. pc knows three names, each built from an article number that no other file carries:

| Publisher | Name | Example |
|---|---|---|
| Elsevier | `1-s2.0-S`, the 16-character PII, `-main.pdf` | `1-s2.0-S0043135420300336-main.pdf` |
| Springer Nature | `s`, journal, year and article number, check character | `s10661-020-08123-4.pdf` |
| American Chemical Society | the DOI suffix | `acs.est.9b01234.pdf` |

```text {title="finding"}
papers/1-s2.0-S0043135420300336-main.pdf
  File name looks like a publisher's download (Elsevier). Check its licence before republishing; otherwise use the accepted manuscript or a DOI link.
```

A file whose metadata names a DOI gets the metadata finding only, not a second one for its name. Names that other files may have too are not used: Wiley's `Journal - 2021 - Author - Title.pdf`, Taylor & Francis's digits-only names, `article.pdf`, `fulltext.pdf` or a DOI as file name. Elsevier's supplements (`-mmc1.pdf`) are not reported. Springer's numbers also name the open-access BMC and SpringerOpen papers, so their downloads are reported.

### How it works

pc reads only the first and the last 256 KiB of the PDF and searches the raw bytes. A file that does not start with `%PDF` in its first 1024 bytes is not checked for metadata, only by its name. It parses and decompresses nothing. So the check also works on PDFs over `maxPDFFileSize` or `maxPDFPages`, and it costs little time. A PDF that names its DOI only inside compressed streams, and has no Crossmark link or download name, is not found.

Inside an archive, only the member's name is checked, at the `archive-file-list` scope: the same name gives the same finding as at the top level. A file that cannot be read is checked by its name only, and it gets an error: `Publisher check incomplete: the file could not be read; only its name was checked.`

## HasReadme

Reports a package that has no valid readme at its top level. A readme in a subfolder or inside an archive does not count. This check needs a rule, and it takes exactly one.

A file is a valid readme when its whole name equals one of the readme names exactly, upper and lower case included. By default these are:

```text {title="default readme names"}
README.md    README.txt    README.html
```

So `readme.md`, `Readme.txt` and `README.MD` are not valid.

For a CKAN package the name that is compared is the resource name, not the name of the uploaded file. The resource itself must be named `README.md`, `README.txt` or `README.html`.

| Parameter | Type | Default | Meaning |
|---|---|---|---|
| `readme_names` | list of strings, not empty | the list above | The file names that count as the readme, compared exactly. Replaces the default list. |

```toml
[[rule]]
name    = "readme-present"
check   = "HasReadme"
message = "A data package should have one main README file as an entry point for fellow scientists. Accepted are README.md, README.txt and README.html; .md and .html allow for better structure and are recommended."
```

There are three outcomes:

1. At least one valid readme at the top level: no finding. Other files that look like a readme do not matter then.
2. No valid readme, but one or more files that look like a readme: one finding that names them all, in the order of the file list.
3. Nothing that looks like a readme: one finding that asks for one.

pc recognises a file that looks like a readme by its name: it turns the name into lower case, removes spaces, `_`, `-` and `.`, and looks for `readme` in what is left. `_README.txt`, `readme.md`, `Read_Me (1).docx` and `read-me-old.md` all look like a readme. Only files at the top level count, not folders. This rule is built in; it is not a setting.

The finding names the readme names of the rule:

```text {title="finding, one file looks like a readme"}
No README.md, README.txt or README.html at the top level. Found '_README.txt'; rename it or add a new file.
```

```text {title="finding, several files look like a readme"}
No README.md, README.txt or README.html at the top level. Found '_README.txt', 'readme_old.md'; rename one or add a new file.
```

```text {title="finding, nothing looks like a readme"}
No README.md, README.txt or README.html at the top level. Please add one.
```

## ReadMeContainsTOC

Reports files that the readme does not mention. It takes no parameters and reads only a valid readme, as `HasReadme` defines it. A file that only looks like a readme is an ordinary file for this check. A `README.html` is searched as raw text, like the other readmes.

For each collected file and folder, pc takes the name without its extension and looks for that text in the readme. `profiles_2024.csv` counts as mentioned when the readme contains `profiles_2024`. The comparison is exact: upper and lower case matter. Only the name is compared, not the folder a file is in.

```text {title="finding"}
The ReadMe's table of contents is incomplete; 2 files and folders are not listed: 'notes.txt', 'raw.zip'.
```

The finding gives the number of files and folders not listed and names up to 10 of them, then says how many more there are: `… 'notes.txt' and 75 more.`

- If the package has no valid readme, this check reports nothing. `HasReadme` reports the missing readme.
- Members of archives are not compared.
- A file whose name starts with a dot and has no other dot, such as `.gitignore`, is looked for by its full name.

## Warnings and errors {#warnings-and-errors}

When a check cannot do all its work, it says so in the result: a **warning** when a limit was reached or pc cannot read this kind of content, an **error** when something failed. [Output format](../output/#warnings-and-errors) explains the two kinds and their types. The numbers in the sentences come from the settings. The examples use the built-in values; `maxFolderDepth` and `maxFileCount` have none, so they use the values of the demo configuration (5 and 10000).

The sentence starts with what was not checked: `Content scan` is `IsFreeOfKeywords`, `Secrets scan` is `IsFreeOfSecrets`, `Publisher check` is `IsNotPublisherPDF`, `Table-of-contents check` is `ReadMeContainsTOC`, `Member-name checks` are the name checks on the members of an archive. A check that stops on an internal error is named itself. `Folder contents`, `All checks` and `Resource` come from the scan of the local folder or the CKAN package. Some examples:

```text {title="warnings"}
Content scan skipped: binary file.
Content scan skipped: larger than maxFileSize (20 MiB).
Content scan skipped: PDF has more pages than maxPDFPages (40).
Content scan incomplete: more members than maxArchiveMemberCount (1000); the remaining members were not scanned.
Secrets scan skipped for 3 files: the scanner took longer than timeoutSeconds (2 min).
Table-of-contents check skipped: the ReadMe is larger than maxFileSize (20 MiB).
Member-name checks incomplete: more members than maxArchiveMemberCount (1000); later names were not checked.
Member-name checks incomplete: unpacked data larger than maxUnpackedSize (2 GiB); later names were not checked.
Folder contents skipped: deeper than maxFolderDepth (5).
All checks incomplete: more files than maxFileCount (10000); the remaining files were not checked.
All checks skipped: no files found in the package.
Resource skipped: 'DOI of the paper' is not an uploaded file (a link, for example).
```

```text {title="errors"}
Content scan failed: the file could not be read.
Content scan failed: the archive is corrupt or not a valid archive.
Content scan failed: the PDF reader is not available (retry later).
Secrets scan failed: the scanner stopped with an error.
Secrets scan failed for 3 files: a temporary copy could not be written (retry later).
Publisher check incomplete: the file could not be read; only its name was checked.
Table-of-contents check failed: the ReadMe could not be read.
Member-name checks failed: the archive is corrupt or not a valid archive.
Member-name checks incomplete: the archive is damaged; later names were not checked.
Member-name checks incomplete: unpacking stopped before the end of the archive; later names were not checked.
HasOnlyASCII failed: internal error in the check.
Folder contents failed: the folder could not be read.
All checks failed: the file could not be read.
```

[Output format](../output/#types) lists every type, with the list it is in.

## MetadataField: CKAN metadata {#metadata}

Checks one field of the CKAN package, or of every resource of the package, against one condition. Each rule checks one thing, so each can have its own priority and its own `message`. pc has no built-in metadata rules: without a `MetadataField` rule it checks no metadata. A local folder has no metadata, so these rules do nothing there.

```toml {title="pc.toml"}
[[rule]]
name     = "title-set"
check    = "MetadataField"
priority = "must"
  [rule.params]
  level    = "package"
  field    = "title"
  required = true

[[rule]]
name     = "resource-formats"
check    = "MetadataField"
priority = "should"
message  = "Save each resource in an open format."
  [rule.params]
  level  = "resource"
  field  = "format"
  one_of = ["CSV", "TXT"]
```

| Parameter | Meaning |
|---|---|
| `level` | `"package"` for the package, `"resource"` for every resource. |
| `field` | The name of a top-level field as CKAN returns it, for example `title` or `private`. |

The field can hold a text, a number, `true`/`false` or a list of texts. Each text of a list is one value; a number or `true`/`false` is read as it is written, for example `3` or `false`. Spaces at the start and end are removed, and empty values are left out. A field has no value when it is missing, `null`, empty, an object or a list without texts, such as CKAN's `tags` (a list of objects). A rule on a field name that CKAN does not return, for example a typo, therefore passes every condition except `required`: check the field names against your portal's API.

A rule has exactly one condition:

| Condition | The rule finds | With `ignoreCase = true` |
|---|---|---|
| `required = true` | a field without a value | not allowed |
| `equals = "x"` | a value that is not exactly `x` | case does not count |
| `one_of = ["a", "b"]` | a value that is not in the list | case does not count |
| `matches = 'regex'` | a value the pattern does not match | case does not count |
| `first_matches = 'regex'` | a first value the pattern does not match | case does not count |
| `date_passed = true` | a value that is not a date, or a date in the future | not allowed |

A field without a value passes every condition except `required`. So "set, and public" takes two rules. The patterns are regular expressions like those of `include`: they match anywhere in the value unless you anchor them with `^` and `$`. `date_passed` reads dates like `2026-05-01` or `2026-05-01T10:00:00`. `include`, `exclude`, `scope` and `subject` are not allowed: the rule reads no files.

The finding names the package or the resource and the field. The rule's `message` is shown with it:

```text {title="findings"}
package "my-data", field "title": required, but not set
resource "results.xlsx", field "format": must be one of "CSV", "TXT", got: XLSX
package "my-data", field "author": invalid format: Smith
package "my-data", field "author": invalid format of the first value: Smith, John
package "my-data", field "release_date": date not yet passed: 2999-01-01
package "my-data", field "release_date": not a recognized date: next spring
```

Plain CKAN has no date field for `date_passed`: `release_date` stands for a date field of your portal.

The findings are in the `metadata` block of the JSON. The package and each resource get an entry there only when they have a finding. `pc.toml.example` has example rules for one portal's fields; adapt them to your own.
