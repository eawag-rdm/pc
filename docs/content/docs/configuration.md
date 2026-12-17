---
title: "Configuration"
weight: 30
lede: "pc reads all settings from one TOML file, `pc.toml`. The command-line tool and the server read the same file."
---

## The file

Start from the template in the repository and edit the copy:

```bash
cp pc.toml.example pc.toml
```

`pc` reads `./pc.toml` unless you pass `-config PATH`. `pc.toml` is in `.gitignore`, because the live file can hold a CKAN token. `pc.toml.example` is the tracked template and lists every key with a comment.

## Sections

| Section | Used by | Purpose |
|---|---|---|
| `[general]` | both | Limits for reading file contents, CPU cores, and the text of the summary. |
| `[[rule]]` | both | The check rules, the [metadata rules](#metadata-rules) included. One table per rule. See [Rules](../rules/). |
| `[collector.LocalCollector]` | CLI | How pc walks a local folder. |
| `[collector.CkanCollector]` | both | CKAN address, token, TLS verification and the path of the file store. |
| `[operation.main]` | CLI | Which collector the CLI uses. |
| `[server]`, `[server.smtp]` | server | Listen address, rate limits, timeouts, cache and alert mails. See [Server](../server/#server-settings). The CLI uses only `ckanRequestTimeoutSeconds`, for its call to CKAN. |

## [general] {#general}

These limits apply to the keyword check and to the secrets scan. They exist so that one large file or a crafted archive cannot use up memory or time. A file over a limit is not read. It gets a warning that names the limit, and it is not counted as clean.

Sizes are in bytes. The column "Built-in" is the value pc uses when the key is missing.

| Key | Built-in | Meaning |
|---|---|---|
| `maxFileSize` | 20 MiB | Largest file whose content is read, at the top level and in archives. A larger one is skipped; its name is still checked. Archives themselves fall under the package totals instead. |
| `maxUnpackedSize` | 2 GiB | Most data unpacked from one archive. |
| `maxMemory` | 1 GiB | Memory for file content held at once, for the whole run. It must hold one PDF and its worker process (about 112 MiB at the default PDF limits, about 149 MiB with a secrets rule). See [Memory](#memory). |
| `maxSizeZip`, `maxSize7z`, `maxSizeTar`, `maxSizeTarGz` | 5 GiB, 1 GiB, 5 GiB, 500 MiB | Package totals: size on disk of all archives of one type whose content is scanned (`maxSizeTarGz` also covers `.tgz`). See [Package totals](#package-totals). |
| `maxArchiveMemberCount` | 1000 | Most members per archive. |
| `maxPDFPages` | 40 | A PDF with more pages is skipped whole. |
| `maxPDFFileSize` | 5 MiB | A larger PDF is not read at all. |
| `maxCores` | 4 | CPU cores pc may use. |
| `summaryIntroText` | a standard text | First paragraph of the copy-and-paste summary in the terminal view. `""` leaves it out. |
| `summaryMaxIssuesBeforeTruncation` | 5 | Lines shown per group of like lines (same folder, same message) before "... and X more". It shortens the findings, the warnings and the errors alike. |
| `summaryMinGroupSizeForTruncation` | 3 | Groups smaller than this are never shortened. |

For the limits above (not the summary keys), `0` means the built-in value, never "no limit". `pc.toml.example` sets `maxFileSize` to 1 GiB and `maxMemory` to 2 GiB; the other values are the built-in ones.

```toml {title="pc.toml.example"}
[general]
maxFileSize = 1073741824
maxUnpackedSize = 2147483648
maxMemory = 2147483648
maxSizeZip = 5368709120
maxSize7z = 1073741824
maxSizeTar = 5368709120
maxSizeTarGz = 524288000
maxArchiveMemberCount = 1000
maxPDFPages = 40
maxPDFFileSize = 5242880
maxCores = 4
```

### PDF limits

`maxPDFFileSize` and `maxPDFPages` decide whether a PDF is read at all. A PDF over either limit is skipped whole, and the warning names the limit. The PDF reader cannot read a PDF over 512 MiB, whatever `maxPDFFileSize` says: such a PDF is skipped too, and the warning names 512 MiB. Only the text cap per page below can cut a PDF short.

The defaults are 5 MiB and 40 pages. pc reads most journal papers with them. A longer report or a thesis is skipped. Raise the limits if your packages contain such PDFs. Reading more pages costs more CPU time in proportion.

pc reads up to 128 KiB of text from each page. The rest of a longer page is not scanned, and pc goes on with the next page. The file gets a warning that names the page: `Content scan incomplete: page 4 has more than 128 KiB of text; the rest of that page was not scanned.`

Other PDFs that are not scanned, each with its own reason: files without text (scans) and files that take more than 30 seconds get a warning, files that cannot be read get an error.

### Archive limits

pc opens `.zip`, `.tar`, `.tar.gz`, `.tgz` and `.7z`. The extension is matched without regard to case.

- A member larger than `maxFileSize` is not read. Its name is still checked.
- pc counts the data it unpacks from one archive. Before that count would pass `maxUnpackedSize`, the scan of the archive stops: what was found so far is kept, and one warning says the remaining members were not scanned. If the stop comes before any member was scanned, the warning says the scan was skipped. A `.zip` or `.tar` counts the members pc reads; a `.tar.gz` counts every byte it decompresses, skipped members included; a `.7z` counts every member up to the one it reads, because reading a member decodes the members before it. The parts inside an `.xlsx` or `.docx` member count too. A sparse member of a `.tar.gz` counts at its full size, holes included, so one larger than `maxUnpackedSize` stops the scan even when it would not be read.
- An archive with more than `maxArchiveMemberCount` members: the content scan stops at the limit and keeps what it found so far. pc checks the first `maxArchiveMemberCount` member names, folders included, and a warning says the later names were not checked.
- A damaged `.tar` or `.tar.gz` is read up to the damage: what comes before it is checked, names and content, and an error says the rest was not. Most damage is noticed, but a `.tar` cut off just after the end of a member looks complete, and the members after the cut are missing without a note. A `.zip` or `.7z` whose file list is damaged cannot be read at all.
- The member names of a `.tar.gz` are read by unpacking it, under the same limit: the names before the stop are checked, and a warning says the rest were not. A member count alone would not stop an archive that unpacks to a huge size. When a keyword rule reads the archive, the text pc takes out of `.docx`, `.xlsx` and PDF members counts too, so the names can stop earlier than without such a rule.
- A PDF inside an archive must pass the same two PDF limits. All PDFs of one archive together may take 120 seconds; after that the remaining PDFs are not scanned. pc reads several PDFs of one archive at the same time, one per PDF worker process (up to four). The 120 seconds are the sum of their read times, so they can be used up sooner on the clock.
- A member that cannot be read gets an error, and the scan goes on with the next one.

A limit that stops the work gives a warning. A damaged archive or a member that cannot be read gives an error. The sentence says `skipped` when nothing of the member or archive was checked, `failed` when something went wrong and nothing of it was checked, and `incomplete` when a part was checked and the rest was not. For example:

```text {title="warnings"}
Content scan skipped: larger than maxFileSize (20 MiB).
Content scan skipped: unpacked data larger than maxUnpackedSize (2 GiB).
Content scan incomplete: unpacked data larger than maxUnpackedSize (2 GiB); the remaining members were not scanned.
```

```text {title="errors"}
Content scan failed: the member could not be read.
Content scan incomplete: the archive is damaged; members after the damage were not scanned.
```

### Package totals

The four keys `maxSizeZip`, `maxSize7z`, `maxSizeTar` and `maxSizeTarGz` limit how much of a package's archives pc opens, by size on disk, per type. Before the scan starts, pc goes through the archives in path order and adds up their sizes per type. An archive that would pass its type's total is not scanned; a later, smaller one may still fit. Only archives whose content a check would read count, and a `.tar.gz` also when only its names are checked.

An archive over its total gets one warning. It names no check, because the limit stops the work, not a check. The member names of a `.zip`, `.7z` or `.tar` are still checked, unless the archive cannot be listed. A `.tar.gz` gets no name checks either, because listing it means unpacking it:

```text {title="warnings"}
Content scan skipped: the zip archives of this package are larger than maxSizeZip (5 GiB) in total.
Content scan and member-name checks skipped: the tar.gz archives of this package are larger than maxSizeTarGz (500 MiB) in total.
```

### Memory {#memory}

`maxMemory` bounds the file content pc holds in memory at once, for the whole run. With a secrets rule on, a quarter of `maxMemory` is kept for the secrets scan's copies; the rest is the memory for files. Before pc reads a file, it reserves what the read may need, and gives it back when the checks on it are done. When the memory is in use, the next file waits; the result does not change.

A top-level text file reserves 5 MiB (a file over 1 MiB is read in pieces), a text member of an archive four times its size, a PDF its size plus 384 KiB per page of `maxPDFPages` plus its worker process, and a `.docx` or `.xlsx` three times the unpacked size of its parts, plus its own size in an archive. So the largest text member that can be read is a quarter of the memory for files. For an `.xlsx` every part counts, for a `.docx` the parts pc reads. Its text is capped at the unpacked size of those parts. In a `.zip` or `.7z`, each member also counts the archive's file list, about 0.4 KiB per file in the archive (about 40 MiB for 100,000 files), and so do the name checks of a `.zip`. An archive whose file list alone needs all the memory for files is not scanned. A text file saved as UTF-16 outside archives also reserves two and a half times its size while it is decoded: with a secrets rule on for its copy, and in the readme check for a UTF-16 readme.

A file that needs more than the memory for files is skipped, whatever its kind. The warning at 1 GiB with a secrets rule on:

```text {title="warning"}
Content scan skipped: needs more memory than maxMemory allows (768 MiB).
```

pc does not start when one PDF of the largest allowed size and page count, with its worker process, could not fit in the memory for files. One PDF needs 6 × `maxPDFFileSize`, plus 55 MiB, plus 674 KiB per page of `maxPDFPages`. With the defaults (5 MiB, 40 pages) that is about 112 MiB: `maxMemory` must be at least that, or about 149 MiB with a secrets rule. Inside a `.zip` or `.7z` with very many files, the archive's file list counts too, so a PDF there can still be skipped for memory.

pc also sets Go's soft memory limit to `maxMemory` plus 256 MiB, unless the environment variable `GOMEMLIMIT` is set. The secrets scanner is a separate process: its memory is not part of `maxMemory`. A PDF worker process counts toward `maxMemory` while it reads a PDF. A worker that has been idle for a second or longer is ended when another read has to wait for memory.

### maxCores

`maxCores` is an upper bound for pc itself. pc uses the lowest of `maxCores`, the `GOMAXPROCS` environment variable and what the machine or container allows. A missing key means 4, not "all cores": on a 16-core machine pc uses 4 cores unless you raise the value.

pc fixes the number of cores when it starts. If a container's CPU quota changes later, pc does not follow it.

The secrets scanner is a separate process. It may use `maxProcs` cores from its rule, but never more than the `maxCores` you configured. PDF text is read in separate worker processes too: at most `min(4, maxCores)`, with one core each. Together, pc, its PDF workers and the scanner use about `maxCores` cores. For short moments, they can use up to twice `maxCores`.

## Collectors

A collector produces the list of files to check.

### LocalCollector

```toml
[collector.LocalCollector]
attrs = {includeFolders = false, maxFolderDepth = 0, maxFileCount = 10000}
```

| Key | Meaning |
|---|---|
| `maxFolderDepth` | How many levels of subfolders pc enters. With `0`, pc looks at the files at the top level only. With `1` or more, pc enters subfolders down to that level. A folder one level further down is still listed, so its name is checked, but pc does not enter it. Each folder pc does not enter gets a warning, for example `Folder contents skipped: deeper than maxFolderDepth (1).`, and the files in it are not checked. With `0` the top-level folders get this warning, but their names are not checked. The CLI flag `-depth N` overrides it for one run. |
| `maxFileCount` | pc stops collecting after this many entries. `0` means no limit. When pc stops, the package gets a warning: `All checks incomplete: more files than maxFileCount (10000); the remaining files were not checked.` |
| `includeFolders` | Old switch. `true` means unlimited depth. If `maxFolderDepth` is set, it wins. |

A folder that pc cannot read gets an error, `Folder contents failed: the folder could not be read.` A file that pc cannot open, for example for lack of permission, is still listed and its name is checked; each check that reads its content gives its own error, such as `Content scan failed: the file could not be read.` or `Secrets scan failed: the file could not be read.` The error `All checks failed: the file could not be read.` comes only when pc could not look the file up while it listed the folder, for example because the file was deleted in that moment. pc goes on with the rest.

The demo configuration on this site uses `maxFolderDepth = 5`.

### CkanCollector

```toml
[collector.CkanCollector]
attrs = {url = "https://example.com", token = "", verify = true, ckan_storage_path = "/path/to/your/ckan/storage"}
```

| Key | Meaning |
|---|---|
| `url` | Base address of the CKAN instance. pc calls its Action API. |
| `token` | CKAN API token for the **CLI**. The server ignores it: it uses the token that comes with each request. |
| `verify` | `true` checks the TLS certificate of CKAN. |
| `ckan_storage_path` | Folder of the CKAN file store on this machine. pc reads uploaded resources from `resources/` below it. |

pc reads resource files from disk and never downloads them. It supports the default CKAN file store only. Cloud storage back ends such as S3 do not work, because the files are not on the local disk. A resource that is not an uploaded file, usually a link, is not checked; a warning on the package names it.

## [operation.main] {#operation-main}

```toml
[operation.main]
collector = "LocalCollector"
```

Sets the collector for the CLI: `LocalCollector` or `CkanCollector`. The server ignores this section and always uses the `CkanCollector`.

## Metadata rules {#metadata-rules}

For a CKAN package, rules of the check `MetadataField` test the package's metadata. Each rule tests one field of the package, or of every resource, with one condition. pc has no built-in metadata rules. `pc.toml.example` has examples for one portal's fields: adapt them to the fields of your portal, or delete them.

```toml {title="pc.toml"}
[[rule]]
name     = "license-cc-by"
check    = "MetadataField"
priority = "must"
message  = "Choose the licence CC BY."
  [rule.params]
  level  = "package"
  field  = "license_id"
  equals = "cc-by"
```

The conditions are `required`, `equals`, `one_of`, `matches`, `first_matches` and `date_passed`. [MetadataField](../checks/#metadata) explains each of them.

## What pc checks at start

pc checks the configuration before it scans anything. It does not start if it finds one of these:

- an unknown top-level table, for example the old `[test.<CheckName>]` tables;
- an unknown key in `[general]`, `[server]`, `[server.smtp]`, `[operation.main]`, a collector section or a collector's `attrs`, for example `maxCore` instead of `maxCores`;
- an operation other than `[operation.main]`, or a collector other than `[collector.LocalCollector]` and `[collector.CkanCollector]`;
- anything wrong inside a `[[rule]]`: see [What pc refuses to load](../rules/#what-pc-refuses-to-load);
- a missing rule for `IsFreeOfKeywords`, `IsValidName` or `HasReadme`;
- a retired key in `[general]` (`maxTotalArchiveMemory`, `maxContentScanFileSize`, `maxArchiveFileSize`). The message names the key that replaces it;
- a value of the wrong type in `[general]`, for example `maxFileSize = "10MB"`;
- a `maxMemory` too small for one PDF and its worker process (see [Memory](#memory));
- a negative size or count in `[general]`, or a negative `maxFolderDepth` or `maxFileCount` (`0` is allowed);
- a collector `attrs` value of the wrong type, for example `maxFileCount = 1.5` or `verify = "false"`;
- an `[operation.main]` `collector` other than `"LocalCollector"` or `"CkanCollector"`;
- a value of the wrong type in `[server]` or `[server.smtp]`. This stops the CLI too, although the CLI uses only `ckanRequestTimeoutSeconds` of these sections;
- a `ckanRequestTimeoutSeconds` of 0 or less in `[server]`. This stops the CLI too;
- for the server only: any other `[server]` value that is out of range, and a `timeoutSeconds` of the secrets scan that is longer than `requestTimeoutSeconds` in `[server]`.

pc reports all unknown keys at once. When there are none, it reports all wrong values at once.

To test a configuration, run a scan with it; the server checks its own settings only when it starts. An error names the faulty rule:

```json {title="output for a misspelled key in a rule"}
{
  "error": {
    "message": "Error loading config: failed to parse config file 'pc.toml': rule \"ascii-names\": unknown key \"subjekt\"",
    "type": "config_error"
  },
  "timestamp": "2026-11-27T12:02:46Z"
}
```
