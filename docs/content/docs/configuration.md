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
| `[[rule]]` | both | The check rules. One table per rule. See [Rules](../rules/). |
| `[collector.LocalCollector]` | CLI | How pc walks a local folder. |
| `[collector.CkanCollector]` | both | CKAN address, token, TLS verification and the path of the file store. |
| `[operation.main]` | CLI | Which collector the CLI uses. |
| `[server]`, `[server.smtp]` | server | Listen address, rate limits, timeouts, cache and alert mails. See [Server](../server/#server-settings). |

## [general] {#general}

These limits apply to the keyword check and to the secrets scan. They exist so that one large file or a crafted archive cannot use up memory or time. A file over a limit is not read. pc lists it as skipped, with the reason.

Sizes are in bytes. The column "Built-in" is the value pc uses when the key is missing. The column "Template" is the value in `pc.toml.example`.

| Key | Built-in | Template | Meaning |
|---|---|---|---|
| `maxFileSize` | 20 MiB | 1 GiB | Largest file whose content is read, at the top level and in archives. A larger one is skipped; its name is still checked. Archives themselves fall under the package totals instead. |
| `maxUnpackedSize` | 2 GiB | 2 GiB | Most data unpacked from one archive. |
| `maxMemory` | 1 GiB | 2 GiB | Memory for file content held at once, for the whole run. At least 64 MiB. See [Memory](#memory). |
| `maxSizeZip` | 5 GiB | 5 GiB | Package total: size on disk of all `.zip` archives whose content is scanned. See [Package totals](#package-totals). |
| `maxSize7z` | 1 GiB | 1 GiB | The same for `.7z`. |
| `maxSizeTar` | 5 GiB | 5 GiB | The same for `.tar`. |
| `maxSizeTarGz` | 500 MiB | 500 MiB | The same for `.tar.gz` and `.tgz`. |
| `maxArchiveMemberCount` | 1000 | 1000 | Most members per archive. |
| `maxPDFPages` | 10 | 10 | A PDF with more pages is skipped whole. |
| `maxPDFFileSize` | 1 MiB | 1 MiB | A larger PDF is not read at all. |
| `maxCores` | 4 | 4 | CPU cores pc may use. |
| `summaryIntroText` | a standard text | the same text | First paragraph of the copy-and-paste summary in the terminal view. `""` leaves it out. |
| `summaryMaxIssuesBeforeTruncation` | 5 | 5 | The summary shows this many findings of a group, then "... and X more". |
| `summaryMinGroupSizeForTruncation` | 3 | 3 | Groups smaller than this are never shortened. |

For every size and count, `0` means the built-in value, never "no limit".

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
maxPDFPages = 10
maxPDFFileSize = 1048576
maxCores = 4
```

### PDF limits

`maxPDFFileSize` and `maxPDFPages` decide whether a PDF is read at all. A PDF over either limit is skipped whole, and the skip message names the limit. pc never reports on half a PDF.

The defaults are low: 1 MiB and 10 pages. Longer reports are not checked with them. Raise the limits if your packages contain longer PDFs. Reading more pages costs more CPU time in proportion.

The text of one PDF is capped at 1 MiB per page of `maxPDFPages` (10 MiB with the default). Longer text is cut there; the part before the cut is scanned and the cut is reported.

Other PDFs that are skipped with their own reason: files without text (scans), files that cannot be parsed, and files that take more than 30 seconds.

### Archive limits

pc opens `.zip`, `.tar`, `.tar.gz`, `.tgz` and `.7z`. The extension is matched without regard to case.

- A member larger than `maxFileSize` is not read. Its name is still checked.
- pc counts the data it unpacks from one archive. Before that count would pass `maxUnpackedSize`, the scan of the archive stops: what was found so far is kept, and one note says the remaining members were not scanned. A `.zip` or `.tar` counts the members pc reads; a `.tar.gz` counts every byte it decompresses, skipped members included; a `.7z` counts every member up to the one it reads, because reading a member decodes the members before it. The parts inside an `.xlsx` or `.docx` member count too. A sparse member of a `.tar.gz` counts at its full size, holes included, so one larger than `maxUnpackedSize` stops the scan even when it would not be read.
- An archive with more than `maxArchiveMemberCount` members: the content scan stops at the limit and keeps what it found so far. The name checks do not run on a `.zip`, `.tar` or `.7z` with more members. A `.tar.gz` whose content a keyword rule scans is listed during that scan: its first `maxArchiveMemberCount` member names are checked, and a note says the rest were not.
- A damaged tar archive is read up to the damage.
- The member names of a `.tar.gz` are read by unpacking it, under the same limit: the names before the stop are checked, and a note says the rest were not. A member count alone would not stop an archive that unpacks to a huge size.
- A PDF inside an archive must pass the same two PDF limits. All PDFs of one archive together may take 120 seconds; after that the remaining PDFs are skipped.
- A member that cannot be read is reported and the scan goes on with the next one.

Each of these cases is reported as a skip, for example:

```text {title="skips"}
Skipped content scan of archive member: larger than maxFileSize (20971520 bytes).
Stopped content scan of archive: unpacked data exceeds maxUnpackedSize (2147483648 bytes); the remaining members were not scanned.
```

### Package totals

The four keys `maxSizeZip`, `maxSize7z`, `maxSizeTar` and `maxSizeTarGz` limit how much of a package's archives pc opens, by size on disk, per type. Before the scan starts, pc goes through the archives in path order and adds up their sizes per type. An archive that would pass its type's total is not scanned; a later, smaller one may still fit. Only archives whose content a check would read count, and a `.tar.gz` also when only its names are checked.

An archive over its total gets one note (check `ArchiveTotals`). The member names of a `.zip`, `.7z` or `.tar` are still checked. A `.tar.gz` gets no name checks either, because listing it means unpacking it:

```text {title="skips"}
Skipped content scan of archive: the zip archives of this package exceed maxSizeZip (5368709120 bytes) in total; member names were checked.
Skipped archive checks (member-name checks and content scan): the tar.gz archives of this package exceed maxSizeTarGz (524288000 bytes) in total.
```

### Memory {#memory}

`maxMemory` bounds the file content pc holds in memory at once, for the whole run. Before pc reads a file, it reserves what the read may need, and gives it back when the checks on it are done. When the memory is in use, the next file waits; the result does not change.

- A top-level text file reserves 5 MiB: a file over 1 MiB is read in pieces.
- A text member of an archive is read whole and reserves four times its size, so the largest one that can be read is a quarter of the memory for files.
- A PDF reserves its size plus 3 MiB per page of `maxPDFPages`.
- A top-level `.xlsx` or `.docx` reserves three times the size its parts declare. One whose parts declare more than a twelfth of `maxMemory` (85 MiB at 1 GiB) is not read, at the top level and in archives. For an `.xlsx` every part counts, for a `.docx` the parts pc reads. Its text is capped at that declared size.
- When a secrets rule is on, a quarter of `maxMemory` is set aside for the copies of the secrets scan, and the files get the rest.

A file that needs more than the memory for files is skipped. The first note is for 1 GiB with a secrets rule on, the second for a `.docx` at 1 GiB:

```text {title="skips"}
Skipped content scan of archive member: it needs more memory than the memory pool allows (805306368 bytes, from maxMemory).
Skipped content scan of file: container declares more data than allowed (89478485 bytes, from maxMemory).
```

pc does not start when one PDF of the largest allowed size and page count could not fit: `maxPDFFileSize` plus 3 MiB × `maxPDFPages` must not be more than the memory for files.

pc also sets Go's soft memory limit to `maxMemory` plus 256 MiB, unless the environment variable `GOMEMLIMIT` is set. The PDF worker processes and the secrets scanner are separate processes: their memory is not part of `maxMemory`.

### maxCores

`maxCores` is an upper bound for pc itself. pc uses the lowest of `maxCores`, the `GOMAXPROCS` environment variable and what the machine or container allows. A missing key means 4, not "all cores": on a 16-core machine pc uses 4 cores unless you raise the value.

pc fixes the number of cores when it starts. If a container's CPU quota changes later, pc does not follow it.

The secrets scanner is a separate process. It may use `maxProcs` cores from its rule, but never more than the `maxCores` you configured. While it runs, a machine can briefly use up to twice `maxCores`. The same holds for the PDF worker processes.

## Collectors

A collector produces the list of files to check.

### LocalCollector

```toml
[collector.LocalCollector]
attrs = {includeFolders = false, maxFolderDepth = 0, maxFileCount = 10000}
```

| Key | Meaning |
|---|---|
| `maxFolderDepth` | How many levels of subfolders pc enters. With `0`, pc looks at the files at the top level only and ignores subfolders. With `1` or more, pc enters subfolders down to that level. A folder one level further down is still listed, so its name is checked, but pc does not enter it. The CLI flag `-depth N` overrides it for one run. |
| `maxFileCount` | pc stops collecting after this many entries. `0` means no limit. |
| `includeFolders` | Old switch. `true` means unlimited depth. If `maxFolderDepth` is set, it wins. |

The demo configuration on this site uses `maxFolderDepth = 5`.

### CkanCollector

```toml
[collector.CkanCollector]
attrs = {url = "https://example.com", token = "", verify = true, ckan_storage_path = "/nfsmount/ckan/default"}
```

| Key | Meaning |
|---|---|
| `url` | Base address of the CKAN instance. pc calls its Action API. |
| `token` | CKAN API token for the **CLI**. The server ignores it: it uses the token that comes with each request. |
| `verify` | `true` checks the TLS certificate of CKAN. |
| `ckan_storage_path` | Folder of the CKAN file store on this machine. pc reads uploaded resources from `resources/` below it. |

pc reads resource files from disk and never downloads them. It supports the default CKAN file store only. Cloud storage back ends such as S3 do not work, because the files are not on the local disk.

## [operation.main] {#operation-main}

```toml
[operation.main]
collector = "LocalCollector"
```

Sets the collector for the CLI: `LocalCollector` or `CkanCollector`. The server ignores this section and always uses the `CkanCollector`.

## What pc checks at start

pc checks the configuration before it scans anything. It does not start if it finds one of these:

- an unknown top-level table, for example the old `[test.<CheckName>]` tables;
- an unknown key in `[general]`, `[server]`, `[server.smtp]`, `[operation.main]`, a collector section or a collector's `attrs`, for example `maxCore` instead of `maxCores`;
- an operation other than `[operation.main]`, or a collector other than `[collector.LocalCollector]` and `[collector.CkanCollector]`;
- anything wrong inside a `[[rule]]`: see [What pc refuses to load](../rules/#what-pc-refuses-to-load);
- a missing rule for `IsFreeOfKeywords`, `IsValidName` or `HasReadme`;
- a retired key in `[general]` (`maxTotalArchiveMemory`, `maxContentScanFileSize`, `maxArchiveFileSize`). The message names the key that replaces it;
- a value of the wrong type in `[general]`, for example `maxFileSize = "10MB"`;
- a `maxMemory` under 64 MiB, or one too small for one PDF (see [Memory](#memory));
- a negative size or count in `[general]`, or a negative `maxFolderDepth` or `maxFileCount` (`0` is allowed);
- a collector `attrs` value of the wrong type, for example `maxFileCount = 1.5` or `verify = "false"`;
- an `[operation.main]` `collector` other than `"LocalCollector"` or `"CkanCollector"`;
- a `timeoutSeconds` of the secrets scan that is longer than `requestTimeoutSeconds` in `[server]`;
- a value of the wrong type in `[server]` or `[server.smtp]`. This stops the CLI too, although the CLI does not use these sections;
- for the server only: a `[server]` value that is out of range.

pc reports all unknown keys at once. When there are none, it reports all wrong values at once.

To test a configuration, run a scan with it. An error names the faulty rule:

```json {title="output for a misspelled key in a rule"}
{
  "error": {
    "message": "Error loading config: failed to parse config file 'pc.toml': rule \"ascii-names\": unknown key \"subjekt\"",
    "type": "config_error"
  },
  "timestamp": "2026-11-27T12:02:46Z"
}
```
