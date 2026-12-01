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
| `maxArchiveFileSize` | 10 MiB | 10 MiB | Largest archive member that is unpacked and read. Also the cap on the text extracted from one PDF. |
| `maxUnpackedSize` | 2 GiB | 2 GiB | Most data unpacked from one archive. `0` means 2 GiB. |
| `maxArchiveMemberCount` | 1000 | 1000 | Most members per archive. `0` means 1000, not "no limit". |
| `maxPDFPages` | 10 | 10 | A PDF with more pages is skipped whole. `0` means 10. |
| `maxPDFFileSize` | 1 MiB | 1 MiB | A larger PDF is not read at all. `0` means 1 MiB. |
| `maxContentScanFileSize` | 20 MiB | 1 GiB | A larger file is not read for the keyword check or the secrets scan. `0` means 20 MiB. |
| `maxCores` | 4 | 4 | CPU cores pc may use. `0` means 4. |
| `summaryIntroText` | a standard text | the same text | First paragraph of the copy-and-paste summary in the terminal view. `""` leaves it out. |
| `summaryMaxIssuesBeforeTruncation` | 5 | 5 | The summary shows this many findings of a group, then "... and X more". |
| `summaryMinGroupSizeForTruncation` | 3 | 3 | Groups smaller than this are never shortened. |

```toml {title="pc.toml.example"}
[general]
maxArchiveFileSize = 10485760
maxUnpackedSize = 2147483648
maxArchiveMemberCount = 1000
maxPDFPages = 10
maxPDFFileSize = 1048576
maxContentScanFileSize = 1073741824
maxCores = 4
```

### PDF limits

`maxPDFFileSize` and `maxPDFPages` decide whether a PDF is read at all. A PDF over either limit is skipped whole, and the skip message names the limit. pc never reports on half a PDF.

The defaults are low: 1 MiB and 10 pages. Longer reports are not checked with them. Raise the limits if your packages contain longer PDFs. Reading more pages costs more CPU time in proportion.

Reading the text of an accepted PDF is capped at `maxArchiveFileSize` bytes of text. Longer text is cut there; the part before the cut is scanned and the cut is reported.

Other PDFs that are skipped with their own reason: files without text (scans), files that cannot be parsed, and files that take more than 30 seconds.

### Archive limits

pc opens `.zip`, `.tar`, `.tar.gz`, `.tgz` and `.7z`. The extension is matched without regard to case.

- A member larger than `maxArchiveFileSize` is not read. Its name is still checked.
- pc counts the data it unpacks from one archive. Before that count would pass `maxUnpackedSize`, the scan of the archive stops: what was found so far is kept, and one note says the remaining members were not scanned. A `.zip` or `.tar` counts the members pc reads; a `.tar.gz` counts every byte it decompresses, skipped members included; a `.7z` counts every member up to the one it reads, because reading a member decodes the members before it. The parts inside an `.xlsx` or `.docx` member count too. A sparse member of a `.tar.gz` counts at its full size, holes included, so one larger than `maxUnpackedSize` stops the scan even when it would not be read.
- An archive with more than `maxArchiveMemberCount` members: the content scan stops at the limit and keeps what it found so far. The name checks do not run on a `.zip`, `.tar` or `.7z` with more members. A `.tar.gz` whose content a keyword rule scans is listed during that scan: its first `maxArchiveMemberCount` member names are checked, and a note says the rest were not.
- A damaged tar archive is read up to the damage.
- The member names of a `.tar.gz` are read by unpacking it, under the same limit: the names before the stop are checked, and a note says the rest were not. A member count alone would not stop an archive that unpacks to a huge size.
- A `.tar.gz` larger than `maxContentScanFileSize` is not opened at all: neither its content nor its member names are checked, and each of the two gets its own note.
- A PDF inside an archive must pass the same two PDF limits. All PDFs of one archive together may take 120 seconds; after that the remaining PDFs are skipped.
- A member that cannot be read is reported and the scan goes on with the next one.

Each of these cases is reported as a skip.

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
- a value of the wrong type in `[general]`, for example `maxArchiveFileSize = "10MB"`;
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
