# PC - Package Checker

This program aims to improve the quality of data publications by running a few
simple tests to ensure best practices for publishing data are being followed.

Checks are run by file / repository (data package):

**By file:**
- HasOnlyASCII (for filenames)
- HasNoWhiteSpace (for filenames inside archives only; CKAN replaces spaces in
  resource names on download)
- IsFreeOfKeywords (file contents); text files, PDF, `.xlsx` and `.docx` are supported
- IsValidName (nonsense files, e.g. `.Rhistory`)
- HasFileNameSpecialChars (``~!?@#$%^&*`;,'"()<>[]{}``)
- IsFileNameTooLong (>maxLength bytes, default 64)
- IsNotPublisherPDF (publisher's article PDF: DOI in its metadata or a download name; off without a rule)

**By repository:**
- HasReadme (README.md, README.txt or README.html exists at the top level of the repository)
- ReadMeContainsTOC (readme mentions each file contained in the repository)
- IsFreeOfSecrets (file contents); credentials, tokens and private keys, found by the
  [betterleaks](https://github.com/betterleaks/betterleaks) scanner, a separate program
  that the Docker images contain. One scan for the whole package; the findings are
  listed per file. Off without a rule.

**By CKAN metadata:**
- MetadataField (one field of the CKAN package or of every resource against one
  condition; no metadata is checked without a rule)

Archives (`.zip`, `.tar`, `.tar.gz`, `.tgz`, `.7z`) are also supported: file-name checks
run on the contained file list, and file contents are scanned (IsFreeOfKeywords,
IsFreeOfSecrets) within configurable size/memory limits.

Files are discovered via **collectors**:
- `LocalCollector` - reads files from the local file system.
- `CkanCollector` - resolves a CKAN package by name via the CKAN API, then reads
  the resource files locally from the CKAN FileStore. The binary must run where
  the FileStore is readable (the CKAN server or a machine with the mount).

![Recording of the pc terminal view on the demo package: a scan runs; the Files list shows each file with its number of findings; the cursor moves onto an archive and Space unfolds its members; then the details, the checks, rules and warnings views and the summary.](docs/static/img/tui.gif)

*`pc -location DIR` on the demo package: the scan, the files with their findings, an archive unfolding its members, the checks and rules views and the summary.*

## Ways to run

| Way | What it is | Reads PDFs with | How |
|---|---|---|---|
| `pc`, released file | The command-line tool (terminal view, JSON, plain or HTML output). One file for Linux, macOS or Windows; nothing else to install. | pdfium as WebAssembly, inside the file | [Releases](https://github.com/eawag-rdm/pc/releases), or build it (below) |
| `pc-server`, released file | The HTTP server a data portal calls (`POST /api/v1/analyze`, `/health`, `/ready`). One file; nothing else to install. | pdfium as WebAssembly, inside the file | [Server](docs/content/docs/server.md) |
| Server image | `pc-server` in Docker, published for every release in the GitLab container registry and as `ghcr.io/eawag-rdm/pc`. | native pdfium: PDFs are read about twice as fast, with half the memory | [Ready-made images](docs/content/docs/deployment.md#ready-made-images) |
| Command-line image | `pc` in Docker. You build it with one command: `docker build --target cli -t pc-cli .` | native pdfium, with the same gain | [Command-line image](docs/content/docs/getting-started.md#command-line-image) |

All four run the same checks and give the same results; only the speed and memory use of PDF
reading differ. The images also contain the secrets scanner betterleaks, which the released files
need as a separate program. A build with native pdfium without Docker is described under
[Native pdfium without Docker](docs/content/docs/deployment.md#native-pdfium-without-docker).

To build from source (Go 1.26.11), the command-line tool:

```bash
go build -ldflags="-s -w" -o pc .
cp pc.toml.example pc.toml       # then edit
./pc -location ./my-data         # or a CKAN package name, depending on the collector
```

and the server:

```bash
go build -o pc-server ./cmd/pc-server
./pc-server -config ./pc.toml
```

## Configuration

Both binaries share one `pc.toml` (template: `pc.toml.example`):

- `[general]` - scan/memory limits (both)
- `[[rule]]` - one named instance of a check: `name`, `check`, and
  `include`/`exclude` **regex** patterns selecting the files it runs on (both);
  optional `priority` (`must` / `should` / `recommended`, default `should`), `message`,
  `scope`, `subject`, `ignoreCase`, `enabled` and `[[rule.params]]`. See docs: [Rules](docs/content/docs/rules.md).
  A rule for `IsFreeOfKeywords`, `IsValidName` and `HasReadme` is required; one
  for `IsFreeOfSecrets` is optional and turns on the betterleaks secret scan
  (the CLI needs the scanner on PATH or a path given in `binary`; the Docker
  image ships it).
- `[collector.*]` - collector settings; the CKAN URL, the token and the FileStore
  path live in `[collector.CkanCollector]` (both; the server ignores the token and
  uses the token of each request)
- `[operation.main]` - which collector the CLI uses (CLI only)
- `[server]` + `[server.smtp]` - listen address, rate limits, timeouts, CORS
  allow-list and optional admin email alerts (server only; the CLI also uses
  `ckanRequestTimeoutSeconds` for its call to CKAN)

Both binaries validate their configuration at startup and refuse to start with
a clear error when a required section or key is missing or wrong-typed.

**The detailed guide for running and configuring both - CLI flags, TUI over
SSH, all server endpoints, error codes and the full `[server]` reference - is
in the documentation under [docs/content/docs/](docs/content/docs/): [CLI](docs/content/docs/cli.md), [configuration](docs/content/docs/configuration.md), [rules](docs/content/docs/rules.md), [checks](docs/content/docs/checks.md), [output format](docs/content/docs/output.md) and [server](docs/content/docs/server.md).**

`docs/` is a Hugo site: `cd docs && hugo --minify` builds it into `docs/public/`, `hugo server` previews it.

## Production deployment (server)

The server speaks plain HTTP and is designed to run behind nginx with HTTPS
termination, packaged via the provided `Dockerfile` / `docker-compose.yml`
(read-only FileStore mount, configurable UID/GID). The image reads PDFs with
native pdfium; every release tag also publishes it to the GitLab container
registry and to `ghcr.io/eawag-rdm/pc`. See
[docs/content/docs/deployment.md](docs/content/docs/deployment.md).

## Licence

pc is under the licence in `LICENSE`. The licences of the software it contains are shipped with
every release and image; see [Licences](docs/content/docs/deployment.md#licences).

## Testing

```bash
go test ./...
scripts/gate/fast.sh    # formatting, code rules, static checks, short tests (under half a minute)
scripts/gate/full.sh    # the fast gate, then all tests, the race detector and the Windows build
scripts/gate/full.sh --without-fast    # the same without the fast gate, right after it passed
git config core.hooksPath scripts/hooks    # once per clone: fast gate at a commit, full gate at a merge
```

A fast-forward merge runs neither hook: run `scripts/gate/full.sh` by hand before it.

Both pipelines run `scripts/gate/full.sh` in their test job, so a release tag with any gate
finding builds no release. The gates run only inside a git checkout; elsewhere they stop with
`not in a git checkout`.

The gates need `staticcheck` and `deadcode`, in the versions the pipelines use
(`go install honnef.co/go/tools/cmd/staticcheck@v0.8.2`,
`go install golang.org/x/tools/cmd/deadcode@v0.53.0`).
