---
title: "Getting started"
weight: 10
lede: "Choose how to run pc, create a configuration file and scan a first folder. This takes about five minutes."
---

## Ways to run pc

| Way | What it is | Reads PDFs with | How |
|---|---|---|---|
| `pc`, released file | The command-line tool, for a folder or a CKAN package. One file for Linux, macOS or Windows; nothing else to install. | pdfium as WebAssembly, inside the file | [Releases](https://github.com/eawag-rdm/pc/releases), or [build it](#build) |
| `pc-server`, released file | The HTTP server that a data portal calls. One file; nothing else to install. | pdfium as WebAssembly, inside the file | [Server](../server/) |
| Server image | `pc-server` in Docker, published for every release in the GitLab container registry and as `ghcr.io/eawag-rdm/pc`. | native pdfium: PDFs are read about twice as fast, with half the memory | [Ready-made images](../deployment/#ready-made-images) |
| Command-line image | `pc` in Docker. You build it with one command: `docker build --target cli -t pc-cli .` | native pdfium, with the same gain | [Command-line image](#command-line-image) |

All four run the same checks and give the same results; only the speed and memory use of PDF reading differ. The images also contain the secrets scanner betterleaks, which the released files need as a separate program. You can also build `pc` or `pc-server` with native pdfium yourself, without Docker: see [Native pdfium without Docker](../deployment/#native-pdfium-without-docker).

## What you need

- **Go 1.26.11 or newer**, only to build the programs from source. pc has no other build dependency.
- **A terminal.** The default view of `pc` is interactive.
- **betterleaks**, only if you want the secrets scan on the command line. It is a separate program that must be on your `PATH`. The Docker image of the server already contains it. See [IsFreeOfSecrets](../checks/#isfreeofsecrets).

## Build

Get the source and build the command-line tool from the top folder of the repository:

```bash
git clone https://github.com/eawag-rdm/pc.git
cd pc
go build -ldflags="-s -w" -o pc .
```

This writes one file, `pc`, into the current folder. The flags `-s -w` only make the file smaller.

The released programs and this build read PDFs with pdfium compiled to WebAssembly, so they need nothing else. A build with native pdfium is faster but needs a C compiler and the pdfium library; see [Native pdfium without Docker](../deployment/#native-pdfium-without-docker).

## Command-line image

The command-line image holds `pc` with native pdfium, which reads PDFs about twice as fast as the build above, and the secrets scanner `betterleaks`. You need nothing but Docker. Docker Desktop on Windows and macOS runs it too.

Build it in the top folder of the repository:

```bash
docker build --target cli -t pc-cli .
```

Then go to the folder that holds your `pc.toml` (see [Create the configuration](#create-the-configuration)) and your data folder, here `my-data`. This opens the terminal view:

```bash
docker run --rm -it --user "$(id -u):$(id -g)" -v "$PWD:/data" pc-cli -location my-data
```

This writes an HTML report instead:

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/data" pc-cli -location my-data -no-tui -html report.html
```

- `-v "$PWD:/data"` makes the current folder the working folder of pc in the container. pc finds `./pc.toml` there, and the report is written there. pc sees only this folder, so the data must be inside it.
- `--user "$(id -u):$(id -g)"` runs pc as you, so the report belongs to you.
- `-it` gives the terminal view a terminal. `-plain` and `-json` print the result instead and need no `-it`. With `-html` or `-json-file`, add `-no-tui`.
- In Windows PowerShell, write `${PWD}` instead of `$PWD` and leave out `--user`. Without `--user`, pc runs as root inside the container.

The server is a second program in the same repository. You need it only if another program should call pc over HTTP:

```bash
go build -o pc-server ./cmd/pc-server
```

## Create the configuration

pc reads all its settings from one TOML file. Start from the template:

```bash
cp pc.toml.example pc.toml
```

The template works as it is for a local folder. Three settings in it are worth knowing before the first run:

- `maxFolderDepth = 0` under `[collector.LocalCollector]` means that pc looks only at the files at the top level of the folder. Each subfolder gets a warning that its contents were skipped. Set it to the number of levels pc should go down.
- The rule `secret-scan` has `enabled = false`. The secrets scan is off until you remove that line or set it to `true`.
- The `MetadataField` rules are examples for one portal's fields. Adapt them to your portal, or delete them, before you scan a CKAN package. See [Metadata rules](../configuration/#metadata-rules).

[Configuration](../configuration/) explains every section of the file.

## Scan a folder

```bash
./pc -location ./my-data
```

pc reads `./pc.toml`, scans the folder and opens the terminal view. Use the arrow keys to move through the findings and `Q` to quit. The keys are listed under [Terminal view](../output/#terminal-view).

To get the result as text on stdout, add `-plain`:

```bash
./pc -location ./my-data -plain
```

## Try it on the demo package

The repository contains a small package with typical problems, in `docs/demo/demo-package`, and a configuration for it, in `docs/demo/demo.toml`. That configuration turns the secrets scan on, so this run needs `betterleaks`.

```bash
cd docs/demo
../../pc -config demo.toml -location demo-package -plain
```

This is the output:

{{< demo file="plain.txt" title="output" >}}

## How to read the result

- A **finding** is something a check reports, for example a space in a file name. Each finding belongs to a file, to an archive member (written `raw.zip > ctd/export_log.txt`) or to the package as a whole.
- A **warning** means that pc left something unchecked, or checked it only in part: a limit was reached, or pc cannot read this kind of content, for example a PDF without text or an archive that unpacks to more than the limit. The sentence gives the reason. A file with a warning is not counted as clean.
- An **error** means that something failed while pc read or checked a file, for example a file that could not be read. A file with an error is not counted as clean either.
- **Rules** are the names from `pc.toml`. Each finding names the rule that produced it. If a rule has a `message`, pc prints it under "What the rules mean".
- The **priority** in square brackets, such as `[Must fix]`, says how urgent a finding is. Each rule sets it in `pc.toml`.

pc exits with status 0 when the scan completed, also when it found problems. See [exit codes](../cli/#exit-codes).

## Where to go next

- [CLI](../cli/): all flags, and how to scan a CKAN package.
- [Rules](../rules/): choose which files a check runs on and what the depositor is told.
- [Server](../server/): run pc as a backend for a web frontend.
