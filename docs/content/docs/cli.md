---
title: "CLI"
weight: 20
lede: "`pc` is the command-line tool. It scans one folder or one CKAN package and shows the result in the terminal, as text, as JSON or as an HTML report."
---

## Synopsis

```bash
pc                                   # scan the current folder with ./pc.toml, terminal view
pc -config pc.toml -location DIR     # scan a local folder
pc -location my-ckan-package         # scan a CKAN package (needs the CkanCollector)
pc -location DIR -no-tui -json-file r.json -html r.html   # one scan, two files
pc -location DIR -depth 1 -plain     # top level and one level of subfolders
```

pc takes flags only. A word without a flag, as in `pc ./my-data`, is refused with exit status 2. Set the location with `-location`.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-config PATH` | `./pc.toml` | The configuration file. Without the flag, pc reads `pc.toml` in the current folder. If there is none, pc stops with an error. |
| `-location PATH_OR_NAME` | `.` | What to scan: a local folder, or the name of a CKAN package. Which of the two depends on the collector set in `[operation.main]`. |
| `-plain` | off | Print a text summary to stdout. Turns the terminal view off. |
| `-json` | off | Print the result as JSON to stdout. Turns the terminal view off. |
| `-html FILE` | none | Write an HTML report to `FILE`. Can be combined with any other output. |
| `-json-file FILE` | none | Write the JSON document that `-json` prints to `FILE`. Can be combined with any other output. |
| `-plain-file FILE` | none | Write the text summary that `-plain` prints to `FILE`. Can be combined with any other output. |
| `-depth N` | from the config | How deep a local scan goes into subfolders, for this run: `0` top level only, `N` levels down, `-1` unlimited. Overrides `maxFolderDepth` and `includeFolders`. Refused for a CKAN package. |
| `-no-tui` | off | Do not open the terminal view. |
| `-cpuprofile FILE` | none | Write a CPU profile, for developers. |
| `-memprofile FILE` | none | Write a memory profile, for developers. |
| `-help` | | Print the list of flags and exit. |
| `-version` | | Print the version, e.g. `pc {{< version >}}`, and exit. A build without a version stamp prints `pc dev`. |

Go's flag parser accepts one or two dashes: `-json` and `--json` are the same.

## Local folder or CKAN package

The configuration decides where pc gets the files from:

```toml
[operation.main]
collector = "LocalCollector"   # or "CkanCollector"
```

- With `LocalCollector`, `-location` is a folder on your machine. How deep pc goes into subfolders is set by `maxFolderDepth`; see [Collectors](../configuration/#collectors). `-depth N` overrides it for one run. A folder below the limit is listed with a warning, and the files in it are not checked.
- With `CkanCollector`, `-location` is the name of a CKAN package. pc asks the CKAN API for the list of resources and then reads the files from the CKAN file store on the local disk. A resource that is not an uploaded file, usually a link, is not checked; a warning on the package names it. For a CKAN package pc also checks the package metadata. `-depth` is refused here with a `collector_error`.

## The outputs

One scan gives one result. The flags choose how you see it. All outputs of one run come from the same scan, so they show the same findings.

| You run | You get |
|---|---|
| `pc -location DIR` | The terminal view (TUI). This is the default. |
| `pc -location DIR -plain` | A text summary on stdout. |
| `pc -location DIR -json` | The result as one JSON document on stdout. |
| `pc -location DIR -no-tui -html report.html` | An HTML report in `report.html`, and nothing on stdout. |
| `pc -location DIR -no-tui -json-file r.json -plain-file r.txt` | The JSON document in `r.json`, the text summary in `r.txt`, and nothing on stdout. |

Rules for combining them:

- `-plain` and `-json` cannot be used together. pc prints an error on stderr and exits with status 1.
- The file outputs `-html`, `-json-file` and `-plain-file` work with each other and with all others. `pc -json -html report.html` prints JSON and writes the report. For each file a line such as `HTML report generated: report.html` goes to stderr, so stdout still holds only the JSON.
- File outputs without `-no-tui`, `-plain` or `-json` open the terminal view and also write the files.
- `-no-tui` alone prints nothing. It exists for runs that only write files.

[Output format](../output/) describes each output in detail.

## What goes to stderr

stdout holds only the result. When pc stops with status 1, stdout holds instead a JSON object that names the error (see [exit codes](#exit-codes)). Lines for the person who runs pc go to stderr:

- For each file output, one line such as `HTML report generated: report.html`.
- When the terminal view did not run: the lines about the run as a whole, each starting with `Warning: `, and one line for each warning or error that has a system error text behind it. That line names the file as the result does, then the sentence, then the system's error text in brackets: `<file>: <sentence> (<system error>)`. A warning or error on the package is named `Repository`. These system error texts are in no output, only here.
- Wrong usage (status 2): the error and the list of flags. `-help` prints the list of flags too.
- `-json` together with `-plain`: one error line, status 1, no JSON object.

A run with the terminal view writes none of the lines of the second point, also not to stderr: the system error texts are then nowhere.

## Exit codes

| Status | When |
|---|---|
| 0 | The scan completed. This says nothing about findings: a package with 50 findings also exits 0. |
| 1 | Any error: the configuration does not load, a rule is faulty, the collector is unknown, the location cannot be read, the result cannot be written, or the scan was interrupted. Also `-json` together with `-plain`, and `-depth` for a CKAN package. |
| 2 | Wrong usage: an unknown flag, a word without a flag, or a `-depth` below `-1` or not a number. |

To find out whether a package has problems, read the output, for example `summary` in the JSON. Do not use the exit status for this.

On an error with status 1, pc prints a JSON object to stdout that names the cause. It does this with every output flag, also with `-plain`. This is what a missing folder gives:

```json {title="pc -config demo.toml -location nope -json"}
{
  "error": {
    "message": "path does not exist: nope",
    "type": "collector_error"
  },
  "timestamp": "2026-11-27T12:02:46Z"
}
```

| `type` | Cause |
|---|---|
| `config_error` | The configuration file cannot be read, or a rule is faulty. |
| `collector_error` | No or an unknown collector, a location that cannot be read, a CKAN error, or `-depth` for a CKAN package. |
| `scan_error` | The scan failed or was interrupted. With the terminal view also: you closed the view before the scan had finished, or a file output could not be written (message `HTML generation error: …`, `JSON generation error: …` or `plain text generation error: …`). |
| `html_error` | The HTML report could not be written, in a run without the terminal view. |
| `json_error` | The `-json-file` file could not be written, in a run without the terminal view. |
| `plain_error` | The `-plain-file` file could not be written, in a run without the terminal view. |
| `formatting_error` | The JSON could not be produced. |
| `tui_error` | The terminal view could not start, for example without a terminal. |

Three cases print plain text on stderr and no JSON object: the usage errors with status 2, `-json` together with `-plain`, and a `-cpuprofile` or `-memprofile` file that cannot be written.

What Ctrl-C (or `SIGTERM`) does depends on the moment:

- **While pc collects the list of files**, before the scan starts: the process ends at once, as any program does on that signal. There is no JSON object, and the exit status is the shell's status for a killed process, not 1.
- **During a scan without the terminal view:** pc stops the scan, removes its temporary files, prints a `scan_error` with the message `scan interrupted by a signal` and exits with status 1.
- **In the terminal view, before the scan has finished:** Ctrl-C closes the view. pc removes its temporary files and exits with status 1. The `scan_error` message is `scan interrupted by a signal` or `scan did not finish before the viewer was closed`.
- **In the terminal view, after the scan:** Ctrl-C quits like `Q`, with status 0.

## Scanning a CKAN package

The `CkanCollector` reads resource files from the CKAN file store on disk. So pc must run on the CKAN server, or on a machine that has the file store mounted, and as a user who may read the files.

Install the program owned by root and run it as the owner of the resources through `sudo`:

```bash
# on the CKAN server
sudo install -o root -g root -m 0755 pc /usr/local/bin/pc
sudo install -d -o root -g ckan -m 0750 /etc/pc
sudo install -o root -g ckan -m 0640 pc.toml /etc/pc/pc.toml

sudo -u ckan /usr/local/bin/pc -config /etc/pc/pc.toml -location my-ckan-package
```

- **Pass `-config` explicitly.** Without it pc reads `./pc.toml` from the folder you are in, and `sudo` does not change that folder.
- **Protect the configuration.** It holds the CKAN token. Mode `0640` with owner `root:ckan` lets `ckan` read it and nobody else.
- **Do not make the program setuid.** Any local user could then use `-config`, `-html`, `-cpuprofile` or `-memprofile` to read or overwrite files as `ckan`. The `sudo` rule gives the same power to whoever holds it, so give it only to users you trust with the `ckan` account.

To run pc from another machine over SSH, add a sudoers rule on the CKAN server with `sudo visudo -f /etc/sudoers.d/pc`. `NOPASSWD` is needed because SSH gives a remote command no terminal, so `sudo` cannot ask for a password:

```text {title="/etc/sudoers.d/pc"}
deploy ALL=(ckan) NOPASSWD: /usr/local/bin/pc
```

```bash
ssh deploy@ckan.example.org sudo -n -u ckan /usr/local/bin/pc -config /etc/pc/pc.toml -location my-ckan-package -plain
```

Without a terminal the terminal view cannot start. Pass `-plain` or `-json` in such a call.

## Terminal view over SSH

Ask SSH for a terminal with `-t` and set a suitable `TERM`:

```bash
ssh -t deploy@ckan.example.org "export TERM=xterm-256color && sudo -u ckan /usr/local/bin/pc -config /etc/pc/pc.toml -location my-ckan-package"
```

- If the display is garbled, try `TERM=screen`, `TERM=xterm` or `TERM=vt100`.
- For a session that survives a lost connection, run pc inside `tmux`.
- The key `X` copies the summary to the clipboard through the OSC 52 escape sequence. kitty, alacritty and Windows Terminal support it by default. iTerm2 needs the setting "Applications in terminal may access clipboard". GNOME Terminal does not support it. In tmux, add this to `~/.tmux.conf`:

```text {title="~/.tmux.conf"}
set -g set-clipboard on
set -g allow-passthrough on
```
