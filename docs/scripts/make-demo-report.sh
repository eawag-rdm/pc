#!/usr/bin/env bash
# Builds pc from the repository and scans docs/demo/demo-package with
# docs/demo/demo.toml. Writes the three files the website shows:
#   docs/static/demo/report.html   (pc -html)
#   docs/static/demo/plain.txt     (pc -plain)
#   docs/static/demo/result.json   (pc -json)
# Needs Go and the betterleaks scanner on PATH (the demo config turns the
# secrets scan on). The generated files are committed, so CI needs only Hugo.
set -euo pipefail

docs="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo="$(cd "$docs/.." && pwd)"
out="$docs/static/demo"

command -v go >/dev/null || { echo "make-demo-report: go not found" >&2; exit 1; }
command -v betterleaks >/dev/null || { echo "make-demo-report: betterleaks not found on PATH" >&2; exit 1; }

bin="$(mktemp -d)"
trap 'rm -rf "$bin"' EXIT
(cd "$repo" && go build -o "$bin/pc" .)

mkdir -p "$out"
# Run from docs/demo so that the location in the output is a short relative path.
cd "$docs/demo"
"$bin/pc" -config demo.toml -location demo-package -no-tui -html "$out/report.html"
"$bin/pc" -config demo.toml -location demo-package -plain > "$out/plain.txt"
"$bin/pc" -config demo.toml -location demo-package -json > "$out/result.json"
echo "make-demo-report: wrote report.html, plain.txt and result.json to $out" >&2
