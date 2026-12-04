#!/bin/sh
# Checks the licences of the Go modules compiled into pc and pc-server and saves their texts.
# Usage: scripts/go-licenses.sh [DIR [PACKAGE...]]   (packages default to . ./cmd/pc-server)
# Fails when a licence is not on the allow list below or cannot be found. With DIR (must not
# exist), writes the texts there, the whole source where a licence asks for it (MPL-2.0), Go's
# own licence and modules.txt (module and version). Build tags come from GOFLAGS.
set -eu
GO_LICENSES_VERSION=v2.0.1
ALLOWED=Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC,MIT,MPL-2.0

dir=${1:-}
[ $# -gt 0 ] && shift
[ $# -gt 0 ] || set -- . ./cmd/pc-server

go_license="$(go env GOROOT)/LICENSE"
if [ -n "$dir" ] && [ ! -f "$go_license" ]; then
	echo "Go's own licence is missing at $go_license; use a Go from go.dev or the golang image." >&2
	exit 1
fi

tools=$(mktemp -d)
trap 'rm -rf "$tools"' EXIT
GOBIN=$tools GOOS='' GOARCH='' go install "github.com/google/go-licenses/v2@$GO_LICENSES_VERSION"

# go-licenses warns about every package with assembly code: show its output only on failure.
licenses() {
	if ! out=$("$tools/go-licenses" "$@" 2>&1); then
		printf '%s\n' "$out" | grep -v -e 'non-Go code' -e '^/' >&2
		exit 1
	fi
}
licenses check "$@" --allowed_licenses="$ALLOWED"
[ -n "$dir" ] || exit 0
licenses save "$@" --save_path "$dir"
# Tests and CI files of copied sources are not in the programs (yamux's testdata holds a test key).
find "$dir" \( -name testdata -o -name .github \) -type d -prune -exec rm -rf {} + -o -name '*_test.go' -exec rm -f {} +
mkdir -p "$dir/go"
cp "$go_license" "$dir/go/LICENSE"
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}' "$@" | sort -u > "$dir/modules.txt"
