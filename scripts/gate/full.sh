#!/bin/bash
# The full gate, to pass before a merge into main: the fast gate, then every code rule,
# all tests (in order, with the race detector, shuffled), the Windows build and the module check.
# The hooks run it for a squash merge and a merge commit. Before a fast-forward, run it by hand.
# --without-fast leaves out the fast gate, for a run right after it passed.

set -u
top=$(git rev-parse --show-toplevel) && cd "$top" || { echo "full gate: not in a git checkout." >&2; exit 1; }
PATH="$PATH:$(go env GOPATH)/bin"

fail() { echo "full gate: $1" >&2; exit 1; }

case "$*" in
  "") scripts/gate/fast.sh || exit 1 ;;
  --without-fast) ;;
  *) fail "unknown arguments '$*' (only --without-fast)." ;;
esac
scripts/rules/rules.sh --all || fail "code rules broken (scripts/rules/rules.sh --all)."
go test -count=1 ./... || fail "tests failed."
go test -count=1 -race ./checks/... ./parsers/... ./server/... ./sources/... ./output/... || fail "race detector run failed."
go test -count=1 -shuffle=on ./... || fail "tests failed in shuffled order."
GOOS=windows go build -o /dev/null ./... || fail "Windows build failed."
go mod verify || fail "go mod verify failed."

echo "full gate: passed."
