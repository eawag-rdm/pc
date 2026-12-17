#!/bin/bash
# The fast gate: formatting, code rules, static checks and the short tests.
# The commit hook runs it; by hand: scripts/gate/fast.sh, from anywhere in the repository.

set -u -o pipefail
top=$(git rev-parse --show-toplevel) && cd "$top" || { echo "fast gate: not in a git checkout." >&2; exit 1; }
PATH="$PATH:$(go env GOPATH)/bin"

fail() { echo "fast gate: $1" >&2; exit 1; }

unformatted=$(git ls-files '*.go' | xargs gofmt -l)
[ -z "$unformatted" ] || fail "not formatted (fix with gofmt -w): $unformatted"

scripts/rules/rules.sh || fail "code rules broken (scripts/rules/rules.sh)."
go vet ./... || fail "go vet failed."
staticcheck ./... || fail "staticcheck failed."

dead=$(deadcode -test ./... 2>&1)
[ -z "$dead" ] || fail "unused code (tests count as users): $dead"

go test -count=1 -short ./... 2>&1 | sed -E '/^ok |no test files/d' || fail "short tests failed."

echo "fast gate: passed."
