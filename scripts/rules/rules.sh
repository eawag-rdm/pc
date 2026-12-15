#!/bin/bash
# Checks the code rules that a script can check, on the Go files of the current repository.
# Usage (from a checkout or worktree):  scripts/rules/rules.sh            file names, test placement, comments
#                                       scripts/rules/rules.sh --all      also: production code that only tests call (needs deadcode)
#                                       scripts/rules/rules.sh --baseline rewrite the list of known comment breaks
# Prints one line per break and exits 1; prints nothing when all is well.
# Known comment breaks are in rules-baseline.txt (may only shrink); allowed test-only code in rules-allow.txt.
HERE=$(cd "$(dirname "$0")" && pwd)
BASE=$HERE/rules-baseline.txt; ALLOW=$HERE/rules-allow.txt
mode=${1:-}
files=$(git ls-files '*.go')
status=0

# 1. Every test file belongs to a code file: x_test.go or x_bench_test.go next to x.go, else testutils_test.go.
for f in $(echo "$files" | grep '_test\.go$'); do
  case $f in */testutils_test.go|testutils_test.go) continue;; esac
  code=${f%_test.go}; code=${code%_bench}.go
  echo "$files" | grep -qxF "$code" || { echo "$f: no code file $code (allowed: x_test.go, x_bench_test.go, testutils_test.go)"; status=1; }
done

# 2. Tests, benchmarks and helpers each in their own kind of file.
placement=$(mktemp)
for f in $(echo "$files" | grep '_test\.go$'); do
  case $f in
    *testutils_test.go) grep -nE '^func (Test|Benchmark|Fuzz|Example)[A-Z_(]' "$f" | grep -v 'func TestMain(' | sed "s|^|$f:|; s|\$| <- no tests in testutils_test.go|" ;;
    *_bench_test.go)    grep -nE '^func (Test|Fuzz|Example)[A-Z_(]' "$f" | sed "s|^|$f:|; s|\$| <- only benchmarks in a _bench_test.go file|" ;;
    *)                  grep -nE '^func Benchmark[A-Z_(]' "$f" | sed "s|^|$f:|; s|\$| <- benchmarks belong in x_bench_test.go|" ;;
  esac
done > "$placement"
[ -s "$placement" ] && { cat "$placement"; status=1; }
rm -f "$placement"

# 3. Comments: at most 5 lines as a file header, at most 3 per function (the comment above it and the ones
#    inside it together) and per block elsewhere, none above a test or benchmark.
#    Output: key <tab> count <tab> message. The key has no line number, so it survives edits elsewhere.
found=$(echo "$files" | xargs awk '
function sig(s) { if (match(s, /^func \([^)]*\) [A-Za-z0-9_]+/) || match(s, /^func [A-Za-z0-9_]+/)) return substr(s, RSTART + 5, RLENGTH - 5); return s }
function report(kind, name, count, line, text) { printf "%s|%s|%s\t%d\t%s:%d: %s\n", FILENAME, kind, name, count, FILENAME, line, text }
function endfunc() { if (n > 3) report("function", name, n, start, n " comment lines in " name " (max 3)") }
FNR == 1 { run = 0; head = 1; infunc = 0; n = 0 }
/^[ \t]*\/\/(go:|line |nolint|lint:)/ { next }
/^[ \t]*\/\// { if (run == 0) first = $0; run++; if (infunc) n++; next }
head && /^package / { if (run > 5) report("header", "", run, 1, "file header of " run " comment lines (max 5)"); head = 0; run = 0; next }
/^func / {
	name = sig($0); start = FNR; n = run
	if ($0 ~ /^func (Test|Benchmark|Fuzz|Example)[A-Z_(]/ && $0 !~ /^func TestMain\(/ && run > 0) report("test", name, 1, FNR, "comment above " name " (none on tests)")
	run = 0
	if ($0 ~ /}$/) endfunc(); else infunc = 1
	next
}
infunc && /^}/ { endfunc(); infunc = 0; run = 0; next }
{ if (!infunc && run > 3) report("block", first, run, FNR - run, "comment block of " run " lines (max 3)"); run = 0 }
')
if [ "$mode" = --baseline ]; then
  echo "$found" | cut -f1,2 | grep . | sort > "$BASE"; echo "baseline: $(wc -l < "$BASE") known comment breaks"; exit 0
fi
new=$(echo "$found" | grep . | awk -F'\t' -v base="$BASE" '
BEGIN { while ((getline line < base) > 0) { split(line, p, "\t"); known[p[1]] = p[2] } }
{ k = ($1 in known); if ($2 > (k ? known[$1] : 0)) print $3 (k ? " <- grew from " known[$1] : "") }')
[ -n "$new" ] && { echo "$new"; status=1; }

# 4. Production code that only tests call (deadcode without the tests). testkit/ is test help by design.
if [ "$mode" = --all ]; then
  only=$(deadcode ./... 2>&1 | grep -v '^testkit/' | sed -E 's/:[0-9]+:[0-9]+: unreachable func: / /' | grep -vxFf "$ALLOW")
  [ -n "$only" ] && { echo "$only" | sed 's/$/ <- production code that only tests call/'; status=1; }
fi
exit $status
