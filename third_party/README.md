# third_party

## sevenzip

`sevenzip/` is a copy of [github.com/bodgit/sevenzip](https://github.com/bodgit/sevenzip)
v1.6.0 (non-test Go sources, `go.mod`, `LICENSE`), wired in through a `replace`
directive in pc's `go.mod`.

It is unmodified except for `maxdict.go` (ours) and the call to it in
`(*folder).coderReader` in `struct.go`. Reason: an LZMA or LZMA2 coder allocates
the dictionary its properties declare (up to 3 GiB) before reading data, so a
few hundred bytes of untrusted 7z could exhaust memory; upstream offers no
limit and does not let built-in decoders be replaced. pc sets the limit to the
total archive memory limit (`internal/analysis.Run`).

To verify the copy: `diff -r "$(go env GOMODCACHE)/github.com/bodgit/sevenzip@v1.6.0" third_party/sevenzip`
shows only `maxdict.go`, the hook and the files left out.

To upgrade: replace `sevenzip/` with the new version's non-test sources, `go.mod`
and `LICENSE`; re-add `maxdict.go` and the hook in `coderReader`; bump the
`require github.com/bodgit/sevenzip` version in pc's `go.mod`; run `go mod tidy`
and the 7z tests (`go test ./pkg/readers/`).

`govulncheck` probably does not match advisories against a directory-replaced
module: watch upstream advisories for this library by hand.

Drop the copy and the `replace` once upstream offers a dictionary limit; pc's
three importers (`internal/analysis`, `pkg/readers`, `pkg/utils`) then move to
upstream's API.
