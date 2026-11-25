# third_party

## sevenzip

`sevenzip/` is a copy of [github.com/bodgit/sevenzip](https://github.com/bodgit/sevenzip)
v1.6.0 (non-test Go sources, `go.mod`, `LICENSE`), wired in through a `replace`
directive in pc's `go.mod`.

It is unmodified except for `pc.go` (ours) and the hooks marked `// pc:` in
`(*folder).coderReader` in `struct.go`, backed by `pc.go`:

- dictionary limit: an LZMA or LZMA2 coder allocates the dictionary its
  properties declare (up to 3 GiB) before reading data, so a few hundred bytes
  of untrusted 7z could exhaust memory; upstream offers no limit and does not
  let built-in decoders be replaced. pc sets the limit to the total archive
  memory limit (`internal/analysis.Run`).
- no key derivation without a password: an AES coder runs `1<<cycles` SHA-256
  rounds, cycles from the header (up to 62), before reading data. pc never
  passes a password, so an encrypted folder is refused instead.

To verify the copy: `diff -r "$(go env GOMODCACHE)/github.com/bodgit/sevenzip@v1.6.0" third_party/sevenzip`
shows only `pc.go`, the hooks and the files left out.

To upgrade: replace `sevenzip/` with the new version's non-test sources, `go.mod`
and `LICENSE`; re-add `pc.go` and the `// pc:` hooks; bump the
`require github.com/bodgit/sevenzip` version in pc's `go.mod`; run `go mod tidy`
and the 7z tests (`go test ./pkg/readers/`).

`govulncheck` probably does not match advisories against a directory-replaced
module: watch upstream advisories for this library by hand.

Drop the copy and the `replace` once upstream covers these limits; pc's
three importers (`internal/analysis`, `pkg/readers`, `pkg/utils`) then move to
upstream's API.
