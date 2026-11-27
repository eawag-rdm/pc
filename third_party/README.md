# third_party

## sevenzip

`sevenzip/` is a copy of [github.com/bodgit/sevenzip](https://github.com/bodgit/sevenzip)
v1.6.0 (non-test Go sources, `go.mod`, `LICENSE`), wired in through a `replace`
directive in pc's `go.mod`.

It is unmodified except for `pc.go` and `pc_test.go` (ours) and the hooks
marked `// pc:` in `struct.go`, `types.go` and `reader.go`. `pc.go` documents
each limit and why it exists:

- dictionary limit per folder, set per reader through `Options` (the second
  argument of `OpenReader`): `(*Reader).folderReader` in `reader.go`;
- no key derivation without a password: `(*folder).coderReader` in `struct.go`;
- header limits: the header parser in `types.go` and `(*Reader).init` in
  `reader.go`;
- folder lookup by binary search: `FileFolderAndSize` in `struct.go` and
  `readSubStreamsInfo` in `types.go`.

To verify the copy: `diff -r "$(go env GOMODCACHE)/github.com/bodgit/sevenzip@v1.6.0" third_party/sevenzip`
shows only `pc.go`, `pc_test.go`, the hooks and the files left out.
`pc_test.go` runs from pc's module root (the copy has no `go.sum`):
`go test -count=1 -run TestPC github.com/bodgit/sevenzip`.

To upgrade: replace `sevenzip/` with the new version's non-test sources, `go.mod`
and `LICENSE`; re-add `pc.go` and the `// pc:` hooks; bump the
`require github.com/bodgit/sevenzip` version in pc's `go.mod`; run `go mod tidy`
and the 7z tests (`go test ./pkg/readers/ ./pkg/utils/ ./internal/analysis/`
and `go test -count=1 -run TestPC github.com/bodgit/sevenzip`).

`govulncheck` does not check this library: it lists the module as
`./third_party/sevenzip` without a version, so no advisory for
`github.com/bodgit/sevenzip` can match. Watch upstream advisories by hand.

Drop the copy and the `replace` once upstream covers these limits; pc's one
importer (`pkg/readers`) then moves to upstream's API.
