# third_party

## sevenzip

`sevenzip/` is a copy of [github.com/bodgit/sevenzip](https://github.com/bodgit/sevenzip)
v1.6.0 (non-test Go sources, `go.mod`, `LICENSE`), wired in through a `replace`
directive in pc's `go.mod`.

It is unmodified except for `pc.go` and `pc_test.go` (ours) and the hooks
marked `// pc:` in `(*folder).coderReader`, `FolderReader` and
`FileFolderAndSize` in `struct.go`, in the header parser in `types.go` and in `(*Reader).init` in
`reader.go`, backed by `pc.go`:

- dictionary limit: an LZMA or LZMA2 coder allocates the dictionary its
  properties declare (up to 3 GiB) before reading data, so a few hundred bytes
  of untrusted 7z could exhaust memory; upstream offers no limit and does not
  let built-in decoders be replaced. pc sets the limit to the total archive
  memory limit (`internal/analysis.Run`) and checks the sum over a folder's
  coders, before building any: a folder may chain up to 64 of them.
- no key derivation without a password: an AES coder runs `1<<cycles` SHA-256
  rounds, cycles from the header (up to 62), before reading data. pc never
  passes a password, so an encrypted folder is refused instead.
- header limits: the header parser sizes slices by counts read from the
  header, so a few bytes could reserve gigabytes, and an encoded header decodes
  to whatever size its folder declares. `ErrHeaderTooLarge` is returned for:
  - in `types.go`: pack streams, folders, files, and the per-folder substream
    counts (each term and their sum) over 131,072; coders, inputs and outputs
    summed over all folders over 131,072; over 64 coders per folder or 64
    inputs or outputs per coder; over 1 KiB of properties per coder;
  - in `reader.go`: a next-header size, or the unpack size of an encoded
    header's folder, over 16 MiB, checked before the header is read or decoded.

  Two subtractions in `readFolder` (`out - 1` bind pairs, `in - bindPairs`
  packed streams) are guarded against wrapping (`errHeaderCounts`).
  `readNames` returns at the first name past the count instead of collecting
  every name the block holds. A FilesInfo property given twice, or `idDummy`
  given more than 64 times, is refused (`errHeaderRepeated`): each repeat
  redoes file-count-sized work, and each Dummy costs a loop turn.
- folder lookup: `FileFolderAndSize` walked the substream counts from the
  first folder for every file, so opening a non-solid archive cost files ×
  folders (26 s for 131,072 files); it now binary-searches running sums that
  `readSubStreamsInfo` records.

To verify the copy: `diff -r "$(go env GOMODCACHE)/github.com/bodgit/sevenzip@v1.6.0" third_party/sevenzip`
shows only `pc.go`, `pc_test.go`, the hooks and the files left out.
`pc_test.go` runs from pc's module root (the copy has no `go.sum`):
`go test -count=1 -run TestPC github.com/bodgit/sevenzip`.

To upgrade: replace `sevenzip/` with the new version's non-test sources, `go.mod`
and `LICENSE`; re-add `pc.go` and the `// pc:` hooks; bump the
`require github.com/bodgit/sevenzip` version in pc's `go.mod`; run `go mod tidy`
and the 7z tests (`go test ./pkg/readers/ ./pkg/utils/ ./internal/analysis/`
and `go test -count=1 -run TestPC github.com/bodgit/sevenzip`).

`govulncheck` probably does not match advisories against a directory-replaced
module: watch upstream advisories for this library by hand.

Drop the copy and the `replace` once upstream covers these limits; pc's
three importers (`internal/analysis`, `pkg/readers`, `pkg/utils`) then move to
upstream's API.
