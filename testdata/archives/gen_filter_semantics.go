//go:build ignore

// Generator for the filter_semantics.{zip,tar,7z} fixtures (TestFiltersDuringArchiveIteration).
// `go run gen_filter_semantics.go` here rewrites zip and tar and prints the p7zip
// command for the 7z; keep -spd, or p7zip reads temp.*.txt as a wildcard.
package main

import (
	"archive/tar"
	"archive/zip"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

type member struct {
	name    string
	content string
}

var members = []member{
	{"app.log", "2026-08-11 12:00:00 INFO log member: regex .*\\.log$ only\n"},
	{"temp.*.txt", "member whose name literally contains the text temp.*\n"},
	{"temporary_notes.txt", "member that only a regex temp.* would select\n"},
	{"UPPER_CASE.TXT", "uppercase member name for case sensitivity\n"},
}

func main() {
	writeZip("filter_semantics.zip")
	writeTar("filter_semantics.tar")

	stage, err := os.MkdirTemp("", "filter_semantics")
	must(err)
	for _, m := range members {
		must(os.WriteFile(filepath.Join(stage, m.name), []byte(m.content), 0o644))
	}
	out, err := filepath.Abs("filter_semantics.7z")
	must(err)

	fmt.Println("wrote filter_semantics.zip and filter_semantics.tar")
	fmt.Printf("now run, from %s:\n", stage)
	fmt.Printf("  rm -f %s && 7z a -spd %s", out, out)
	for _, m := range members {
		fmt.Printf(" '%s'", m.name)
	}
	fmt.Println()
}

func writeZip(path string) {
	f, err := os.Create(path)
	must(err)
	zw := zip.NewWriter(f)
	for _, m := range members {
		w, err := zw.Create(m.name)
		must(err)
		_, err = w.Write([]byte(m.content))
		must(err)
	}
	must(zw.Close())
	must(f.Close())
}

func writeTar(path string) {
	f, err := os.Create(path)
	must(err)
	tw := tar.NewWriter(f)
	for _, m := range members {
		must(tw.WriteHeader(&tar.Header{
			Name:     m.name,
			Mode:     0o644,
			Size:     int64(len(m.content)),
			Typeflag: tar.TypeReg,
		}))
		_, err = tw.Write([]byte(m.content))
		must(err)
	}
	must(tw.Close())
	must(f.Close())
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
