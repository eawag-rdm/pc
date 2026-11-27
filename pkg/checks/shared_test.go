package checks_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/pkg/checks"
	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/structs"
	"github.com/eawag-rdm/pc/pkg/utils"
)

// The shared-extraction tests run whole analyses through utils.ApplyAllChecks
// with the in-process fake scanner, which reports one finding per regular file
// it is handed, and compare what the keyword and secrets checks report with
// the secrets scan sharing the keyword check's extraction and without.

const sharedDocument = `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>token = abc</w:t></w:r></w:p></w:body></w:document>`

// sharedZipBytes is a zip of members, in the order given.
func sharedZipBytes(t *testing.T, members ...[2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		w, err := zw.Create(m[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(m[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// sharedTarGzBytes is a tar.gz of members, in the order given.
func sharedTarGzBytes(t *testing.T, members ...[2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, m := range members {
		if err := tw.WriteHeader(&tar.Header{Name: m[0], Mode: 0o600, Size: int64(len(m[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(m[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// sharedFiles writes the package both content checks read: top-level
// containers with text, without text and unparsable; a plain file; a zip and
// a tar.gz with a text member, a docx member and a member over the member
// size limit. The keyword "token" is in each text.
func sharedFiles(t *testing.T) []structs.File {
	t.Helper()
	dir := t.TempDir()
	docx := sharedZipBytes(t, [2]string{"word/document.xml", sharedDocument})
	big := strings.Repeat("token ", 1000) // over sharedGeneral's member size
	var files []structs.File
	write := func(name string, data []byte) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, structs.ToFile(p, "", -1, ""))
	}
	write("notes.docx", docx)
	write("broken.docx", sharedZipBytes(t, [2]string{"word/document.xml", sharedDocument}, [2]string{"word/document.xml", sharedDocument}))
	write("scan.pdf", checks.BuildTestPDFForTest("token = abc", "page two"))
	write("blank.pdf", checks.BuildTestPDFForTest(""))
	write("plain.txt", []byte("token = abc\n"))
	write("data.zip", sharedZipBytes(t, [2]string{"inner.txt", "token = abc\n"}, [2]string{"memo.docx", string(docx)}, [2]string{"big.txt", big}, [2]string{"last.txt", "token\n"}))
	write("tree.tar.gz", sharedTarGzBytes(t, [2]string{"a/inner.txt", "token = abc\n"}, [2]string{"a/memo.docx", string(docx)}, [2]string{"a/big.txt", big}))
	return files
}

// sharedGeneral bounds the run: a member over 4 KiB is skipped.
func sharedGeneral() *config.GeneralConfig {
	return &config.GeneralConfig{
		MaxArchiveFileSize:     4 << 10,
		MaxTotalArchiveMemory:  1 << 20,
		MaxContentScanFileSize: 1 << 20,
		MaxPDFFileSize:         1 << 20,
		MaxPDFPages:            10,
	}
}

// sharedOpts is one configuration of the two content checks.
type sharedOpts struct {
	keywords       bool     // the keyword rules are enabled (they are always declared)
	keywordInclude []string // the keyword rule's own selector, at file scope
	keywordMember  []string // when set, a second keyword rule at archive-member scope with this selector
	secrets        bool
	secretsExclude []string
	maxFileSize    int64 // the secrets rule's own size cap; 0 = none
}

func (o sharedOpts) String() string {
	return fmt.Sprintf("keywords=%v/%v/%v secrets=%v/%v/%d", o.keywords, o.keywordInclude, o.keywordMember, o.secrets, o.secretsExclude, o.maxFileSize)
}

func sharedConfig(o sharedOpts) config.Config {
	keywordParams := []map[string]interface{}{{"keywords": []string{"token"}, "info": "found"}}
	rules := []config.RuleSpec{{Name: "keywords", Check: "IsFreeOfKeywords", Enabled: o.keywords, Include: o.keywordInclude, Params: keywordParams}}
	if o.keywordMember != nil {
		rules[0].Scope = []string{"file"}
		rules = append(rules, config.RuleSpec{Name: "member-keywords", Check: "IsFreeOfKeywords", Enabled: o.keywords, Scope: []string{"archive-member"}, Include: o.keywordMember, Params: keywordParams})
	}
	if o.secrets {
		params := map[string]interface{}{}
		if o.maxFileSize > 0 {
			params["maxFileSize"] = o.maxFileSize
		}
		rules = append(rules, config.RuleSpec{Name: "secrets", Check: "IsFreeOfSecrets", Enabled: true, Exclude: o.secretsExclude, Params: []map[string]interface{}{params}})
	}
	rules = append(rules,
		config.RuleSpec{Name: "IsValidName", Check: "IsValidName", Enabled: true},
		config.RuleSpec{Name: "HasReadme", Check: "HasReadme", Enabled: true})
	return config.Config{General: sharedGeneral(), Rules: rules}
}

// sharedResult is what one run reported, per check, and its counters.
type sharedResult struct {
	keywords, secrets  []string
	extractions, walks int64
}

// render is one message as a comparable line: content, source, flags.
func render(m structs.Message) string {
	src := "?"
	switch s := m.Source.(type) {
	case structs.File:
		src = s.ArchiveName + ">" + s.Name
	case structs.Repository:
		src = "repository"
	}
	return fmt.Sprintf("%s | %s | skipped=%v transient=%v rules=%v", m.Content, src, m.Skipped, m.Transient, m.Rules)
}

// runShared runs the analysis of o over files.
func runShared(t *testing.T, o sharedOpts, files []structs.File) sharedResult {
	t.Helper()
	t.Setenv("TMPDIR", t.TempDir())
	cfg := sharedConfig(o)
	plan, err := checks.Compile(&cfg, checks.SecretsRegistryForTest(nil))
	if err != nil {
		t.Fatalf("compile %v: %v", o, err)
	}
	var res sharedResult
	var sess *checks.Session
	checks.OnBeginForTest(plan, func(s *checks.Session) { sess = s })
	messages, _, _ := utils.ApplyAllChecks(context.Background(), cfg, plan, files, nil)
	if sess == nil {
		t.Fatal("the run began no session")
	}
	res.extractions, res.walks = sess.CountsForTest()
	for _, m := range messages {
		switch m.TestName {
		case "IsFreeOfKeywords":
			res.keywords = append(res.keywords, render(m))
		case "IsFreeOfSecrets":
			res.secrets = append(res.secrets, render(m))
		}
	}
	slices.Sort(res.keywords) // the file phase reports in completion order
	return res
}

// TestSharedArchiveWalks pins the archive half of the sharing: with the
// keyword check walking every member, it walks each archive once for both
// checks, and the secrets scan reports what it reports when it walks them
// itself - its own skips included.
func TestSharedArchiveWalks(t *testing.T) {
	files := sharedFiles(t)
	shared := runShared(t, sharedOpts{keywords: true, secrets: true}, files)
	alone := runShared(t, sharedOpts{secrets: true}, files)
	if !slices.Equal(shared.secrets, alone.secrets) {
		t.Errorf("secrets messages differ:\nshared: %q\nalone:  %q", shared.secrets, alone.secrets)
	}
	// data.zip, tree.tar.gz.
	if shared.walks != 2 || alone.walks != 2 {
		t.Errorf("want 2 walks with and without the keyword check, got %d and %d", shared.walks, alone.walks)
	}
	// A keyword member filter leaves the secrets scan its own walks.
	filtered := runShared(t, sharedOpts{keywords: true, keywordMember: []string{"inner"}, secrets: true}, files)
	if filtered.walks != 4 {
		t.Errorf("want 4 walks with a keyword member filter, got %d", filtered.walks)
	}
}

// TestSharedSecretsFollowInputOrder pins the order of the secrets scan's
// findings: the files in repository order, an archive's members in walk
// order, after the scan's acknowledgements - however the keyword check's
// workers happened to write the copies.
func TestSharedSecretsFollowInputOrder(t *testing.T) {
	files := sharedFiles(t)
	want := []string{">notes.docx", ">scan.pdf", ">plain.txt", "data.zip>inner.txt", "data.zip>memo.docx", "data.zip>last.txt", "tree.tar.gz>a/inner.txt", "tree.tar.gz>a/memo.docx"}
	for range 5 {
		var got []string
		for _, line := range runShared(t, sharedOpts{keywords: true, secrets: true}, files).secrets {
			if strings.HasPrefix(line, "Possible secret(s) detected") {
				got = append(got, strings.Split(line, " | ")[1])
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("findings out of input order:\ngot  %q\nwant %q", got, want)
		}
	}
}

// TestSharedTopLevelText pins the top-level half of the sharing: with the
// keyword check on, it extracts each container once for both checks, and
// the secrets scan reports what it reports when it extracts them itself.
func TestSharedTopLevelText(t *testing.T) {
	files := sharedFiles(t)
	shared := runShared(t, sharedOpts{keywords: true, secrets: true}, files)
	alone := runShared(t, sharedOpts{secrets: true}, files)
	if !slices.Equal(shared.secrets, alone.secrets) {
		t.Errorf("secrets messages differ:\nshared: %q\nalone:  %q", shared.secrets, alone.secrets)
	}
	if len(shared.secrets) == 0 {
		t.Fatal("the fixture must give secrets messages")
	}
	// notes.docx, broken.docx, scan.pdf, blank.pdf.
	if shared.extractions != 4 || alone.extractions != 4 {
		t.Errorf("want 4 extractions with and without the keyword check, got %d and %d", shared.extractions, alone.extractions)
	}
}

// TestSharedInvariantMatrix runs every combination of the keyword check off,
// on, narrowed by its selector and narrowed at its member walk, with the
// secrets scan off, on, capped by its own maxFileSize, narrowed by its
// selector, and both, and pins:
//   - the keyword check reports the same, byte for byte, whatever the secrets
//     scan does;
//   - the secrets scan reports the same - findings, acknowledgements, order -
//     whatever the keyword check does, so whether it shared a file or staged
//     it itself;
//   - each container is extracted, and each archive walked, once per check
//     that needs it and does not share it: once in all when both are
//     unfiltered.
func TestSharedInvariantMatrix(t *testing.T) {
	files := sharedFiles(t)
	keywordVariants := []sharedOpts{
		{},
		{keywords: true},
		{keywords: true, keywordInclude: []string{`\.docx$`}}, // both of its scopes: no shared walk
		{keywords: true, keywordMember: []string{"inner"}},    // its member walk only: no shared walk
	}
	// scan.pdf (847 bytes) and data.zip (742) are over the cap.
	secretsVariants := []sharedOpts{
		{},
		{secrets: true},
		{secrets: true, maxFileSize: 600},
		{secrets: true, secretsExclude: []string{"^blank", "^tree"}},
		{secrets: true, secretsExclude: []string{"^blank", "^tree"}, maxFileSize: 600},
	}
	// The containers extracted and the archives walked, per [keyword][secrets]
	// variant: the keyword check's own, and the secrets scan's for what it
	// reads and was not handed.
	wantCounts := [4][5][2]int64{
		{{0, 0}, {4, 2}, {3, 1}, {3, 1}, {2, 0}},
		{{0, 0}, {4, 2}, {4, 2}, {4, 3}, {4, 2}},
		{{0, 0}, {4, 4}, {3, 3}, {3, 3}, {2, 2}},
		{{0, 0}, {4, 4}, {4, 3}, {4, 3}, {4, 2}},
	}
	var results [4][5]sharedResult
	for ki, k := range keywordVariants {
		for si, sv := range secretsVariants {
			o := k
			o.secrets, o.secretsExclude, o.maxFileSize = sv.secrets, sv.secretsExclude, sv.maxFileSize
			res := runShared(t, o, files)
			results[ki][si] = res
			if got := [2]int64{res.extractions, res.walks}; got != wantCounts[ki][si] {
				t.Errorf("%v: want %d extractions and %d walks, got %d and %d", o, wantCounts[ki][si][0], wantCounts[ki][si][1], got[0], got[1])
			}
		}
	}
	for ki, k := range keywordVariants {
		base := results[ki][0].keywords
		if k.keywords && len(base) == 0 {
			t.Fatalf("%v: the fixture must give keyword messages", k)
		}
		for si := 1; si < len(secretsVariants); si++ {
			if got := results[ki][si].keywords; !slices.Equal(got, base) {
				t.Errorf("keyword messages of %v change with the secrets scan %v:\nwith:    %q\nwithout: %q", k, secretsVariants[si], got, base)
			}
		}
	}
	for si := 1; si < len(secretsVariants); si++ {
		base := results[0][si].secrets
		if len(base) == 0 {
			t.Fatalf("%v: the fixture must give secrets messages", secretsVariants[si])
		}
		for ki := 1; ki < len(keywordVariants); ki++ {
			if got := results[ki][si].secrets; !slices.Equal(got, base) {
				t.Errorf("secrets messages of %v change with the keyword check %v:\nshared: %q\nalone:  %q", secretsVariants[si], keywordVariants[ki], got, base)
			}
		}
	}
}

// manyFiles writes a package large enough to keep every worker of the file
// and archive phases busy: docx files, zips with a docx member, plain files.
func manyFiles(t *testing.T) []structs.File {
	t.Helper()
	dir := t.TempDir()
	docx := sharedZipBytes(t, [2]string{"word/document.xml", sharedDocument})
	var files []structs.File
	write := func(name string, data []byte) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, structs.ToFile(p, "", -1, ""))
	}
	for i := range 48 {
		write(fmt.Sprintf("notes_%02d.docx", i), docx)
		write(fmt.Sprintf("plain_%02d.txt", i), []byte("token = abc\n"))
	}
	for i := range 8 {
		write(fmt.Sprintf("data_%d.zip", i), sharedZipBytes(t, [2]string{"memo.docx", string(docx)}, [2]string{"inner.txt", "token\n"}))
	}
	return files
}

// TestSharedCleanupManyWorkers pins the run's temp directory with copies
// written by many workers at once: it is gone when ApplyAllChecks returns
// from a normal run, from a run cancelled in the file phase, and from one
// whose directory RemoveScanTempDirs took in the file phase - after which no
// scanner runs and nothing is reported about it.
func TestSharedCleanupManyWorkers(t *testing.T) {
	files := manyFiles(t)
	cases := []struct {
		name string
		tick func(cancel context.CancelFunc) // at the file phase's first tick
	}{
		{"normal", nil},
		{"cancelled", func(cancel context.CancelFunc) { cancel() }},
		{"removed", func(context.CancelFunc) { checks.RemoveScanTempDirs() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			t.Cleanup(checks.UndoRemoveScanTempDirsForTest)
			cfg := sharedConfig(sharedOpts{keywords: true, secrets: true})
			scans := 0
			plan, err := checks.Compile(&cfg, checks.SecretsRegistryForTest(func(context.Context, []string) { scans++ }))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ticked := false
			progress := func(p structs.Progress) {
				if p.Phase == structs.PhaseFileChecks && !p.Start && !ticked && tc.tick != nil {
					ticked = true
					if dirs, _ := filepath.Glob(filepath.Join(tmp, "pc-secrets-*", "*")); len(dirs) == 0 {
						t.Log("no copy on disk yet at the first tick")
					}
					tc.tick(cancel)
				}
			}
			messages, _, _ := utils.ApplyAllChecks(ctx, cfg, plan, files, progress)
			if tc.tick != nil && !ticked {
				t.Fatal("the file phase never ticked")
			}
			if dirs, _ := filepath.Glob(filepath.Join(tmp, "pc-secrets-*")); len(dirs) != 0 {
				t.Errorf("temp copies left behind: %v", dirs)
			}
			switch tc.name {
			case "normal":
				if scans != 1 {
					t.Errorf("want one scanner run, got %d", scans)
				}
			case "removed":
				if scans != 0 {
					t.Errorf("no scanner may run after the removal, got %d runs", scans)
				}
				for _, m := range messages {
					if m.TestName == "IsFreeOfSecrets" {
						t.Errorf("unexpected secrets message after the removal: %+v", m)
					}
				}
			}
		})
	}
}

// TestSharedBenchWorkload pins the sharing on the container shape of
// BenchmarkApplyAllChecks/secrets, which cannot read a run's counters from
// pkg/utils: ten docx files, ten two-page PDFs and a zip of three docx
// members, with both content checks on and unfiltered, are extracted twenty
// times and walked once - not forty and twice.
func TestSharedBenchWorkload(t *testing.T) {
	dir := t.TempDir()
	docx, err := os.ReadFile(filepath.Join("..", "..", "testdata", "test.docx"))
	if err != nil {
		t.Fatal(err)
	}
	var files []structs.File
	write := func(name string, data []byte) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, structs.ToFile(p, "", -1, ""))
	}
	for i := range 10 {
		write(fmt.Sprintf("report_%02d.docx", i), docx)
		write(fmt.Sprintf("scan_%02d.pdf", i), checks.BuildTestPDFForTest(fmt.Sprintf("page one of scan %d", i), "the password is on page two"))
	}
	memo := sharedZipBytes(t, [2]string{"word/document.xml", sharedDocument})
	write("memos.zip", sharedZipBytes(t, [2]string{"docs/memo_0.docx", string(memo)}, [2]string{"docs/memo_1.docx", string(memo)}, [2]string{"docs/memo_2.docx", string(memo)}))
	res := runShared(t, sharedOpts{keywords: true, secrets: true}, files)
	if res.extractions != 20 || res.walks != 1 {
		t.Errorf("want 20 extractions and 1 walk, got %d and %d", res.extractions, res.walks)
	}
}
