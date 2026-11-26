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
	messages, _ := utils.ApplyAllChecks(context.Background(), cfg, plan, files, nil)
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
