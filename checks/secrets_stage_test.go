package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// The shared-extraction tests run whole analyses through Run with the
// in-process fake scanner, and compare the keyword and secrets checks with and
// without sharing the extraction.

// sharedFiles writes the package both content checks read: top-level containers,
// a plain file, a zip and a tar.gz with text, docx and oversized members. The
// keyword "token" is in each text.
func sharedFiles(t *testing.T) []model.File {
	t.Helper()
	dir := t.TempDir()
	docx := testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("token = abc")})
	big := strings.Repeat("token ", 10000) // over sharedGeneral's maxFileSize
	var files []model.File
	write := func(name string, data []byte) {
		p := filepath.Join(dir, name)
		testkit.WriteFile(t, p, data)
		files = append(files, model.NewFile(p, "", -1, ""))
	}
	write("notes.docx", docx)
	write("broken.docx", testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("token = abc")}, testkit.Member{"word/document.xml", docxXML("token = abc")}))
	write("scan.pdf", testkit.PDF("token = abc", "page two"))
	write("blank.pdf", testkit.PDF(""))
	write("plain.txt", []byte("token = abc\n"))
	write("data.zip", testkit.Zip(t, testkit.Member{"inner.txt", "token = abc\n"}, testkit.Member{"memo.docx", string(docx)}, testkit.Member{"big.txt", big}, testkit.Member{"last.txt", "token\n"}))
	write("tree.tar.gz", testkit.TarGz(t, testkit.Member{"a/inner.txt", "token = abc\n"}, testkit.Member{"a/memo.docx", string(docx)}, testkit.Member{"a/big.txt", big}))
	return files
}

// sharedGeneral bounds the run: a file or member over 32 KiB is skipped.
func sharedGeneral() *config.GeneralConfig {
	return &config.GeneralConfig{
		MaxFileSize:     32 << 10,
		MaxUnpackedSize: 1 << 20,
		MaxPDFFileSize:  1 << 20,
		MaxPDFPages:     10,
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
	maxSizeZip     int64 // [general] maxSizeZip; 0 = default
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
	general := sharedGeneral()
	general.MaxSizeZip = o.maxSizeZip
	return config.Config{General: general, Rules: rules}
}

// runShared runs the analysis of o over files with the fake scanner. The keyword
// lines come sorted: the file phase reports in completion order.
func runShared(t *testing.T, o sharedOpts, files []model.File) (keywords []string, run batchRun) {
	t.Helper()
	run = runBatched(t, context.Background(), sharedConfig(o), files, 0, &goScanner{report: echoFinding})
	for _, m := range run.keywords {
		keywords = append(keywords, render(m))
	}
	slices.Sort(keywords)
	return keywords, run
}

func TestSharedPackageTotals(t *testing.T) {
	files := sharedFiles(t)
	for _, o := range []sharedOpts{{secrets: true, maxSizeZip: 1}, {keywords: true, secrets: true, maxSizeZip: 1}} {
		keywords, run := runShared(t, o, files)
		if len(run.totals) != 1 || !strings.Contains(run.totals[0], "| >data.zip |") {
			t.Errorf("%v: want one note, on data.zip, got %q", o, run.totals)
		}
		for _, line := range append(run.secrets, keywords...) {
			if strings.Contains(line, "data.zip>") || strings.Contains(line, "| repository | note=true") {
				t.Errorf("%v: the refused zip was scanned or got a note of its own: %s", o, line)
			}
		}
	}
}

func TestSharedSecretsFollowInputOrder(t *testing.T) {
	files := sharedFiles(t)
	want := []string{">notes.docx", ">scan.pdf", ">plain.txt", "data.zip>inner.txt", "data.zip>memo.docx", "data.zip>last.txt", "tree.tar.gz>a/inner.txt", "tree.tar.gz>a/memo.docx"}
	for range 5 {
		var got []string
		_, run := runShared(t, sharedOpts{keywords: true, secrets: true}, files)
		for _, line := range run.secrets {
			if strings.HasPrefix(line, "Possible secret") {
				got = append(got, strings.Split(line, " | ")[1])
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("findings out of input order:\ngot  %q\nwant %q", got, want)
		}
	}
}

func TestSharedInvariantMatrix(t *testing.T) {
	files := sharedFiles(t)
	keywordVariants := []sharedOpts{
		{},
		{keywords: true},
		{keywords: true, keywordInclude: []string{`\.docx$`}},
		{keywords: true, keywordMember: []string{"inner"}},
	}
	// scan.pdf (847 bytes) is over the cap; an archive container has none.
	secretsVariants := []sharedOpts{
		{},
		{secrets: true},
		{secrets: true, maxFileSize: 600},
		{secrets: true, secretsExclude: []string{"^blank", "^tree"}},
		{secrets: true, secretsExclude: []string{"^blank", "^tree"}, maxFileSize: 600},
	}
	var keywords, secrets [4][5][]string
	for ki, k := range keywordVariants {
		for si, sv := range secretsVariants {
			o := k
			o.secrets, o.secretsExclude, o.maxFileSize = sv.secrets, sv.secretsExclude, sv.maxFileSize
			var run batchRun
			keywords[ki][si], run = runShared(t, o, files)
			secrets[ki][si] = run.secrets
		}
	}
	for ki, k := range keywordVariants {
		base := keywords[ki][0]
		if k.keywords && len(base) == 0 {
			t.Fatalf("%v: the fixture must give keyword messages", k)
		}
		for si := 1; si < len(secretsVariants); si++ {
			if got := keywords[ki][si]; !slices.Equal(got, base) {
				t.Errorf("keyword messages of %v change with the secrets scan %v:\nwith:    %q\nwithout: %q", k, secretsVariants[si], got, base)
			}
		}
	}
	for si := 1; si < len(secretsVariants); si++ {
		base := secrets[0][si]
		if len(base) == 0 {
			t.Fatalf("%v: the fixture must give secrets messages", secretsVariants[si])
		}
		for ki := 1; ki < len(keywordVariants); ki++ {
			if got := secrets[ki][si]; !slices.Equal(got, base) {
				t.Errorf("secrets messages of %v change with the keyword check %v:\nshared: %q\nalone:  %q", secretsVariants[si], keywordVariants[ki], got, base)
			}
		}
	}
}

func TestSecretsScanReadsTheKeywordChecksText(t *testing.T) {
	// The docx is gone before the secrets scan runs: only the text the keyword check staged is left to read.
	t.Setenv("TMPDIR", t.TempDir())
	docx := testkit.WriteFile(t, filepath.Join(t.TempDir(), "notes.docx"), testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("token SECRET")}))
	registry := fakeSecretsRegistry((&goScanner{report: secretLines}).factory)
	deleter := fakeRepositoryCheck("deleter", func(model.Repository) []model.Message {
		if err := os.Remove(docx); err != nil {
			t.Error(err)
		}
		return nil
	})
	registry = slices.Insert(registry, slices.IndexFunc(registry, func(def CheckType) bool { return def.Name == "IsFreeOfSecrets" }), deleter)
	cfg := batchConfig(true, config.RuleSpec{Name: "one"})
	plan, err := Compile(&cfg, registry)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range Run(t.Context(), &model.Logger{}, plan, []model.File{model.NewFile(docx, "", -1, "")}, nil, nil, nil).Messages {
		if m.Check == "IsFreeOfSecrets" {
			got = append(got, render(m))
		}
	}
	if len(got) != 1 || !strings.HasPrefix(got[0], "Possible secret") {
		t.Errorf("want the one finding in the staged text, got %q", got)
	}
}
