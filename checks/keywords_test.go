package checks

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/testkit"
)

// isFreeOfKeywordsCoreList scans one body with one keyword list, sourced at the file
// as an acquisition sources it. It lives here because only these tests call it.
func isFreeOfKeywordsCoreList(file model.File, keywordList []string, info string, body [][]byte) []model.Message {
	set := keywordSet{matcher: newMatcher(keywordList), info: info}
	var src model.Source
	return sourceAll(&src, file, scanKeywords(context.Background(), set, body, lowerAll(body)))
}

func TestIsFreeOfKeywords(t *testing.T) {
	tests := []struct {
		name     string
		keywords string
		info     string
		content  []byte
		expected []model.Message
	}{
		{
			name:     "No keywords",
			keywords: "keyword1|keyword2",
			info:     "Keywords found:",
			content:  []byte("This is a test file without keywords."),
			expected: nil,
		},
		{
			name:     "Single keyword",
			keywords: "keyword1|keyword2",
			info:     "Keywords found:",
			content:  []byte("This file contains keyword1."),
			expected: []model.Message{{Content: "Keywords found: 'keyword1'"}},
		},
		{
			name:     "Multiple keywords",
			keywords: "keyword1|keyword2",
			info:     "Keywords found:",
			content:  []byte("This file contains keyword1 and keyword2."),
			expected: []model.Message{{Content: "Keywords found: 'keyword1', 'keyword2'"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isFreeOfKeywordsCoreList(model.File{Name: "x.txt"}, strings.Split(tt.keywords, "|"), tt.info, [][]byte{tt.content})
			if len(result) != len(tt.expected) {
				t.Errorf("expected %v, got %v", tt.expected, result)
			}
			for i := range result {
				if result[i].Content != tt.expected[i].Content {
					t.Errorf("expected %v, got %v", tt.expected[i].Content, result[i].Content)
				}
			}
		})
	}
}

// TestIsArchiveFreeOfKeywordsMemberFilterWiring guards the call site: the keyword rules'
// exclude patterns must reach the iterator in the right role. one_of_each holds
// "password" in both members, so an exclude naming .blst silences exactly one.
func TestIsArchiveFreeOfKeywordsMemberFilterWiring(t *testing.T) {
	const (
		blacklisted = "black/to_be_blacklisted.blst"
		whitelisted = "white/to_be_whitelisted.wlst"
	)

	cfg, err := config.LoadConfig("../testdata/test_config.toml")
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}
	for i := range cfg.Rules {
		if cfg.Rules[i].Check == "IsFreeOfKeywords" {
			cfg.Rules[i].Include = nil
			cfg.Rules[i].Exclude = []string{`\.blst$`}
		}
	}

	archive := model.File{Path: "../testdata/archives/one_of_each.zip", Name: "one_of_each.zip", DisplayName: "one_of_each.zip", IsArchive: true}
	hits := map[string]int{}
	for _, m := range runRule(t, "IsFreeOfKeywords", *cfg, ScopeArchiveMember, archive) {
		if f, ok := m.Source.(model.File); ok && m.Kind == model.Finding {
			hits[f.Name]++
		}
	}

	if hits[blacklisted] != 0 {
		t.Errorf("blacklisted member %q produced %d message(s), want none", blacklisted, hits[blacklisted])
	}
	if hits[whitelisted] == 0 {
		t.Errorf("member %q produced no message; the blacklist must not filter it (hits: %v)", whitelisted, hits)
	}
}

func TestIsArchiveFreeOfKeywordsWithRealArchives(t *testing.T) {
	configPath := "../testdata/test_config.toml"
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}
	for i := range cfg.Rules {
		if cfg.Rules[i].Check == "IsFreeOfKeywords" {
			cfg.Rules[i].Include = nil
			cfg.Rules[i].Exclude = nil
		}
	}

	zipFile := model.File{Path: "../testdata/archives/complex_archive.zip", Name: "complex_archive.zip", DisplayName: "complex_archive.zip", IsArchive: true}
	sevenZipFile := model.File{Path: "../testdata/archives/complex_archive.7z", Name: "complex_archive.7z", DisplayName: "complex_archive.7z", IsArchive: true}
	tarFile := model.File{Path: "../testdata/archives/complex_archive.tar", Name: "complex_archive.tar", DisplayName: "complex_archive.tar", IsArchive: true}

	// Expected message contents (without archive suffix - now stored in ArchiveName field)
	expectedContents := []string{
		"Possible credentials in file 'User'",
		"Possible internal information in file 'Q:'",
		"Do you have hardcoded filepaths in your files?  Found suspicious keyword(s): '/Users/'",
		"Possible credentials in file 'PASSWORD', 'USER'",
		"Possible credentials in file 'Password'",
		"Possible internal information in file 'Q:'",
	}

	tests := []struct {
		name                string
		file                model.File
		expectedCount       int
		archiveNameInSource string
	}{
		{
			name:                "Complex zip archive",
			file:                zipFile,
			expectedCount:       6,
			archiveNameInSource: "complex_archive.zip",
		},
		{
			name:                "Complex 7z archive",
			file:                sevenZipFile,
			expectedCount:       6,
			archiveNameInSource: "complex_archive.7z",
		},
		{
			name:                "Complex tar archive",
			file:                tarFile,
			expectedCount:       6,
			archiveNameInSource: "complex_archive.tar",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var result []model.Message
			binary := 0
			for _, m := range runRule(t, "IsFreeOfKeywords", *cfg, ScopeArchiveMember, tt.file) {
				if m.Kind != model.Finding && m.Content == "Content scan skipped: binary file." {
					binary++ // .DS_Store, the nested archives, the __MACOSX forks
					continue
				}
				result = append(result, m)
			}
			if binary != 8 {
				t.Errorf("expected 8 binary member skips, got %d", binary)
			}
			if len(result) != tt.expectedCount {
				t.Errorf("expected %d messages, got %d", tt.expectedCount, len(result))
				for _, r := range result {
					t.Logf("  message: %s", r.Content)
				}
			}

			// Verify each message content is expected
			for _, msg := range result {
				found := false
				for _, expected := range expectedContents {
					if msg.Content == expected {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("unexpected message content: %v", msg.Content)
				}

				// Verify source has ArchiveName set
				if source, ok := msg.Source.(model.File); ok {
					if source.ArchiveName != tt.archiveNameInSource {
						t.Errorf("expected ArchiveName=%s, got %s", tt.archiveNameInSource, source.ArchiveName)
					}
				} else {
					t.Errorf("expected Source to be model.File")
				}
			}
		})
	}
}

func TestKeywordScanZeroContentLimitIsDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	testkit.WriteFile(t, path, []byte("password = x\n"))
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxFileSize = 0
	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, model.NewFile(path, "notes.txt", -1, ""))
	if len(msgs) != 1 || msgs[0].Kind != model.Finding {
		t.Fatalf("want one finding and no skip, got %+v", msgs)
	}
}

func TestTopLevelGatesAtTheLimit(t *testing.T) {
	body := []byte("password; see file1.txt\n")
	for _, over := range []int64{0, 1} {
		path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "README.md"), body)
		cfg := readmeTestConfig()
		cfg.General = &config.GeneralConfig{MaxFileSize: int64(len(body)) - over}
		kw := keywordConfig([]string{"password"})
		kw.General = cfg.General
		keywords := runRule(t, "IsFreeOfKeywords", kw, ScopeFile, model.NewFile(path, "README.md", -1, ""))
		toc := runRepoRule(t, "ReadMeContainsTOC", cfg, model.Repository{Files: []model.File{{Name: "README.md", Path: path}, {Name: "file1.txt"}, {Name: "file2.txt"}}})
		wants := map[string]string{
			"keywords": "Content scan skipped: larger than maxFileSize (23 bytes).",
			"toc":      "Table-of-contents check skipped: the ReadMe is larger than maxFileSize (23 bytes).",
		}
		for name, msgs := range map[string][]model.Message{"keywords": keywords, "toc": toc} {
			skipped := len(msgs) == 1 && msgs[0].Kind != model.Finding
			if len(msgs) != 1 || skipped != (over == 1) || skipped && msgs[0].Content != wants[name] {
				t.Errorf("%s, %d byte(s) over the limit: want one message, skipped %v (%q); got %+v", name, over, over == 1, wants[name], msgs)
			}
			if !skipped {
				continue
			}
			if src, _ := msgs[0].Source.(model.File); src.Path != path || msgs[0].Transient {
				t.Errorf("%s: the note must be on the readme and not transient, got %+v", name, msgs[0])
			}
		}
	}
}

func TestTopLevelOOXMLOutcomes(t *testing.T) {
	xlsx, err := os.ReadFile("../testdata/test.xlsx")
	if err != nil {
		t.Fatal(err)
	}
	doc := `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>password</w:t></w:r></w:p></w:body></w:document>`
	tests := []struct {
		name      string
		data      []byte
		locked    bool   // chmod 0
		note      string // "" for none
		transient bool
		finding   bool
	}{
		// A valid zip, not a valid xlsx: the parse fails after the container opened.
		{"odd.xlsx", testkit.Zip(t, testkit.Member{"not-an-xlsx.txt", "hello"}),
			false, "Content scan skipped: the document could not be read as docx/xlsx.", false, false},
		// An empty header is skipped: the body's finding stays.
		{"notes.docx", testkit.Zip(t, testkit.Member{"word/document.xml", doc}, testkit.Member{"word/header1.xml", ""}),
			false, "Content scan incomplete: some parts of the document could not be read; the rest was scanned.", false, true},
		{"locked.xlsx", xlsx,
			true, "Content scan skipped: the file could not be read.", true, false},
		// A CSV misnamed .xlsx does not open as zip: the text flow scans it.
		{"data.xlsx", []byte("col1,col2\npassword,value\n"), false, "", false, true},
		// Row 2 of partialXLSX indexes past the shared strings, so the library drops it.
		{"partial.xlsx", partialXLSX(t),
			false, "Content scan incomplete: some parts of the workbook could not be read; the rest was scanned.", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := testkit.WriteFile(t, filepath.Join(t.TempDir(), tt.name), tt.data)
			if tt.locked {
				if os.Geteuid() == 0 {
					t.Skip("chmod 0 does not block root")
				}
				if err := os.Chmod(path, 0); err != nil {
					t.Fatal(err)
				}
			}
			var notes []string
			findings := 0
			for _, m := range runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, model.File{Path: path, Name: tt.name}) {
				if m.Kind == model.Finding {
					findings++
					continue
				}
				notes = append(notes, m.Content)
				if m.Transient != tt.transient {
					t.Errorf("note %q: Transient = %v, want %v", m.Content, m.Transient, tt.transient)
				}
			}
			var want []string
			if tt.note != "" {
				want = []string{tt.note}
			}
			if !slices.Equal(notes, want) || (findings == 1) != tt.finding || findings > 1 {
				t.Errorf("notes %q and %d finding(s), want %q and finding %v", notes, findings, want, tt.finding)
			}
		})
	}
}

// TestUnreadableFileEmitsTransientSkipAck: a file the scan cannot read must be
// acknowledged, never reported clean, and marked Transient so it is not cached.
// Each row fails at a different read: the stat, the text sniff, the whole read.
func TestUnreadableFileEmitsTransientSkipAck(t *testing.T) {
	tests := []struct {
		name   string
		create bool
	}{
		{"missing.txt", false}, // os.Stat
		{"locked.dat", true},   // isTextFile's sniff
		{"locked.txt", true},   // os.ReadFile (text by extension, never sniffed)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tt.name)
			if tt.create {
				if os.Geteuid() == 0 {
					t.Skip("chmod 0 does not block root")
				}
				testkit.WriteFile(t, path, []byte("password"))
				if err := os.Chmod(path, 0); err != nil {
					t.Fatal(err)
				}
			}
			msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, model.File{Path: path, Name: tt.name})
			if len(msgs) != 1 || msgs[0].Kind == model.Finding || !msgs[0].Transient || msgs[0].Content != "Content scan skipped: the file could not be read." {
				t.Errorf("want one transient read skip ack, got %+v", msgs)
			}
		})
	}
}

func TestNonRegularFileGetsNoContentAck(t *testing.T) {
	tests := []struct {
		name string
		fifo bool
	}{
		{"sub", false},
		{"fifo.txt", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tt.name)
			if tt.fifo {
				if err := syscall.Mkfifo(path, 0o600); err != nil {
					t.Skipf("no FIFO: %v", err)
				}
			} else if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
			def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile)
			// Opening a FIFO with no writer blocks, so the wait is bounded.
			done := make(chan []model.Message, 1)
			go func() {
				done <- def.RunFile(context.Background(), model.File{Path: path, Name: tt.name, Size: -1}, ScopeFile, batch, rules)
			}()
			select {
			case msgs := <-done:
				if len(msgs) != 0 {
					t.Errorf("a non-regular file must produce no message, got %+v", msgs)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the scan blocked opening a non-regular file")
			}
		})
	}
}

func TestMissingArchiveNotedOnce(t *testing.T) {
	file := model.NewFile(filepath.Join(t.TempDir(), "gone.zip"), "", 0, "")
	if msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file); len(msgs) != 0 {
		t.Errorf("file scope must leave the archive to the member walk, got %+v", msgs)
	}
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, file)
	if len(msgs) != 1 || msgs[0].Kind == model.Finding || !msgs[0].Transient || msgs[0].Content != "Content scan skipped: the archive could not be read." {
		t.Errorf("want one transient archive read skip ack, got %+v", msgs)
	}
}

// streamTestFile writes a text file of the given size into t.TempDir, filled
// with keyword-free filler lines, then copies each plant over its offset.
func streamTestFile(t *testing.T, size int, plants map[int]string) model.File {
	t.Helper()
	return streamTestFileNamed(t, "series.txt", size, plants)
}

// streamTestFileNamed is streamTestFile under a name of the caller's choosing,
// for a fixture whose name a rule's selector reads.
func streamTestFileNamed(t *testing.T, name string, size int, plants map[int]string) model.File {
	t.Helper()
	line := []byte("2026-08-11 sensor=alpha depth_m=12.5 temperature_c=8.71 status=ok\n")
	content := make([]byte, size)
	for i := 0; i < size; i += len(line) {
		copy(content[i:], line)
	}
	for offset, plant := range plants {
		copy(content[offset:], plant)
	}
	path := filepath.Join(t.TempDir(), name)
	testkit.WriteFile(t, path, content)
	return model.File{Path: path, Name: name, DisplayName: name}
}

func TestIsFreeOfKeywords_StreamedLargeFile(t *testing.T) {
	// 512KB past the streaming threshold, read as two chunks.
	const fileSize = config.StreamChunk + 512*1024
	tests := []struct {
		name     string
		keywords []string
		plants   map[int]string
		expect   []string // non-skipped message contents, as a multiset
	}{
		{
			// Chunk 1 ends with "pass", the 2KB overlap replays it in front of
			// chunk 2 where the full keyword matches - exactly once.
			name:     "keyword straddling the first chunk boundary is found once",
			keywords: []string{"password"},
			plants:   map[int]string{config.StreamChunk - 4: "password"},
			expect:   []string{"Keywords found: 'password'"},
		},
		{
			// The same keyword in two chunks is named once.
			name:     "same keyword in two chunks deduplicates to one message",
			keywords: []string{"password"},
			plants:   map[int]string{1000: "password", config.StreamChunk + 200*1024: "password"},
			expect:   []string{"Keywords found: 'password'"},
		},
		{
			// Keywords found in different chunks are one finding, joined
			// and sorted, exactly as the whole-file path reports them.
			name:     "two different keywords in two chunks are one finding",
			keywords: []string{"secretkey", "password"},
			plants:   map[int]string{1000: "secretkey", config.StreamChunk + 200*1024: "password"},
			expect:   []string{"Keywords found: 'password', 'secretkey'"},
		},
		{
			// Casings of one keyword are one keyword, named with the casing of the
			// chunk it was first found in. The second keyword keeps the set searched
			// in the later chunk, where the first one repeats.
			name:     "differently cased repeats collapse to the first chunk's casing",
			keywords: []string{"admin", "root"},
			plants:   map[int]string{1000: "Admin", config.StreamChunk + 200*1024: "ADMIN root"},
			expect:   []string{"Keywords found: 'Admin', 'root'"},
		},
		{
			name:     "large file without keywords yields no message",
			keywords: []string{"password"},
			plants:   nil,
			expect:   nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := streamTestFile(t, fileSize, tt.plants)
			cfg := config.Config{
				General: &config.GeneralConfig{MaxFileSize: 1024 * 1024 * 1024},
				Rules: []config.RuleSpec{{
					Name: "IsFreeOfKeywords", Check: "IsFreeOfKeywords", Enabled: true,
					Params: []map[string]interface{}{
						{"keywords": tt.keywords, "info": "Keywords found:"},
					},
				}},
			}

			messages := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)

			var got []string
			for _, m := range messages {
				if m.Kind != model.Finding {
					t.Fatalf("unexpected skip message: %q", m.Content)
				}
				got = append(got, m.Content)
			}
			sort.Strings(got)
			want := append([]string(nil), tt.expect...)
			sort.Strings(want)
			if len(got) != len(want) {
				t.Fatalf("expected %d messages %v, got %v", len(want), want, got)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Errorf("expected message %v, got %v", want[i], got[i])
				}
			}

			// A file reports the same whatever its size: the whole-file scan
			// of the same bytes gives the same findings.
			content, err := os.ReadFile(file.Path)
			if err != nil {
				t.Fatal(err)
			}
			var whole []string
			for _, m := range isFreeOfKeywordsCoreList(file, tt.keywords, "Keywords found:", [][]byte{content}) {
				whole = append(whole, m.Content)
			}
			if !slices.Equal(got, whole) {
				t.Errorf("streamed %v, whole-file %v", got, whole)
			}
		})
	}
}

// TestStreamedDedupIsPerUnit pins that the streamed scan collects matches
// per unit.
func TestStreamedDedupIsPerUnit(t *testing.T) {
	// The keyword sits in both chunks, so the counts below also prove the dedup
	// still spans the file: one finding per unit, not one per unit per chunk.
	file := streamTestFile(t, config.StreamChunk+512*1024, map[int]string{1000: "password", config.StreamChunk + 200*1024: "password"})
	// Two keyword lists with one info differ, so the rules bind two units, while only
	// "password" is in the file: the findings stay identical, which the unit key must separate.
	cfg := config.Config{
		General: &config.GeneralConfig{MaxFileSize: 1024 * 1024 * 1024},
		Rules: []config.RuleSpec{
			{Name: "credentials-narrow", Check: "IsFreeOfKeywords", Enabled: true, Params: []map[string]interface{}{
				{"keywords": []string{"password"}, "info": "Keywords found:"},
			}},
			{Name: "credentials-wide", Check: "IsFreeOfKeywords", Enabled: true, Params: []map[string]interface{}{
				{"keywords": []string{"password", "passphrase"}, "info": "Keywords found:"},
			}},
		},
	}

	reported := map[string]int{}
	for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file) {
		if m.Kind != model.Finding {
			t.Fatalf("unexpected skip message: %q", m.Content)
		}
		if m.Content != "Keywords found: 'password'" {
			t.Errorf("unexpected finding %q", m.Content)
		}
		if len(m.Rules) != 1 {
			t.Fatalf("finding %q names %v, want the one rule that produced it", m.Content, m.Rules)
		}
		reported[m.Rules[0]]++
	}
	if len(reported) != 2 || reported["credentials-narrow"] != 1 || reported["credentials-wide"] != 1 {
		t.Errorf("findings by rule = %v, want one each from credentials-narrow and credentials-wide", reported)
	}
}

// TestStreamedSharedUnitNamesEveryMatchingRule covers the merge on the streamed path:
// two rules with the same keywords bind ONE unit, so a file both gates admit is
// scanned once and reports one finding naming both rules.
func TestStreamedSharedUnitNamesEveryMatchingRule(t *testing.T) {
	// Same parameters, different selectors: that is what makes these two rules
	// one unit.
	params := []map[string]interface{}{{"keywords": []string{"password"}, "info": "Keywords found:"}}
	cfg := config.Config{
		General: &config.GeneralConfig{MaxFileSize: 1024 * 1024 * 1024},
		Rules: []config.RuleSpec{
			{Name: "credentials-by-name", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`^series`}, Params: params},
			{Name: "credentials-by-suffix", Check: "IsFreeOfKeywords", Enabled: true, IgnoreCase: true, Include: []string{`\.txt$`}, Params: params},
		},
	}
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", cfg, ScopeFile)
	if got := len(batch.merged.units); got != 1 {
		t.Fatalf("two rules that bound the same parameters must be one unit, got %d", got)
	}

	// The keyword sits in both chunks, so one finding per file also proves the
	// dedup still spans the file.
	plants := map[int]string{1000: "password", config.StreamChunk + 200*1024: "password"}
	cases := []struct {
		file model.File
		want []string
	}{
		{streamTestFile(t, config.StreamChunk+512*1024, plants), []string{"credentials-by-name", "credentials-by-suffix"}},
		{streamTestFileNamed(t, "notes.txt", config.StreamChunk+512*1024, plants), []string{"credentials-by-suffix"}},
	}
	for _, tc := range cases {
		t.Run(tc.file.Name, func(t *testing.T) {
			// The selection the dispatch runs per (file, rule) before it
			// invokes the check.
			var subjects gateSubjects
			subjects.set(tc.file)
			var matched []*BoundRule
			for _, rule := range rules {
				if rule.match(&subjects) {
					matched = append(matched, rule)
				}
			}
			if len(matched) != len(tc.want) {
				t.Fatalf("%d rules admit the file, want %d", len(matched), len(tc.want))
			}
			msgs := def.RunFile(context.Background(), tc.file, ScopeFile, batch, matched)
			if len(msgs) != 1 {
				t.Fatalf("the shared unit must report once, got %d: %v", len(msgs), msgs)
			}
			if want := "Keywords found: 'password'"; msgs[0].Content != want {
				t.Errorf("finding %q, want %q", msgs[0].Content, want)
			}
			if !slices.Equal(msgs[0].Rules, tc.want) {
				t.Errorf("the finding names %q, want %q", msgs[0].Rules, tc.want)
			}
		})
	}
}

// memberKeywordConfig is the config the two archive-member cases below share:
// the given member rules of the keyword check, plus the scan bounds the walk
// reads from the batch.
func memberKeywordConfig(rules ...config.RuleSpec) config.Config {
	return config.Config{
		General: &config.GeneralConfig{MaxFileSize: 1024 * 1024 * 1024},
		Rules:   rules,
	}
}

func TestMemberFindingNamesItsRules(t *testing.T) {
	tokens := testkit.MemberRule("raw-members", []string{"raw/"}, false)
	tokens.Params = []map[string]interface{}{{"keywords": []string{"token"}, "info": "found"}}
	defaultSubject := testkit.MemberRule("data-members", []string{"data/"}, false)
	defaultSubject.Subject = "" // a member rule reads the path by default
	cases := []struct {
		name    string
		rules   []config.RuleSpec
		units   int
		members []testkit.Member
		want    map[string][]string // member -> the rules its one finding names
	}{
		{
			// Same parameters, different member selectors: one unit.
			"same parameters, one rule folding case",
			[]config.RuleSpec{defaultSubject, testkit.MemberRule("raw-members", []string{"raw/"}, true)},
			1,
			[]testkit.Member{
				{"data/one.csv", "a password here"},
				{"raw/two.csv", "a password here too"},
				{"docs/three.csv", "a password no gate admits"},
				{"data/raw/four.csv", "a password both gates admit"},
			},
			map[string][]string{"data/one.csv": {"data-members"}, "raw/two.csv": {"raw-members"}, "data/raw/four.csv": {"data-members", "raw-members"}},
		},
		{
			// Both case-sensitive: the walk skips members by the union of their literals.
			"different keywords, both case-sensitive",
			[]config.RuleSpec{testkit.MemberRule("data-members", []string{"data/"}, false), tokens},
			2,
			[]testkit.Member{
				{"data/one.csv", "password token"},
				{"raw/two.csv", "password token"},
				{"docs/three.csv", "password token"},
			},
			map[string][]string{"data/one.csv": {"data-members"}, "raw/two.csv": {"raw-members"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", memberKeywordConfig(tc.rules...), ScopeArchiveMember)
			if got := len(batch.merged.units); got != tc.units {
				t.Fatalf("want %d units, got %d", tc.units, got)
			}
			found := map[string][]string{}
			for _, m := range def.RunFile(context.Background(), packageArchive(t, "zip", tc.members...), ScopeArchiveMember, batch, rules) {
				if m.Kind != model.Finding {
					continue
				}
				src, ok := m.Source.(model.File)
				if !ok {
					t.Fatalf("finding without a file source: %+v", m)
				}
				if previous, twice := found[src.Name]; twice {
					t.Fatalf("member %q was reported twice, by %v and by %v", src.Name, previous, m.Rules)
				}
				found[src.Name] = m.Rules
			}
			if len(found) != len(tc.want) {
				t.Fatalf("%d members reported, want %d: %v", len(found), len(tc.want), found)
			}
			for member, names := range tc.want {
				if !slices.Equal(found[member], names) {
					t.Errorf("member %q: the finding names %q, want %q", member, found[member], names)
				}
			}
		})
	}
}

// An ignoreCase member rule turns off the pre-filter on the walk, so the
// per-rule filters alone must keep out a member no rule addresses.
func TestArchiveMemberGateSkipsUnadmittedMember(t *testing.T) {
	cfg := memberKeywordConfig(
		testkit.MemberRule("data-members", []string{"data/"}, false),
		testkit.MemberRule("raw-members", []string{"raw/"}, true),
	)
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember)
	if batch.admit != nil {
		t.Fatal("an ignoreCase member rule must disable the union pre-filter, so the iterator yields every member")
	}

	archive := packageArchive(t, "zip",
		testkit.Member{"data/one.csv", "a password here"},
		testkit.Member{"raw/two.csv", "a password here too"},
		testkit.Member{"docs/three.csv", "a password no rule addresses"},
	)
	scanned := map[string]int{}
	for _, m := range def.RunFile(context.Background(), archive, ScopeArchiveMember, batch, rules) {
		if m.Kind != model.Finding {
			continue
		}
		src, ok := m.Source.(model.File)
		if !ok {
			t.Fatalf("finding without a file source: %+v", m)
		}
		scanned[src.Name]++
	}
	// The admitted members carry the same keyword, so their findings are what
	// says the member below was gated out rather than merely unscanned.
	for _, member := range []string{"data/one.csv", "raw/two.csv"} {
		if scanned[member] != 1 {
			t.Errorf("member %q produced %d findings, want the one its gate's scan yields", member, scanned[member])
		}
	}
	if n := scanned["docs/three.csv"]; n != 0 {
		t.Errorf("no member gate admits docs/three.csv: it must not be scanned, got %d finding(s)", n)
	}
}

func TestIsFreeOfKeywords_BinaryFileEmitsSkipMessage(t *testing.T) {
	data := []byte{0x00, 0x01, 0x02, 0x00, 0xff, 0xfe}
	path := tempFile(t, data)
	file := model.File{Path: path, Name: "blob.bin", DisplayName: "blob.bin"}

	cfg := keywordConfig([]string{"password"})

	messages := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)
	if len(messages) != 1 || messages[0].Kind == model.Finding || messages[0].Content != "Content scan skipped: binary file." {
		t.Fatalf("want one binary skip, got %+v", messages)
	}
	if src, ok := messages[0].Source.(model.File); !ok || src.Path != path {
		t.Errorf("expected File source with path %q, got %+v", path, messages[0].Source)
	}

	// The same bytes as an archive member get the same skip, on the member,
	// in every archive format.
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			archive := model.NewFile(testkit.WriteFile(t, filepath.Join(t.TempDir(), "a."+format),
				testkit.Archive(t, format, testkit.Member{"dir/blob.bin", string(data)})), "a."+format, -1, "")
			messages := runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive)
			if len(messages) != 1 || messages[0].Kind == model.Finding || messages[0].Content != "Content scan skipped: binary file." {
				t.Fatalf("want one binary member skip, got %+v", messages)
			}
			if src, ok := messages[0].Source.(model.File); !ok || src.Name != "dir/blob.bin" || src.ArchiveName != "a."+format {
				t.Errorf("the skip must name the member, got %+v", messages[0].Source)
			}
		})
	}
}

// TestIsFreeOfKeywords_RoutesOnNameNotPath pins content routing on the file
// name: a CKAN FileStore path has no extension, only the resource name does.
func TestIsFreeOfKeywords_RoutesOnNameNotPath(t *testing.T) {
	read := func(path string) []byte {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	tests := []struct {
		name    string
		data    []byte
		keyword string
		raw     string // a keyword only the raw bytes hold: no finding for it
	}{
		{"test.xlsx", read("../testdata/test.xlsx"), "column2", ""},
		{"test.docx", read("../testdata/test.docx"), "page", ""},
		{"doc.pdf", testkit.PDF("clean first page", "the password lives here"), "password", "endstream"},
		// Control bytes fail the sniff; only the .txt name marks it as text.
		{"notes.txt", append([]byte("password=hunter2\n"), bytes.Repeat([]byte{0x01}, 40)...), "password", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "resources", "3f2", "a1b", "c9d-0000-1111")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			testkit.WriteFile(t, path, tt.data)
			file := model.File{Path: path, Name: tt.name}
			msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{tt.keyword}), ScopeFile, file)
			found := false
			for _, m := range msgs {
				if m.Kind == model.Finding && strings.Contains(strings.ToLower(m.Content), tt.keyword) {
					found = true
				}
			}
			if !found {
				t.Errorf("keyword %q must be detected in %s at an extensionless path, got %v", tt.keyword, tt.name, msgs)
			}
			if tt.raw == "" {
				return
			}
			for _, m := range runRule(t, "IsFreeOfKeywords", keywordConfig([]string{tt.raw}), ScopeFile, file) {
				if m.Kind == model.Finding {
					t.Errorf("%s at an extensionless path was scanned raw: %v", tt.name, m)
				}
			}
		})
	}
}

func TestKeywordFindingsCarryTheScannedFile(t *testing.T) {
	textPath := filepath.Join(t.TempDir(), "notes.txt")
	testkit.WriteFile(t, textPath, []byte("the password lives here, hunter2 too, and secretkey as well\n"))
	// Several scans over ONE acquisition: two parameter sets of one rule and a
	// second rule beside it. Every finding must carry the box the first one
	// made, so a stamp that only reaches the first scan's findings fails here.
	shared := keywordConfig([]string{"password"})
	shared.Rules[0].Name = "credentials"
	shared.Rules[0].Params = append(shared.Rules[0].Params, map[string]interface{}{
		"keywords": []string{"hunter2"},
		"info":     "A second parameter set found:",
	})
	shared.Rules = append(shared.Rules, config.RuleSpec{
		Name: "internals", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"secretkey"}, "info": "A second rule found:"},
		},
	})

	tests := []struct {
		name     string
		file     model.File
		scope    Scope
		cfg      config.Config
		findings int // how many findings the fixture yields, so a silent miss fails
	}{
		{
			name:     "whole text file, two rules and three parameter sets",
			file:     model.File{Path: textPath, Name: "notes.txt"},
			scope:    ScopeFile,
			cfg:      shared,
			findings: 3,
		},
		{
			name:     "streamed text file",
			file:     streamTestFile(t, config.StreamChunk+512*1024, map[int]string{1000: "password"}),
			scope:    ScopeFile,
			cfg:      keywordConfig([]string{"password"}),
			findings: 1,
		},
		{
			name:     "OOXML container",
			file:     model.File{Path: "../testdata/test.xlsx", Name: "test.xlsx"},
			scope:    ScopeFile,
			cfg:      keywordConfig([]string{"column2"}),
			findings: 1,
		},
		{
			name:     "PDF",
			file:     namedFile(t, "doc.pdf", testkit.PDF("the password lives here")),
			scope:    ScopeFile,
			cfg:      keywordConfig([]string{"password"}),
			findings: 1,
		},
		{
			// The member file the walk builds, not the archive: its Path is
			// still the archive's, which is what the assertion below reads.
			name:     "archive member",
			file:     model.File{Path: "../testdata/archives/one_of_each.zip", Name: "one_of_each.zip", DisplayName: "one_of_each.zip", IsArchive: true},
			scope:    ScopeArchiveMember,
			cfg:      keywordConfig([]string{"password"}),
			findings: 5,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := 0
			for _, m := range runRule(t, "IsFreeOfKeywords", tt.cfg, tt.scope, tt.file) {
				if m.Kind != model.Finding {
					continue
				}
				findings++
				src, ok := m.Source.(model.File)
				if !ok {
					t.Fatalf("finding %q carries no file source: %+v", m.Content, m.Source)
				}
				if src.Path != tt.file.Path {
					t.Errorf("finding %q is sourced at %q, want the scanned file %q", m.Content, src.Path, tt.file.Path)
				}
			}
			if findings != tt.findings {
				t.Fatalf("%d findings over %q, want %d: the source assertions above did not run over what this case scans", findings, tt.file.Path, tt.findings)
			}
		})
	}
}

func TestLowerIntoMatchesBytesToLower(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"ASCII uppercase at boundaries", "Abc mIxEd caSE xyZ"},
		{"umlauts", "Grüße aus Dübendorf, Öl und Äpfel"},
		{"dotted capital I U+0130", "İstanbul İİ"},
		{"kelvin sign U+212A", "273.15K and K"},
		{"invalid single byte", "abc\xffdef"},
		{"truncated multi-byte at end", "grüße\xc3"},
	}

	scratch := make([]byte, 0, 8) // deliberately small: forces growth via append
	for _, tc := range cases {
		src := []byte(tc.src)
		want := bytes.ToLower(src)
		scratch = lowerInto(scratch, src)
		if !bytes.Equal(scratch, want) {
			t.Errorf("%s: lowerInto = %q, want %q", tc.name, scratch, want)
		}
	}
}

// TestStreamReadsNoFurtherThanTheGatedSize: the streamed read stops at the size
// the content-scan gate passed, so a file that grew after the gate - here, by a
// keyword past that size - is scanned as it was.
func TestStreamReadsNoFurtherThanTheGatedSize(t *testing.T) {
	_, rules, batch := bindTestRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile)
	file := streamTestFile(t, 2*config.StreamChunk, map[int]string{2*config.StreamChunk - 100: "password"})
	if msgs := streamKeywords(context.Background(), file, config.StreamChunk+1, batch, rules); len(msgs) != 0 {
		t.Errorf("read past the gated size: %+v", msgs)
	}
	if msgs := streamKeywords(context.Background(), file, 2*config.StreamChunk, batch, rules); len(msgs) != 1 {
		t.Errorf("the whole file must find the keyword, got %+v", msgs)
	}
}

// TestMemberSkipsFollowEachRulesOwnFilter: with several member rules the
// walk runs the union of their filters and each rule's own filter is applied
// after it.
func TestMemberSkipsFollowEachRulesOwnFilter(t *testing.T) {
	binary := "\x00\x01\x02\x00\xff\xfe"
	archive := model.NewFile(testkit.WriteFile(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Zip(t,
		testkit.Member{"photo.jpg", binary},
		testkit.Member{"notes.bin", binary},
		testkit.Member{"data.dat", binary},
		testkit.Member{"sub/data.dat", binary})), "a.zip", -1, "")
	r1 := testkit.MemberRule("r1", nil, false)
	r1.Exclude = []string{`\.(jpg|dat)$`}
	r2 := testkit.MemberRule("r2", []string{`^data\.dat$`}, false) // the path: data.dat only
	r2.Params = []map[string]interface{}{{"keywords": []string{"secret"}, "info": "found"}}
	r3 := testkit.MemberRule("r3", []string{`^data\.dat$`}, false) // the base name: both
	r3.Subject = "name"
	r3.Params = []map[string]interface{}{{"keywords": []string{"token"}, "info": "found"}}
	cfg := config.Config{General: &config.GeneralConfig{}, Rules: []config.RuleSpec{r1, r2, r3}}

	var got []string
	for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive) {
		src, _ := m.Source.(model.File)
		got = append(got, src.Name+": "+m.Content)
	}
	want := []string{
		"notes.bin: Content scan skipped: binary file.",
		"data.dat: Content scan skipped: binary file.",
		"sub/data.dat: Content scan skipped: binary file.",
	}
	if !slices.Equal(got, want) {
		t.Errorf("skips\n %q\nwant %q", got, want)
	}
}

// errAfter reports itself cancelled from the n-th Err() call on. A scan walks
// an archive in ONE goroutine, so counting the cancellation points it passes
// cuts the scan at an exact place - where a deadline would race the machine.
type errAfter struct {
	context.Context
	calls int
	limit int
}

func (c *errAfter) Err() error {
	c.calls++
	if c.calls > c.limit {
		return context.Canceled
	}
	return nil
}

// TestKeywordScanStopsOnCancellation pins the ctx exits of the keyword scan
// - the archive-member walk and the body-entry loop - through the exported
// RunFile contract.
func TestKeywordScanStopsOnCancellation(t *testing.T) {
	cfg, err := config.LoadConfig("../testdata/test_config.toml")
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}
	for i := range cfg.Rules {
		if cfg.Rules[i].Check == "IsFreeOfKeywords" {
			cfg.Rules[i].Include, cfg.Rules[i].Exclude = nil, nil
		}
	}

	// Five small members, each holding the keyword "password", so a cut between
	// members is observable as a shorter finding list.
	var members []testkit.Member
	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt", "e.txt"} {
		members = append(members, testkit.Member{name, "the password of " + name + "\n"})
	}
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "five.zip"), members...)
	archive := model.File{Path: path, Name: "five.zip", DisplayName: "five.zip", IsArchive: true}
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", *cfg, ScopeArchiveMember)

	findings := func(ctx context.Context) []string {
		var out []string
		for _, message := range def.RunFile(ctx, archive, ScopeArchiveMember, batch, rules) {
			if message.Kind != model.Finding {
				continue // iterator acknowledgements are not findings
			}
			out = append(out, message.Content)
		}
		return out
	}

	full := findings(context.Background())
	if len(full) < 2 {
		t.Fatalf("fixture must yield findings from at least two members for the cut to be observable, got %v", full)
	}
	expected := make(map[string]int, len(full))
	for _, finding := range full {
		expected[finding]++
	}

	// One cancellation point per member plus one per (keyword set, body entry);
	// this bound clears the fixture's members with room for more keyword sets.
	sawStrictSubset := false
	for limit := 1; limit <= 4*len(full)+16; limit++ {
		got := findings(&errAfter{Context: context.Background(), limit: limit})
		if len(got) > len(full) {
			t.Fatalf("cut at %d produced MORE findings (%d) than the uncancelled scan (%d)", limit, len(got), len(full))
		}
		seen := make(map[string]int, len(got))
		for _, finding := range got {
			seen[finding]++
			if seen[finding] > expected[finding] {
				t.Errorf("cut at %d invented a finding absent from the full scan: %q", limit, finding)
			}
			if strings.Contains(strings.ToLower(finding), "context canceled") {
				t.Errorf("cut at %d surfaced cancellation as a finding: %q", limit, finding)
			}
		}
		if len(got) > 0 && len(got) < len(full) {
			sawStrictSubset = true
		}
	}
	if !sawStrictSubset {
		t.Fatal("no cut yielded a strict non-empty subset: the ctx.Err() exits in the archive walk and the keyword scan are unobservable, so deleting them would keep this suite green")
	}

	// The strict subset above proves the SCAN stops finding; it does not prove
	// the WALK stops, because a scan that returns nothing per member looks the
	// same from the findings.
	units := 0
	for _, rule := range rules {
		units += len(rule.units)
	}
	walkStopBudget := 3*units + 1
	cut := &errAfter{Context: context.Background(), limit: 1}
	findings(cut)
	if cut.calls > walkStopBudget {
		t.Errorf("the archive walk consulted ctx %d times after being cancelled at its first member (budget %d for %d units): it kept walking instead of breaking out", cut.calls, walkStopBudget, units)
	}
}

// TestArchiveBudgetIndependentOfRuleCount pins that an archive is opened and walked once per
// file and check, so its member cap and unpack limit count once however many rules match.
func TestArchiveBudgetIndependentOfRuleCount(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "budget.zip"),
		testkit.Member{"small_a.txt", "password in a small member\n"},
		testkit.Member{"small_b.txt", "/Users/rdm in a small member\n"},
		testkit.Member{"big_a.txt", strings.Repeat("x", 4096)},
		testkit.Member{"big_b.txt", strings.Repeat("y", 4096)},
	)
	archive := model.NewFile(path, "budget.zip", -1, "")

	// A member cap of 1KB leaves the two big members unscanned, so the iterator
	// records one skip acknowledgement each - the per-archive budget made
	// visible.
	general := benchGeneral()
	general.MaxFileSize = 1024

	def, _ := NewRegistry().lookup("IsFreeOfKeywords")
	count := func(ruleCount int) (skips, findings int) {
		rules := make([]*BoundRule, 0, ruleCount)
		for i := 0; i < ruleCount; i++ {
			rule, err := def.Bind(config.RuleSpec{
				Name:  benchKeywordInfos[i],
				Check: "IsFreeOfKeywords",
				Params: []map[string]interface{}{
					{"keywords": benchKeywordGroups[i], "info": benchKeywordInfos[i]},
				},
			}, general)
			if err != nil {
				t.Fatalf("bind rule %d: %v", i, err)
			}
			rules = append(rules, rule)
		}
		batch := mergedBatch(t, general, rules...)
		for _, m := range def.RunFile(context.Background(), archive, ScopeArchiveMember, batch, rules) {
			if m.Kind != model.Finding {
				skips++
			} else {
				findings++
			}
		}
		return skips, findings
	}

	oneSkips, oneFindings := count(1)
	if oneSkips == 0 || oneFindings == 0 {
		t.Fatalf("fixture must produce both skips and findings, got %d/%d", oneSkips, oneFindings)
	}
	threeSkips, threeFindings := count(3)
	if threeSkips != oneSkips {
		t.Errorf("skip acknowledgements must not scale with the rule count: %d with 1 rule, %d with 3", oneSkips, threeSkips)
	}
	if threeFindings <= oneFindings {
		t.Errorf("more rules must find more, got %d with 1 rule and %d with 3", oneFindings, threeFindings)
	}
}

// TestBindKeywordsMultipleParamSets pins the [[rule.params]] batching: ONE
// rule carries N parameter sets, each matched and reported with its own info -
// exactly as a legacy section's keywordArguments list bound.
func TestBindKeywordsMultipleParamSets(t *testing.T) {
	path := tempFile(t, []byte("the password sits next to Q:\\share\n"))
	defer os.Remove(path)
	general := &config.GeneralConfig{MaxFileSize: 1024 * 1024}
	def, _ := NewRegistry().lookup("IsFreeOfKeywords")
	rule, err := def.Bind(config.RuleSpec{
		Name: "multi", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "credential keyword"},
			{"keywords": []string{"Q:"}, "info": "internal keyword"},
		},
	}, general)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	rules := []*BoundRule{rule}
	msgs := def.RunFile(context.Background(), model.File{Path: path, Name: "notes.txt"}, ScopeFile, mergedBatch(t, general, rules...), rules)
	if len(msgs) != 2 {
		t.Fatalf("expected one finding per parameter set, got %v", msgs)
	}
	if !strings.Contains(msgs[0].Content, "credential keyword") || !strings.Contains(msgs[1].Content, "internal keyword") {
		t.Errorf("each set must report with its own info: %v", msgs)
	}
}

// TestTopLevelPDFReportsLikeTextFile: a top-level PDF is reported like a text
// file with the same text - one finding per rule, each keyword quoted once, no
// page cited - however many pages the keywords are spread over.
func TestTopLevelPDFReportsLikeTextFile(t *testing.T) {
	text := findingsOf(t, "notes.txt", []byte("a Password here\nnothing\nPASSWORD again\nroot and password\n"))
	if len(text) != 1 {
		t.Fatalf("the text file: want one finding, got %q", text)
	}
	got := findingsOf(t, "notes.pdf", testkit.PDF("a Password here", "nothing", "PASSWORD again", "root and password"))
	if !slices.Equal(got, text) {
		t.Errorf("findings %q, want the text file's %q", got, text)
	}
}

// PDFium accepts the "%PDF" magic up to offset 1024, not 1025.
func TestTopLevelPDFOutcomes(t *testing.T) {
	threePages := testkit.PDF("password on page one", "page two", "page three")
	big := testkit.PDF("password inside a big pdf")
	tests := []struct {
		name      string
		data      []byte
		keyword   string
		pages     int   // maxPDFPages; 0 = default
		size      int64 // maxPDFFileSize; 0 = default
		locked    bool  // chmod 0
		finding   bool
		note      string // a part of the one note; "" for none
		transient bool
	}{
		{"keyword on page two", testkit.PDF("clean first page", "the password lives here"), "password", 0, 0, false, true, "", false},
		{"absent keyword", testkit.PDF("clean first page", "the password lives here"), "zzz-not-present", 0, 0, false, false, "", false},
		{"over maxPDFPages, no page scanned", threePages, "password", 2, 0, false, false, "more pages than maxPDFPages", false},
		{"at maxPDFPages", threePages, "password", 3, 0, false, true, "", false},
		{"over maxPDFFileSize", big, "password", 0, int64(len(big)) - 1, false, false, "larger than maxPDFFileSize", false},
		{"junk before the magic", append([]byte("JUNKJUNK"), testkit.PDF("hidden password here")...), "password", 0, 0, false, true, "", false},
		{"text misnamed .pdf", []byte("plain text with a password inside\n"), "password", 0, 0, false, true, "", false},
		{"magic at offset 1024 is read as PDF", append(bytes.Repeat([]byte{' '}, 1024), testkit.PDF("hidden password here")...), "endstream", 0, 0, false, false, "", false},
		{"magic at offset 1025 is read as text", append(bytes.Repeat([]byte{' '}, 1025), testkit.PDF("hidden password here")...), "endstream", 0, 0, false, true, "", false},
		{"no text", testkit.PDF("", ""), "password", 0, 0, false, false, "the PDF has no text", false},
		{"unreadable", testkit.PDF("some text"), "password", 0, 0, true, false, "could not be read", true},
		{"malformed", append([]byte("%PDF-1.4\n"), bytes.Repeat([]byte{0x13, 0x00, 0x42}, 2048)...), "password", 0, 0, false, false, "the PDF could not be read", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := namedFile(t, "doc.pdf", tt.data)
			if tt.locked {
				if os.Geteuid() == 0 {
					t.Skip("chmod 0 does not block root")
				}
				if err := os.Chmod(file.Path, 0); err != nil {
					t.Fatal(err)
				}
			}
			cfg := keywordConfig([]string{tt.keyword})
			cfg.General.MaxPDFPages, cfg.General.MaxPDFFileSize = tt.pages, tt.size
			var notes []model.Message
			found := false
			for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file) {
				if m.Kind != model.Finding {
					notes = append(notes, m)
					continue
				}
				if !strings.Contains(m.Content, tt.keyword) {
					t.Errorf("unexpected finding %q", m.Content)
				}
				found = true
			}
			if found != tt.finding {
				t.Errorf("keyword %q found = %v, want %v", tt.keyword, found, tt.finding)
			}
			if tt.note == "" {
				if len(notes) != 0 {
					t.Errorf("want no note, got %+v", notes)
				}
				return
			}
			if len(notes) != 1 || !strings.Contains(notes[0].Content, tt.note) || notes[0].Transient != tt.transient {
				t.Errorf("want one note with %q, Transient %v; got %+v", tt.note, tt.transient, notes)
			}
		})
	}
}

func TestTopLevelPDFWithoutEnding(t *testing.T) {
	tests := []struct {
		name, data, want string
	}{
		{"read as a PDF", string(testkit.PDF(strings.Repeat("clean ", 1500), "the password lives here")), "password"},
		{"unparsable is binary", "%PDF-1.4\n\x00\x01 garbage password\n", "binary file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := namedFile(t, "attachment", []byte(tt.data))
			msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password", "helvetica"}), ScopeFile, file)
			if len(msgs) != 1 || !strings.Contains(msgs[0].Content, tt.want) || strings.Contains(strings.ToLower(msgs[0].Content), "helvetica") {
				t.Errorf("want one message with %q and no font name, got %+v", tt.want, msgs)
			}
		})
	}
}

// packageArchive writes members as package.<format> ("zip", "tar" or
// "tar.gz") and returns it as the archive the walk is handed.
func packageArchive(t *testing.T, format string, members ...testkit.Member) model.File {
	t.Helper()
	name := "package." + format
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), name), testkit.Archive(t, format, members...))
	return model.File{Path: path, Name: name, IsArchive: true}
}

func TestKeywordInArchivedContainers(t *testing.T) {
	read := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	members := []testkit.Member{
		{"docs/secret.pdf", string(testkit.PDF("clean cover", "the password lives here"))},
		{"long.pdf", string(testkit.PDF("password on page one", "page two", "page three"))},
		{"report.xlsx", read("../testdata/test.xlsx")},
		{"notes.docx", read("../testdata/test.docx")},
		{"notes.pdf", "plain text with a token inside\n"},
		{"decoy.txt", "nothing to see here\n"},
	}
	want := map[string]string{"docs/secret.pdf": "password", "report.xlsx": "column2", "notes.docx": "page", "notes.pdf": "token"}
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			archive := packageArchive(t, format, members...)
			cfg := keywordConfig([]string{"password", "column2", "page", "token"})
			cfg.General.MaxPDFPages = 2
			found := map[string]string{}
			var notes []string
			for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive) {
				src, _ := m.Source.(model.File)
				if src.ArchiveName != archive.Name {
					t.Errorf("message not attributed to the archive: %+v", m)
				}
				if m.Kind != model.Finding {
					notes = append(notes, src.Name+": "+m.Content)
					continue
				}
				found[src.Name] = strings.ToLower(m.Content)
			}
			if len(found) != len(want) {
				t.Errorf("findings on %v, want on %v", found, want)
			}
			for member, keyword := range want {
				if !strings.Contains(found[member], keyword) {
					t.Errorf("%s: finding %q, want one naming %q", member, found[member], keyword)
				}
			}
			if len(notes) != 1 || !strings.HasPrefix(notes[0], "long.pdf: ") || !strings.Contains(notes[0], "more pages than maxPDFPages") {
				t.Errorf("want the one page-count note on long.pdf, got %q", notes)
			}
			for _, m := range runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"zzz-not-present"}), ScopeArchiveMember, archive) {
				if m.Kind == model.Finding {
					t.Errorf("no finding expected for an absent keyword, got %v", m)
				}
			}
		})
	}
}

func TestCancelledScanOfPDFReportsNothing(t *testing.T) {
	data := testkit.PDF("the password lives here")
	file := namedFile(t, "doc.pdf", data)
	for _, tc := range []struct {
		name    string
		size    int64  // maxPDFFileSize; 0 = default
		control string // a part of what a live scan reports
		limit   int    // the Err() calls that pass before the cut
	}{
		// The first Err() call is the gate before the whole-document read, the
		// second pdf.Read's own pre-pool gate, the third the one holding a worker.
		{"cut inside the read", 0, "password", 2},
		// The gate before the read is silent: past it, the size note would show.
		{"cut before the size gate", int64(len(data)) - 1, "larger than maxPDFFileSize", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := keywordConfig([]string{"password"})
			cfg.General.MaxPDFFileSize = tc.size
			def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", cfg, ScopeFile)
			if live := def.RunFile(context.Background(), file, ScopeFile, batch, rules); len(live) != 1 || !strings.Contains(live[0].Content, tc.control) {
				t.Fatalf("control: a live scan must report %q, got %+v", tc.control, live)
			}
			for _, m := range def.RunFile(&errAfter{Context: context.Background(), limit: tc.limit}, file, ScopeFile, batch, rules) {
				t.Errorf("a cancelled scan must report nothing, got %+v", m)
			}
		})
	}
}

const xlsxNS = `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`

// partialXLSX has a row the library cannot parse, beside a readable one.
func partialXLSX(t *testing.T) []byte {
	return testkit.Zip(t,
		testkit.Member{"xl/workbook.xml", `<workbook ` + xlsxNS + ` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S" r:id="rId1"/></sheets></workbook>`},
		testkit.Member{"xl/_rels/workbook.xml.rels", `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>`},
		testkit.Member{"xl/styles.xml", `<styleSheet ` + xlsxNS + `/>`},
		testkit.Member{"xl/sharedStrings.xml", `<sst><si><t>password</t></si></sst>`},
		testkit.Member{"xl/worksheets/sheet1.xml", `<worksheet ` + xlsxNS + `><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row><row r="2"><c r="A2" t="s"><v>99</v></c></row></sheetData></worksheet>`},
	)
}

// findingsOf runs IsFreeOfKeywords for password and root on one file written
// under name, and returns the findings' texts.
func findingsOf(t *testing.T, name string, data []byte) []string {
	t.Helper()
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), name), data)
	var out []string
	for _, m := range runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password", "root"}), ScopeFile, model.File{Path: path, Name: name}) {
		if m.Kind == model.Finding {
			out = append(out, m.Content)
		}
	}
	return out
}

// TestTopLevelOOXMLReportsLikeTextFile pins that a top-level docx or xlsx is reported like
// a text file with the same text: one finding per rule, each keyword quoted once.
func TestTopLevelOOXMLReportsLikeTextFile(t *testing.T) {
	text := findingsOf(t, "notes.txt", []byte("a Password here\nnothing\nPASSWORD again\nroot and password\n"))
	if len(text) != 1 {
		t.Fatalf("the text file: want one finding, got %q", text)
	}

	docx := testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("a Password here", "nothing", "PASSWORD again", "root and password")})
	xlsx := testkit.Zip(t,
		testkit.Member{"xl/workbook.xml", `<workbook ` + xlsxNS + ` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="A" r:id="rId1"/><sheet name="B" r:id="rId2"/></sheets></workbook>`},
		testkit.Member{"xl/_rels/workbook.xml.rels", `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>`},
		testkit.Member{"xl/styles.xml", `<styleSheet ` + xlsxNS + `/>`},
		testkit.Member{"xl/sharedStrings.xml", `<sst><si><t>a Password here</t></si><si><t>PASSWORD again</t></si><si><t>root and password</t></si></sst>`},
		testkit.Member{"xl/worksheets/sheet1.xml", `<worksheet ` + xlsxNS + `><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>`},
		testkit.Member{"xl/worksheets/sheet2.xml", `<worksheet ` + xlsxNS + `><sheetData><row r="1"><c r="A1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="s"><v>2</v></c></row></sheetData></worksheet>`},
	)
	for name, data := range map[string][]byte{"notes.docx": docx, "notes.xlsx": xlsx} {
		got := findingsOf(t, name, data)
		if !slices.Equal(got, text) {
			t.Errorf("%s: findings %q, want the text file's %q", name, got, text)
		}
	}
}

// TestTextFileReservesFlat: a top-level text file reserves config.TextFileReserve
// (one byte less is the ReasonPool note); a binary file reserves nothing.
func TestTextFileReservesFlat(t *testing.T) {
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile)
	b := *batch
	b.pool = parsers.NewMemoryPool(config.TextFileReserve - 1)
	runInPool := func(f model.File) []model.Message { return def.RunFile(context.Background(), f, ScopeFile, &b, rules) }
	msgs := runInPool(namedFile(t, "small.txt", []byte("password = x\n")))
	want := "Content scan skipped: needs more memory than maxMemory allows (5 MiB)."
	if len(msgs) != 1 || msgs[0].Content != want {
		t.Errorf("one byte short: want the pool note, got %+v", msgs)
	}
	b.pool = parsers.NewMemoryPool(1)
	if msgs := runInPool(namedFile(t, "blob.bin", []byte{0, 1, 2, 3, 0xff, 0xfe, 0, 0})); len(msgs) != 1 || !strings.Contains(msgs[0].Content, "binary") {
		t.Errorf("a binary file reserves nothing: got %+v", msgs)
	}
}

func TestArchiveStopBeforeAnyScanIsSkip(t *testing.T) {
	big := testkit.Member{"big.txt", strings.Repeat("x", 200)}
	const limit = "unpacked data larger than maxUnpackedSize (100 bytes)"
	for i, tt := range []struct {
		members           []testkit.Member
		memberRules       []config.RuleSpec
		kind              model.Kind
		keywords, secrets string
	}{
		{[]testkit.Member{big}, nil, model.Skip, "Content scan skipped: " + limit + ".", "Secrets scan skipped: " + limit + "."},
		{[]testkit.Member{{"a.txt", "small"}, big}, nil, model.Warning, "Content scan incomplete: " + limit + "; the remaining members were not scanned.", "Secrets scan incomplete: " + limit + "; the remaining members were not scanned."},
		{[]testkit.Member{{"a.txt", "small"}, big}, []config.RuleSpec{testkit.MemberRule("data", []string{"data/"}, false), testkit.MemberRule("raw", []string{"raw/"}, true)},
			model.Skip, "Content scan skipped: " + limit + ".", "Secrets scan incomplete: " + limit + "; the remaining members were not scanned."},
	} {
		p := testkit.WriteZip(t, filepath.Join(t.TempDir(), "data.zip"), tt.members...)
		cfg := batchConfig(tt.memberRules == nil, config.RuleSpec{Name: "one"})
		cfg.Rules = append(cfg.Rules, tt.memberRules...)
		cfg.General.MaxUnpackedSize = 100
		run := runBatched(t, t.Context(), cfg, []model.File{model.NewFile(p, "", -1, "")}, 0, batchScanners(nil))
		if len(run.keywords) != 1 || run.keywords[0].Kind != tt.kind || run.keywords[0].Content != tt.keywords {
			t.Errorf("row %d: keyword notes %+v, want %q", i, run.keywords, tt.keywords)
		}
		if len(run.secrets) != 1 || !strings.HasPrefix(run.secrets[0], tt.secrets+" |") {
			t.Errorf("row %d: secrets notes %q, want %q", i, run.secrets, tt.secrets)
		}
	}
}
