package checks

import (
	"bytes"
	"context"
	"fmt"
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
		{
			name:     "Binary file",
			keywords: "keyword1|keyword2",
			info:     "Keywords found:",
			content:  []byte{0x00, 0x01, 0x02},
			expected: nil,
		},
		{
			name:     "Path",
			keywords: "/Users/",
			info:     "Keywords found:",
			content:  []byte("This is some text."),
			expected: nil,
		},
		{
			name:     "Path2",
			keywords: "/Users/",
			info:     "Keywords found:",
			content:  []byte("ADHABDAID /Users/"),
			expected: []model.Message{{Content: "Keywords found: '/Users/'"}},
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

func TestIsTextFile(t *testing.T) {
	tests := []struct {
		name     string
		content  []byte
		expected bool
	}{
		{
			name:     "Text file",
			content:  []byte("This is a plain text file."),
			expected: true,
		},
		{
			name:     "Binary file",
			content:  []byte{0x00, 0x01, 0x02, 0x03, 0x04},
			expected: false,
		},
		{
			name:     "Empty file",
			content:  []byte{},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filePath := tempFile(t, tt.content)
			defer os.Remove(filePath)

			result, err := isTextFile(filePath, filepath.Base(filePath))
			if err != nil {
				t.Errorf("Error: %v", err)
			}
			if result != tt.expected {
				t.Errorf("expected %v, got %v", tt.expected, result)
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

// newKeywordConfig returns a minimal config with an IsFreeOfKeywords rule
// configured so content scanning is actually attempted (when not size-skipped).
func newKeywordConfig(maxFileSize, maxUnpacked int64) config.Config {
	return config.Config{
		General: &config.GeneralConfig{
			MaxFileSize:     maxFileSize,
			MaxUnpackedSize: maxUnpacked,
		},
		Rules: []config.RuleSpec{{
			Name: "IsFreeOfKeywords", Check: "IsFreeOfKeywords", Enabled: true,
			Params: []map[string]interface{}{
				{
					"keywords": []string{"password"},
					"info":     "Possible credentials in file",
				},
			},
		}},
	}
}

// TestKeywordScanZeroContentLimitIsDefault: maxFileSize = 0 is
// the default limit, so a small file is scanned, not skipped as oversize.
func TestKeywordScanZeroContentLimitIsDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	testkit.WriteFile(t, path, []byte("password = x\n"))
	msgs := runRule(t, "IsFreeOfKeywords", newKeywordConfig(0, 0), ScopeFile, model.NewFile(path, "notes.txt", -1, ""))
	if len(msgs) != 1 || msgs[0].Kind != model.Finding {
		t.Fatalf("want one finding and no skip, got %+v", msgs)
	}
}

// TestTopLevelGatesAtTheLimit: a file of exactly maxFileSize bytes is read, one byte more
// is not, by the keyword scan and by the table-of-contents check alike.
func TestTopLevelGatesAtTheLimit(t *testing.T) {
	body := []byte("password; see file1.txt\n")
	for _, over := range []int64{0, 1} {
		path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "readme.md"), body)
		cfg := readmeTestConfig()
		cfg.General = &config.GeneralConfig{MaxFileSize: int64(len(body)) - over}
		keywords := runRule(t, "IsFreeOfKeywords", newKeywordConfig(int64(len(body))-over, 0), ScopeFile, model.NewFile(path, "readme.md", -1, ""))
		toc := runRepoRule(t, "ReadMeContainsTOC", cfg, model.Repository{Files: []model.File{{Name: "readme.md", Path: path}, {Name: "file1.txt"}, {Name: "file2.txt"}}})
		wants := map[string]string{
			"keywords": "Content scan skipped: larger than maxFileSize (23 bytes).",
			"toc":      "Table-of-contents check skipped: the ReadMe is larger than maxFileSize (23 bytes).",
		}
		for name, msgs := range map[string][]model.Message{"keywords": keywords, "toc": toc} {
			skipped := len(msgs) == 1 && msgs[0].Kind != model.Finding
			if len(msgs) != 1 || skipped != (over == 1) || skipped && msgs[0].Content != wants[name] {
				t.Errorf("%s, %d byte(s) over the limit: want one message, skipped %v (%q); got %+v", name, over, over == 1, wants[name], msgs)
			}
		}
	}
}

func TestOOXMLParseErrorEmitsSkipAck(t *testing.T) {
	// Valid zip, not a valid xlsx: parse fails AFTER the container opened ->
	// acknowledgement instead of the former silent warning.
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "odd.xlsx"), testkit.Member{"not-an-xlsx.txt", "hello"})

	cfg := newKeywordConfig(1<<30, 100<<20)
	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, model.File{Path: path, Name: "odd.xlsx"})
	found := false
	for _, m := range msgs {
		if m.Kind != model.Finding && strings.Contains(m.Content, "could not be read as docx/xlsx") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected parse-error ack, got %v", msgs)
	}
	for _, m := range msgs {
		if m.Transient {
			t.Errorf("a malformed container is a verdict, not a read failure, so it stays cacheable: %+v", m)
		}
	}
}

// A docx with two word/document.xml parts is refused as unparsable: no finding
// from either part. The single-part control shows the keyword is findable. An
// empty header is skipped: the body's finding stays, beside an incomplete ack.
func TestDOCXDuplicateDocumentPartEmitsSkipAck(t *testing.T) {
	doc := `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>password</w:t></w:r></w:p></w:body></w:document>`
	const parseAck = "Content scan skipped: the document could not be read as docx/xlsx."
	const incompleteAck = "Content scan incomplete: some parts of the document could not be read; the rest was scanned."
	tests := []struct {
		name     string
		parts    []string // entry names; word/document.xml gets doc, any other is empty
		ack      string
		findings int
	}{
		{"single part", []string{"word/document.xml"}, "", 1},
		{"duplicate part", []string{"word/document.xml", "word/document.xml"}, parseAck, 0},
		{"empty header", []string{"word/document.xml", "word/header1.xml"}, incompleteAck, 1},
	}
	for _, tt := range tests {
		var members []testkit.Member
		for _, name := range tt.parts {
			member := testkit.Member{name, ""}
			if name == "word/document.xml" {
				member[1] = doc
			}
			members = append(members, member)
		}
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "notes.docx"), members...)

		cfg := newKeywordConfig(1<<30, 100<<20)
		msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, model.File{Path: path, Name: "notes.docx"})
		var acks []string
		var findings int
		for _, m := range msgs {
			if m.Kind != model.Finding {
				acks = append(acks, m.Content)
			} else {
				findings++
			}
		}
		var wantAcks []string
		if tt.ack != "" {
			wantAcks = []string{tt.ack}
		}
		if !slices.Equal(acks, wantAcks) || findings != tt.findings {
			t.Errorf("%s: want acks %q and %d findings, got %v", tt.name, wantAcks, tt.findings, msgs)
		}
	}
}

// TestOOXMLUnreadableEmitsReadSkipAck: a container that cannot be opened is a
// read failure like any file's, not a parse verdict, so it is not cached.
func TestOOXMLUnreadableEmitsReadSkipAck(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0 does not block root")
	}
	path := filepath.Join(t.TempDir(), "locked.xlsx")
	data, err := os.ReadFile("../testdata/test.xlsx")
	if err != nil {
		t.Fatal(err)
	}
	testkit.WriteFile(t, path, data)
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, model.File{Path: path, Name: "locked.xlsx"})
	if len(msgs) != 1 || msgs[0].Kind == model.Finding || !msgs[0].Transient || msgs[0].Content != "Content scan skipped: the file could not be read." {
		t.Errorf("want one transient read skip ack, got %+v", msgs)
	}
}

func TestOOXMLMisnamedTextFileStillScanned(t *testing.T) {
	// A CSV misnamed .xlsx does not open as zip -> falls through to the text
	// flow and its content keeps being keyword-scanned (no silent coverage loss).
	path := filepath.Join(t.TempDir(), "data.xlsx")
	testkit.WriteFile(t, path, []byte("col1,col2\npassword,value\n"))
	cfg := newKeywordConfig(1<<30, 100<<20)
	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, model.File{Path: path, Name: "data.xlsx"})
	found := false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(m.Content, "Possible credentials") {
			found = true
		}
	}
	if !found {
		t.Errorf("misnamed text file must still be keyword-scanned, got %v", msgs)
	}
}

// TestIsFreeOfKeywords_OversizedArchiveSilentAtFileScope: an archive over
// maxFileSize is skipped SILENTLY here; the archive-member pass, dispatched on
// the same IsArchive flag, reads it under the package totals instead.
func TestIsFreeOfKeywords_OversizedArchiveSilentAtFileScope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.zip")
	testkit.WriteFile(t, path, []byte("password is hunter2"))
	// Built the way the collectors build it, so the suffix decides IsArchive
	// here exactly as it does in a real run.
	file := model.NewFile(path, "data.zip", -1, "")

	// MaxFileSize of 1 byte forces the size-skip branch.
	cfg := newKeywordConfig(1, 100<<20)

	messages := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)
	if len(messages) != 0 {
		t.Fatalf("expected no file-scope message for an archive, got %+v", messages)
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

// TestNonRegularFileGetsNoContentAck: collectors list directories and special
// files beside regular ones, and neither has content to scan - whatever its name
// routes it to.
func TestNonRegularFileGetsNoContentAck(t *testing.T) {
	tests := []struct {
		name string
		fifo bool
	}{
		{"sub", false},
		{"d.txt", false},
		{"d.pdf", false},
		{"d.xlsx", false},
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

// TestUnreadableArchiveAtFileScope: the file-scope content scan of an
// archive it cannot read stays silent when the archive pass reads the same
// file and acknowledges it once.
func TestUnreadableArchiveAtFileScope(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0 does not block root")
	}
	lock := func(name string) string {
		path := filepath.Join(t.TempDir(), name)
		testkit.WriteFile(t, path, []byte("PK"))
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		return path
	}
	tests := []struct {
		path    string
		wantAck bool
	}{
		{lock("locked.zip"), false},
		{filepath.Join(t.TempDir(), "missing.zip"), false},
		{lock("data.csv.gz"), true},
	}
	for _, tt := range tests {
		file := model.NewFile(tt.path, "", 0, "")
		msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
		if !tt.wantAck {
			if len(msgs) != 0 {
				t.Errorf("%s: file scope must leave the archive to the archive pass, got %+v", file.Name, msgs)
			}
			continue
		}
		if len(msgs) != 1 || msgs[0].Kind == model.Finding || !msgs[0].Transient || msgs[0].Content != "Content scan skipped: the file could not be read." {
			t.Errorf("%s: want one transient read skip ack, got %+v", file.Name, msgs)
		}
	}
}

// TestUnreadableArchiveEmitsTransientSkipAck: an archive the member walk cannot
// open is acknowledged at archive level and marked Transient, in every format.
func TestUnreadableArchiveEmitsTransientSkipAck(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0 does not block root")
	}
	for _, name := range []string{"test.zip", "test.tar", "test.tar.gz", "test.7z"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("../testdata/archives", name))
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), name)
			testkit.WriteFile(t, path, data)
			if err := os.Chmod(path, 0); err != nil {
				t.Fatal(err)
			}
			file := model.File{Path: path, Name: name, IsArchive: true}
			msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, file)
			if len(msgs) != 1 || msgs[0].Kind == model.Finding || !msgs[0].Transient || msgs[0].Content != "Content scan skipped: the archive could not be read." {
				t.Errorf("want one transient archive read skip ack, got %+v", msgs)
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		file := model.File{Path: filepath.Join(t.TempDir(), "gone.zip"), Name: "gone.zip", IsArchive: true}
		msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, file)
		if len(msgs) != 1 || msgs[0].Kind == model.Finding || !msgs[0].Transient || msgs[0].Content != "Content scan skipped: the archive could not be read." {
			t.Errorf("want one transient archive read skip ack, got %+v", msgs)
		}
	})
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

// TestIsFreeOfKeywords_StreamedLargeFile pins the streamed acquisition for text files
// past the threshold: no keyword is lost on a chunk boundary, a repeated keyword is
// named once, and findings carry the file's casing, as the whole-file path reports.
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
			name:     "keyword entirely inside a later chunk is found",
			keywords: []string{"password"},
			plants:   map[int]string{config.StreamChunk + 200*1024: "password"},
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
			// Matching is case-insensitive and the message carries the file's
			// spelling, consistent with the <=1MB path.
			name:     "uppercased keyword matches and keeps the file's casing",
			keywords: []string{"password"},
			plants:   map[int]string{config.StreamChunk + 100*1024: "PASSWORD"},
			expect:   []string{"Keywords found: 'PASSWORD'"},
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

// TestStreamKeywordsAcknowledgesFailures: a streamed read that fails is
// acknowledged as unreadable.
func TestStreamKeywordsAcknowledgesFailures(t *testing.T) {
	_, rules, batch := bindTestRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile)

	msgs := streamKeywords(context.Background(), model.File{Path: failingReadPath(t), Name: "big.txt"}, config.StreamChunk+1, batch, rules)
	if len(msgs) != 1 || !msgs[0].Transient || msgs[0].Content != "Content scan skipped: the file could not be read." {
		t.Errorf("failed read: want one transient read skip ack, got %+v", msgs)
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

// memberZip writes a zip of the given members, the fixture the archive-member
// walk is stated over.
func memberZip(t *testing.T, members ...testkit.Member) model.File {
	t.Helper()
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "bundle.zip"), members...)
	return model.NewFile(path, "bundle.zip", -1, "")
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

// TestArchiveMemberSharedUnitNamesEveryMatchingRule covers the merge on the archive
// member walk: a member both gates admit reports one finding naming both rules.
func TestArchiveMemberSharedUnitNamesEveryMatchingRule(t *testing.T) {
	// Same parameters, different member selectors: that is what makes these two
	// rules one unit.
	cfg := memberKeywordConfig(
		testkit.MemberRule("data-members", []string{"data/"}, false),
		testkit.MemberRule("raw-members", []string{"raw/"}, true),
	)
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember)
	if batch.merged == nil {
		t.Fatal("the archive-member scope is a merged scope: its entry must carry a merge node")
	}
	if got := len(batch.merged.units); got != 1 {
		t.Fatalf("two rules that bound the same parameters must be one unit, got %d", got)
	}

	archive := memberZip(t,
		testkit.Member{"data/one.csv", "a password here"},
		testkit.Member{"raw/two.csv", "a password here too"},
		testkit.Member{"data/raw/four.csv", "a password both gates admit"},
	)
	// A member rule's dispatch gate admits every archive, so the walk is handed
	// the whole entry - the selection happens per MEMBER, inside.
	found := map[string][]string{} // member -> the rules its finding names
	for _, m := range def.RunFile(context.Background(), archive, ScopeArchiveMember, batch, rules) {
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
	want := map[string][]string{
		"data/one.csv":      {"data-members"},
		"raw/two.csv":       {"raw-members"},
		"data/raw/four.csv": {"data-members", "raw-members"},
	}
	if len(found) != len(want) {
		t.Fatalf("%d members reported, want %d: %v", len(found), len(want), found)
	}
	for member, names := range want {
		if !slices.Equal(found[member], names) {
			t.Errorf("member %q: the finding names %q, want %q", member, found[member], names)
		}
	}
}

// TestArchiveMemberGateSkipsUnadmittedMember: an ignoreCase member rule disables the
// union pre-filter, so every member is yielded and the per-rule gates alone keep out
// a member no rule addresses.
func TestArchiveMemberGateSkipsUnadmittedMember(t *testing.T) {
	cfg := memberKeywordConfig(
		testkit.MemberRule("data-members", []string{"data/"}, false),
		testkit.MemberRule("raw-members", []string{"raw/"}, true),
	)
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember)
	if batch.admit != nil {
		t.Fatal("an ignoreCase member rule must disable the union pre-filter, so the iterator yields every member")
	}

	archive := memberZip(t,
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
	// Null bytes make isTextFile report a binary file; the filename has no
	// supported-archive extension, so the binary-skip branch fires.
	data := []byte{0x00, 0x01, 0x02, 0x00, 0xff, 0xfe}
	path := tempFile(t, data)
	file := model.File{Path: path, Name: "blob.bin", DisplayName: "blob.bin"}

	// Generous size limit so the size-skip branch does not fire.
	cfg := newKeywordConfig(1<<30, 100<<20)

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

// TestKeywordFindingsCarryTheScannedFile pins the Source of a keyword finding over
// every acquisition: the scan reports without one, and each acquisition stamps the file
// it read. Dropping a stamp leaves a finding no renderer can attribute.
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
			file:     writePDFFixture(t, testkit.PDF("the password lives here")),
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

// TestLowerIntoMatchesBytesToLower pins lowerInto's contract: byte-identical
// to bytes.ToLower through ONE shared scratch reused across successive calls,
// as streamChunks reuses it across chunks.
func TestLowerIntoMatchesBytesToLower(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"pure ASCII", "the quick brown fox 0123456789 jumps"},
		{"ASCII uppercase at boundaries", "Abc mIxEd caSE xyZ"},
		{"umlauts", "Grüße aus Dübendorf, Öl und Äpfel"},
		{"degree and micro", "25.3°C at 4.7µm"},
		{"dotted capital I U+0130", "İstanbul İİ"},
		{"kelvin sign U+212A", "273.15K and K"},
		{"titlecase Dz U+01C5", "ǅeno ǅ"},
		{"capital sigma", "ΣΙΣΥΦΟΣ Σ"},
		{"invalid single byte", "abc\xffdef"},
		{"invalid byte pair", "abc\xfe\xffdef"},
		{"truncated multi-byte at end", "grüße\xc3"},
		{"empty", ""},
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

func TestKeywordDetectedInPDF(t *testing.T) {
	file := writePDFFixture(t, testkit.PDF("clean first page", "the password lives here"))
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("keyword on page 2 must be found, got %v", msgs)
	}

	// Negative control.
	for _, m := range runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"zzz-not-present"}), ScopeFile, file) {
		if m.Kind == model.Finding {
			t.Errorf("no finding expected for absent keyword, got %v", m)
		}
	}
}

func TestPDFOverPageCountSkippedWhole(t *testing.T) {
	// Over the ceiling the whole document is skipped: the keyword on page 1
	// must NOT be reported either, and the ack must say so.
	file := writePDFFixture(t, testkit.PDF("password on page one", "page two", "page three"))
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFPages = 2

	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)
	foundKeyword, foundSkip := false, false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			foundKeyword = true
		}
		if m.Kind != model.Finding && strings.Contains(m.Content, "more pages than maxPDFPages") {
			foundSkip = true
			if m.Transient {
				t.Errorf("a page-count skip is deterministic and must stay cacheable, got %+v", m)
			}
		}
	}
	if foundKeyword {
		t.Errorf("no page may be scanned in an over-length PDF, got %v", msgs)
	}
	if !foundSkip {
		t.Errorf("expected page-count skip acknowledgement, got %v", msgs)
	}

	// At the ceiling the document scans normally.
	cfg.General.MaxPDFPages = 3
	found := false
	for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file) {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Error("a PDF exactly at the page ceiling must be scanned")
	}
}

func TestPDFOverSizeLimitSkipped(t *testing.T) {
	data := testkit.PDF("password inside a big pdf")
	file := writePDFFixture(t, data)
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFFileSize = int64(len(data)) - 1

	foundKeyword, foundSkip := false, false
	for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file) {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			foundKeyword = true
		}
		if m.Kind != model.Finding && strings.Contains(m.Content, "larger than maxPDFFileSize") {
			foundSkip = true
		}
	}
	if foundKeyword {
		t.Error("an over-size PDF must not be scanned")
	}
	if !foundSkip {
		t.Error("expected size skip acknowledgement")
	}
}

func TestPDFJunkPrefixStillParsed(t *testing.T) {
	// PDFium accepts the magic anywhere in the first 1024 bytes; a junk
	// prefix must not evade scanning.
	data := append([]byte("JUNKJUNK"), testkit.PDF("hidden password here")...)
	file := writePDFFixture(t, data)
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("junk-prefixed PDF must still be scanned, got %v", msgs)
	}
}

func TestMisnamedTextPDFFallsBack(t *testing.T) {
	// No PDF magic at all: the generic text flow must keep scanning it.
	file := writePDFFixture(t, []byte("plain text with a password inside\n"))
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("text file misnamed .pdf must still be keyword-scanned, got %v", msgs)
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

func TestKeywordDetectedInArchivedPDF(t *testing.T) {
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			archive := packageArchive(t, format,
				testkit.Member{"docs/secret.pdf", string(testkit.PDF("clean cover page", "the password lives here"))},
				testkit.Member{"decoy.txt", "nothing to see here\n"},
			)
			msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, archive)
			found := false
			for _, m := range msgs {
				if m.Kind != model.Finding {
					continue
				}
				src, ok := m.Source.(model.File)
				if !ok {
					continue
				}
				if src.Name == "docs/secret.pdf" && strings.Contains(strings.ToLower(m.Content), "password") {
					found = true
					if src.ArchiveName == "" {
						t.Errorf("PDF finding must be attributed to the archive, got %+v", src)
					}
				}
			}
			if !found {
				t.Errorf("[%s] keyword in archived PDF must be detected, got %v", format, msgs)
			}

			none := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"zzz-not-present"}), ScopeArchiveMember, archive)
			for _, m := range none {
				if m.Kind == model.Finding {
					t.Errorf("[%s] no finding expected for absent keyword, got %v", format, m)
				}
			}
		})
	}
}

func TestArchivedPDFOverPageCountSkippedWhole(t *testing.T) {
	archive := packageArchive(t, "zip",
		testkit.Member{"long.pdf", string(testkit.PDF("password on page one", "page two"))},
	)
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFPages = 1

	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive)
	foundKeyword, foundSkip := false, false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(strings.ToLower(m.Content), "password") {
			foundKeyword = true
		}
		if m.Kind != model.Finding && strings.Contains(m.Content, "more pages than maxPDFPages") {
			foundSkip = true
		}
	}
	if foundKeyword {
		t.Errorf("no page may be scanned in an over-length PDF member, got %v", msgs)
	}
	if !foundSkip {
		t.Errorf("expected member page-count skip ack, got %v", msgs)
	}
}

func TestArchivedPDFOverSizeLimitSkipped(t *testing.T) {
	pdf := testkit.PDF("password in a big member")
	archive := packageArchive(t, "zip",
		testkit.Member{"big.pdf", string(pdf)},
		testkit.Member{"keep.txt", "still scanned\n"},
	)
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFFileSize = int64(len(pdf)) - 1

	foundKeyword, foundSkip := false, false
	for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive) {
		if m.Kind == model.Finding && strings.Contains(strings.ToLower(m.Content), "password") {
			foundKeyword = true
		}
		if m.Kind != model.Finding && strings.Contains(m.Content, "larger than maxPDFFileSize") {
			foundSkip = true
		}
	}
	if foundKeyword {
		t.Error("an over-size PDF member must not be scanned")
	}
	if !foundSkip {
		t.Error("expected member size skip acknowledgement")
	}
}

func TestArchivedMisnamedTextPDFStillScanned(t *testing.T) {
	archive := packageArchive(t, "zip",
		testkit.Member{"notes.pdf", "plain text with a password inside\n"},
	)
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, archive)
	found := false
	for _, m := range msgs {
		if m.Kind == model.Finding && strings.Contains(strings.ToLower(m.Content), "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("text member misnamed .pdf must still be keyword-scanned, got %v", msgs)
	}
}

func TestArchivedMalformedPDFEmitsMemberAck(t *testing.T) {
	junk := append([]byte("%PDF-1.4\n"), bytes.Repeat([]byte{0x13, 0x00, 0x42}, 2048)...)
	archive := packageArchive(t, "zip",
		testkit.Member{"broken.pdf", string(junk)},
		testkit.Member{"decoy.txt", "nothing to see here\n"},
	)
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, archive)
	found := false
	for _, m := range msgs {
		if m.Kind != model.Finding && strings.Contains(m.Content, "the PDF could not be read") {
			found = true
		}
	}
	if !found {
		t.Errorf("malformed PDF member must produce a parse skip ack, got %v", msgs)
	}
}

func TestPDFMagicWindowBoundary(t *testing.T) {
	// PDFium accepts the magic at offsets up to 1024 and rejects 1025, so the
	// routing window must be exactly 1028 bytes: narrower would be a prepend-
	// evasion hole, wider would send the engine files it cannot read.
	for _, tc := range []struct {
		offset     int
		viaPDFPath bool
	}{{1024, true}, {1025, false}} {
		t.Run(fmt.Sprintf("offset%d", tc.offset), func(t *testing.T) {
			data := append(bytes.Repeat([]byte{' '}, tc.offset), testkit.PDF("hidden password here")...)
			file := writePDFFixture(t, data)
			msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"endstream"}), ScopeFile, file)
			raw := false
			for _, m := range msgs {
				if m.Kind == model.Finding && strings.Contains(m.Content, "endstream") {
					raw = true
				}
			}
			if raw == tc.viaPDFPath {
				t.Errorf("magic at offset %d: extracted via PDF path=%v, want %v (msgs %v)", tc.offset, !raw, tc.viaPDFPath, msgs)
			}
		})
	}
}

func TestImageOnlyPDFEmitsSkipAck(t *testing.T) {
	// No extractable text: must not read as "scanned and clean".
	file := writePDFFixture(t, testkit.PDF("", ""))
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Kind != model.Finding && strings.Contains(m.Content, "the PDF has no text") {
			found = true
		}
	}
	if !found {
		t.Errorf("image-only PDF must be acknowledged, got %v", msgs)
	}
}

func TestUnreadablePDFEmitsSkipAck(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0 does not block root")
	}
	file := writePDFFixture(t, testkit.PDF("some text"))
	if err := os.Chmod(file.Path, 0); err != nil {
		t.Fatal(err)
	}
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Kind != model.Finding && m.Transient && strings.Contains(m.Content, "could not be read") {
			found = true
		}
	}
	if !found {
		t.Errorf("unreadable PDF must produce a transient read skip ack, got %v", msgs)
	}
}

func TestMalformedPDFEmitsSkipAck(t *testing.T) {
	junk := append([]byte("%PDF-1.4\n"), bytes.Repeat([]byte{0x13, 0x00, 0x42}, 2048)...)
	file := writePDFFixture(t, junk)
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Kind != model.Finding && strings.Contains(m.Content, "the PDF could not be read") {
			found = true
		}
	}
	if !found {
		t.Errorf("malformed PDF must produce a parse skip ack, got %v", msgs)
	}
}

func TestCancelledScanOfPDFReportsNothing(t *testing.T) {
	file := writePDFFixture(t, testkit.PDF("the password lives here"))
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile)

	found := false
	for _, m := range def.RunFile(context.Background(), file, ScopeFile, batch, rules) {
		if m.Kind == model.Finding && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Fatal("control: a live scan must find the keyword in the PDF")
	}

	// The same file for a request that dies mid-scan: the first Err() call is
	// the gate before the whole-document read, the second pdf.Read's own pre-
	// pool gate, the third the one it makes holding a worker.
	ctx := &errAfter{Context: context.Background(), limit: 2}
	for _, m := range def.RunFile(ctx, file, ScopeFile, batch, rules) {
		t.Errorf("a cancelled scan must report nothing, got %+v", m)
	}
}

func TestCancelledScanOfPDFStopsBeforeTheSizeAck(t *testing.T) {
	// The gate before the whole-document read is silent, so it shows only where
	// a LATER gate would have spoken: under a size limit below the fixture, a
	// scan that gets past it acknowledges "larger than maxPDFFileSize".
	data := testkit.PDF("the password lives here")
	file := writePDFFixture(t, data)
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFFileSize = int64(len(data)) - 1
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", cfg, ScopeFile)

	found := false
	for _, m := range def.RunFile(context.Background(), file, ScopeFile, batch, rules) {
		if m.Kind != model.Finding && strings.Contains(m.Content, "larger than maxPDFFileSize") {
			found = true
		}
	}
	if !found {
		t.Fatal("control: a live scan must acknowledge the over-size PDF")
	}

	ctx := &errAfter{Context: context.Background(), limit: 0}
	for _, m := range def.RunFile(ctx, file, ScopeFile, batch, rules) {
		t.Errorf("a cancelled scan must not reach the size gate, got %+v", m)
	}
}

// The fixtures carry known text: test.xlsx extracts "row1 column2 \nrow2 \n",
// test.docx extracts "PAGE 1" plus a table.

func TestKeywordDetectedInTopLevelOOXML(t *testing.T) {
	tests := []struct {
		fixture string
		keyword string
	}{
		{"../testdata/test.xlsx", "column2"},
		{"../testdata/test.docx", "page"}, // matches "PAGE 1" case-insensitively
	}
	for _, tt := range tests {
		t.Run(filepath.Base(tt.fixture), func(t *testing.T) {
			cfg := keywordConfig([]string{tt.keyword})
			file := model.File{Path: tt.fixture, Name: filepath.Base(tt.fixture)}
			msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)
			found := false
			for _, m := range msgs {
				if m.Kind == model.Finding && strings.Contains(strings.ToLower(m.Content), tt.keyword) {
					found = true
				}
			}
			if !found {
				t.Errorf("keyword %q must be detected in %s, got %v", tt.keyword, tt.fixture, msgs)
			}

			// Negative control: an absent keyword yields no findings.
			none := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"zzz-not-present"}), ScopeFile, file)
			for _, m := range none {
				if m.Kind == model.Finding {
					t.Errorf("no finding expected for absent keyword, got %v", m)
				}
			}
		})
	}
}

// buildArchiveWithOOXML packs both fixtures plus a decoy into zip/tar/tar.gz.
func buildArchiveWithOOXML(t *testing.T, format string) model.File {
	t.Helper()
	xlsxData, err := os.ReadFile("../testdata/test.xlsx")
	if err != nil {
		t.Fatal(err)
	}
	docxData, err := os.ReadFile("../testdata/test.docx")
	if err != nil {
		t.Fatal(err)
	}
	return packageArchive(t, format,
		testkit.Member{"report.xlsx", string(xlsxData)},
		testkit.Member{"notes.docx", string(docxData)},
		testkit.Member{"decoy.txt", "nothing to see here\n"},
	)
}

func TestKeywordDetectedInArchivedOOXML(t *testing.T) {
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			archive := buildArchiveWithOOXML(t, format)

			// One keyword per container format, both must be found.
			cfg := keywordConfig([]string{"column2", "page"})
			msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive)

			foundXLSX, foundDOCX := false, false
			for _, m := range msgs {
				if m.Kind != model.Finding {
					continue
				}
				src, ok := m.Source.(model.File)
				if !ok {
					continue
				}
				lower := strings.ToLower(m.Content)
				if src.Name == "report.xlsx" && strings.Contains(lower, "column2") {
					foundXLSX = true
					if src.ArchiveName == "" {
						t.Errorf("xlsx finding must be attributed to the archive, got %+v", src)
					}
				}
				if src.Name == "notes.docx" && strings.Contains(lower, "page") {
					foundDOCX = true
				}
			}
			if !foundXLSX {
				t.Errorf("[%s] keyword in archived xlsx must be detected, got %v", format, msgs)
			}
			if !foundDOCX {
				t.Errorf("[%s] keyword in archived docx must be detected, got %v", format, msgs)
			}

			// Negative control: absent keyword yields no findings at all.
			none := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"zzz-not-present"}), ScopeArchiveMember, archive)
			for _, m := range none {
				if m.Kind == model.Finding {
					t.Errorf("[%s] no finding expected for absent keyword, got %v", format, m)
				}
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

func TestTopLevelXLSXRowErrorAck(t *testing.T) {
	// Row 2 of partialXLSX indexes past the shared strings, so the library drops it.
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "partial.xlsx"), partialXLSX(t))

	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, model.File{Path: path, Name: "partial.xlsx"})
	const ack = "Content scan incomplete: some parts of the workbook could not be read; the rest was scanned."
	acks, found := 0, false
	for _, m := range msgs {
		if m.Kind != model.Finding && m.Content == ack {
			acks++
		}
		if m.Kind == model.Finding && strings.Contains(strings.ToLower(m.Content), "password") {
			found = true
		}
	}
	if acks != 1 || !found {
		t.Errorf("want one incomplete ack and the keyword finding, got %+v", msgs)
	}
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
