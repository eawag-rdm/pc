package checks

import (
	"bytes"
	"context"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/testkit"
)

// isFreeOfKeywordsCoreList scans one body with one keyword list, the shape the
// keyword tests assert against - sourced at the file the way an acquisition
// sources it, since the scan itself leaves Source unset. It lives here, not
// beside the production code, because nothing but these tests calls it.
func isFreeOfKeywordsCoreList(file model.File, keywordList []string, info string, body [][]byte) []model.Message {
	set := keywordSet{matcher: newMatcher(keywordList), info: info}
	var src model.Source
	return sourceAll(&src, file, scanKeywords(context.Background(), set, body, lowerAll(body)))
}

// tempFile writes content to a file in the test's temporary directory and
// returns its path.
func tempFile(t *testing.T, content []byte) string {
	t.Helper()
	return testkit.WriteFile(t, filepath.Join(t.TempDir(), "content"), content)
}

func TestHasOnlyASCII(t *testing.T) {
	tests := []struct {
		name     string
		file     model.File
		expected []model.Message
	}{
		{
			name:     "ASCII only",
			file:     model.File{Name: "testfile.txt"},
			expected: nil,
		},
		{
			name:     "ASCII only but space",
			file:     model.File{Name: "test file.txt"},
			expected: nil,
		},
		{
			name: "Non-ASCII character",
			file: model.File{Name: "testfile_ñ_ñ.txt"},
			expected: []model.Message{
				{Content: "File name contains non-ASCII character: ññ", Source: model.File{Name: "testfile_ñ_ñ.txt"}},
			},
		},
		{
			name: "Mixed ASCII and non-ASCII characters",
			file: model.File{Name: "testfile_abc_ñ_123.txt"},
			expected: []model.Message{

				{Content: "File name contains non-ASCII character: ñ", Source: model.File{Name: "testfile_abc_ñ_123.txt"}},
			},
		},
		{
			name:     "Empty file name",
			file:     model.File{Name: ""},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := hasOnlyASCII(tt.file)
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
func TestHasNoWhiteSpace(t *testing.T) {
	tests := []struct {
		name     string
		file     model.File
		expected []model.Message
	}{
		{
			name:     "No spaces",
			file:     model.File{Name: "testfile.txt"},
			expected: nil,
		},
		{
			name: "Contains spaces",
			file: model.File{Name: "test file.txt"},
			expected: []model.Message{
				{Content: "File name contains spaces.", Source: model.File{Name: "test file.txt"}},
			},
		},
		{
			name: "Trailing space",
			file: model.File{Name: "testfile.txt "},
			expected: []model.Message{
				{Content: "File name contains spaces.", Source: model.File{Name: "testfile.txt "}},
			},
		},
		{
			name:     "Empty file name",
			file:     model.File{Name: ""},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := hasNoWhiteSpace(tt.file)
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

func TestIsFileNameTooLong(t *testing.T) {
	tests := []struct {
		name     string
		file     model.File
		expected []model.Message
	}{
		{
			name:     "Not too long",
			file:     model.File{Name: "This-is-okay.txt"},
			expected: nil,
		},
		{
			name: "Too long",
			file: model.File{Name: "ThisFilenameIsTooooooooooooLooooooooooooooooooooooooooooooong.txt"},
			expected: []model.Message{
				{Content: "File name is too long.", Source: model.File{Name: "ThisFilenameIsTooooooooooooLooooooooooooooooooooooooooooooong.txt"}},
			},
		},
		{
			name:     "Empty file name",
			file:     model.File{Name: ""},
			expected: nil,
		},
		{
			name:     "Exactly max ASCII length",
			file:     model.File{Name: strings.Repeat("a", 64)},
			expected: nil,
		},
		{
			name: "One byte over ASCII limit",
			file: model.File{Name: strings.Repeat("b", 65)},
			expected: []model.Message{
				{Content: "File name is too long.", Source: model.File{Name: strings.Repeat("b", 65)}},
			},
		},
		{
			name:     "Multi-byte runes exactly 64 bytes (32× 'é')",
			file:     model.File{Name: strings.Repeat("é", 32)}, // 32×2 bytes = 64
			expected: nil,
		},
		{
			name: "Multi-byte runes over 64 bytes (33× 'é')",
			file: model.File{Name: strings.Repeat("é", 33)}, // 33×2 bytes = 66
			expected: []model.Message{
				{Content: "File name is too long.", Source: model.File{Name: strings.Repeat("é", 33)}},
			},
		},
		{
			name:     "Whitespace only at limit",
			file:     model.File{Name: strings.Repeat(" ", 64)},
			expected: nil,
		},
		{
			name: "Whitespace only over limit",
			file: model.File{Name: strings.Repeat(" ", 65)},
			expected: []model.Message{
				{Content: "File name is too long.", Source: model.File{Name: strings.Repeat(" ", 65)}},
			},
		},
		{
			name: "Emoji pushes over limit",
			file: model.File{Name: strings.Repeat("👍", 17)}, // 17×4 bytes = 68
			expected: []model.Message{
				{Content: "File name is too long.", Source: model.File{Name: strings.Repeat("👍", 17)}},
			},
		},
		// An archive member's name is its whole path: only the last component
		// is the file's name, so a deep member with a short name is silent -
		// whichever separator the member's path is stored with.
		{
			name:     "Archive member path over the limit, base name under it",
			file:     model.File{Name: strings.Repeat("nested/", 12) + "notes.txt"},
			expected: nil,
		},
		{
			name:     "Backslash-separated member path over the limit, base name under it",
			file:     model.File{Name: strings.Repeat("nested\\", 12) + "notes.txt"},
			expected: nil,
		},
		{
			name: "Archive member base name over the limit",
			file: model.File{Name: "bundle/raw/" + strings.Repeat("d", 65)},
			expected: []model.Message{
				{Content: "File name is too long.", Source: model.File{Name: "bundle/raw/" + strings.Repeat("d", 65)}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isFileNameTooLong(tt.file, 64)
			if len(result) != len(tt.expected) {
				t.Fatalf("expected %v, got %v", tt.expected, result)
			}
			for i := range result {
				if result[i].Content != tt.expected[i].Content {
					t.Errorf("expected %v, got %v", tt.expected[i].Content, result[i].Content)
				}
			}
		})
	}
}

func TestHasFileNameSpecialChars(t *testing.T) {
	tests := []struct {
		name     string
		file     model.File
		expected []model.Message
	}{
		{
			name:     "Not too long",
			file:     model.File{Name: "This-is-okay.txt"},
			expected: nil,
		},
		{
			name:     "Too long",
			file:     model.File{Name: "This_is_okay.txt"},
			expected: nil,
		},
		{
			name:     "Empty file name",
			file:     model.File{Name: "This is also okayissch.abc"},
			expected: nil,
		},
		{
			name: "This is bad",
			file: model.File{Name: "!Attention.xlsx"},
			expected: []model.Message{
				{Content: "File name contains invalid character: '!'", Source: model.File{Name: "!Attention.xlsx"}},
			},
		},
		{
			name:     "This is okay",
			file:     model.File{Name: "\x32\x31.xlsx"},
			expected: nil,
		},
		{
			name:     "Empty filename",
			file:     model.File{Name: ""},
			expected: nil,
		},
		// 2) Special char at start (backtick)
		{
			name: "Starts with backtick",
			file: model.File{Name: "`script.sh"},
			expected: []model.Message{
				{
					Content: "File name contains invalid character: '`'",
					Source:  model.File{Name: "`script.sh"},
				},
			},
		},
		// 3) Special char in middle (hash)
		{
			name: "Contains hash",
			file: model.File{Name: "myfile#v2.doc"},
			expected: []model.Message{
				{
					Content: "File name contains invalid character: '#'",
					Source:  model.File{Name: "myfile#v2.doc"},
				},
			},
		},
		// 4) Multiple specials-only first is reported ('[')
		{
			name: "Multiple specials",
			file: model.File{Name: "file[name]{ok}.txt"},
			expected: []model.Message{
				{
					Content: "File name contains invalid character: '['",
					Source:  model.File{Name: "file[name]{ok}.txt"},
				},
			},
		},
		// 5) Curly-brace at end
		{
			name: "Ends with brace",
			file: model.File{Name: "report}.pdf"},
			expected: []model.Message{
				{
					Content: "File name contains invalid character: '}'",
					Source:  model.File{Name: "report}.pdf"},
				},
			},
		},
		// The last byte of the name is checked too.
		{
			name: "Last character",
			file: model.File{Name: "report.pdf#"},
			expected: []model.Message{
				{
					Content: "File name contains invalid character: '#'",
					Source:  model.File{Name: "report.pdf#"},
				},
			},
		},
		// 6) Non-ASCII rune (e.g. “é”)-should pass unless you explicitly forbid ≥128
		{
			name:     "Non-ASCII allowed",
			file:     model.File{Name: "café.txt"},
			expected: nil,
		},
		// 7) An archive member's name is its whole path: the separator is not a
		// special character, so a clean path is silent and an offending
		// character is reported wherever in the path it sits - in a directory
		// component too, which is the name of a folder the archive ships.
		{
			name:     "Archive member path is clean",
			file:     model.File{Name: "bundle/raw/2026/report.csv"},
			expected: nil,
		},
		{
			name: "Special char in a directory component",
			file: model.File{Name: "bundle/raw[1]/report.csv"},
			expected: []model.Message{
				{Content: "File name contains invalid character: '['", Source: model.File{Name: "bundle/raw[1]/report.csv"}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := hasFileNameSpecialChars(tt.file)
			if len(result) != len(tt.expected) {
				t.Fatalf("expected %v, got %v", tt.expected, result)
			}
			for i := range result {
				if result[i].Content != tt.expected[i].Content {
					t.Errorf("expected %v, got %v", tt.expected[i].Content, result[i].Content)
				}
			}
		})
	}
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

func TestIsValidName(t *testing.T) {
	tests := []struct {
		name             string
		file             model.File
		invalidFileNames []string
		expected         []model.Message
	}{
		{
			name:             "Valid file name",
			file:             model.File{Name: "validfile.txt"},
			invalidFileNames: []string{"invalidfile.txt", "badfile.txt"},
			expected:         nil,
		},
		{
			name:             "Invalid file name",
			file:             model.File{Name: "invalidfile.txt"},
			invalidFileNames: []string{"invalidfile.txt", "badfile.txt"},
			expected: []model.Message{
				{Content: "File or Folder has an invalid name: invalidfile.txt", Source: model.File{Name: "invalidfile.txt"}},
			},
		},
		{
			name:             "Another invalid file name",
			file:             model.File{Name: "badfile.txt"},
			invalidFileNames: []string{"invalidfile.txt", "badfile.txt"},
			expected: []model.Message{
				{Content: "File or Folder has an invalid name: badfile.txt", Source: model.File{Name: "badfile.txt"}},
			},
		},
		{
			name:             "Empty file name",
			file:             model.File{Name: ""},
			invalidFileNames: []string{"invalidfile.txt", "badfile.txt"},
			expected:         nil,
		},
		{
			name:             "No invalid file names",
			file:             model.File{Name: "somefile.txt"},
			invalidFileNames: []string{},
			expected:         nil,
		},
		{
			name:             "Name after a backslash is a name, not a suffix",
			file:             model.File{Name: `dir\.RData`},
			invalidFileNames: []string{".RData"},
			expected:         []model.Message{{Content: `File or Folder has an invalid name: dir\.RData`, Source: model.File{Name: `dir\.RData`}}},
		},
		{
			name:             "Suffix ignores case like the exact match",
			file:             model.File{Name: "x.RDATA"},
			invalidFileNames: []string{".RData"},
			expected:         []model.Message{{Content: "File has an invalid suffix: x.RDATA", Source: model.File{Name: "x.RDATA"}}},
		},
		{
			name:             "Is invalid case instead of invalid name",
			file:             model.File{Name: "invalidfile.txt"},
			invalidFileNames: []string{"Invalidfile.txt", "badfile.txt"},
			expected:         []model.Message{{Content: "File or Folder has an invalid name: invalidfile.txt", Source: model.File{Name: "invalidfile.txt"}}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isValidNameCore(tt.file, tt.invalidFileNames)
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

func TestIsValidNameExtended(t *testing.T) {
	tests := []struct {
		name                 string
		file                 model.File
		disallowedNames      []string
		expectedMessageCount int
	}{
		{
			name:                 "Checking file endings.",
			file:                 model.File{Name: "abc.doc"},
			disallowedNames:      []string{".doc", ".xls"},
			expectedMessageCount: 1,
		},
		{
			name:                 "Suffix in another case",
			file:                 model.File{Name: "x.RDATA"},
			disallowedNames:      []string{".RData"},
			expectedMessageCount: 1,
		},
		{
			// The folders above a file are the junk test's, not the file's.
			name:                 "Folder above the file, after a backslash",
			file:                 model.File{Name: `__pycache__\invalidfile.txt`},
			disallowedNames:      []string{"__pycache__"},
			expectedMessageCount: 0,
		},
		{
			name:                 "Folder entry after a backslash",
			file:                 model.File{Name: `src\__pycache__\`},
			disallowedNames:      []string{"__pycache__"},
			expectedMessageCount: 1,
		},
		{
			name:                 "Folder in the file name",
			file:                 model.File{Name: "__pycache__/invalidfile.txt"},
			disallowedNames:      []string{"__pycache__", "invalidfile.txt", ".txt"},
			expectedMessageCount: 2,
		},
		{
			// One finding however many names the folder matches.
			name:                 "Folder entry matching twice",
			file:                 model.File{Name: "proj/mypkg.egg-info/"},
			disallowedNames:      []string{"mypkg.egg-info", ".egg-info"},
			expectedMessageCount: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isValidNameCore(tt.file, tt.disallowedNames)
			if len(result) != tt.expectedMessageCount {
				t.Errorf("expected %v messages, got %v", tt.expectedMessageCount, result)
			}
		})
	}
}

// TestValidNameEmptyListIsNotTheEmptyString pins the IsValidName dedup key
// against the pair a separator-joined key spells the same way while they behave
// oppositely: disallowed_names = [] forbids nothing, and [""] flags every file -
// "" is a suffix of every name. One unit for the two loses the second rule's
// findings or reports the first rule's file under a rule that forbids nothing,
// depending on which is declared first, so both orders are run.
func TestValidNameEmptyListIsNotTheEmptyString(t *testing.T) {
	forbidNothing := config.RuleSpec{
		Name: "names-csv", Check: "IsValidName", Enabled: true, Include: []string{`\.csv$`},
		Params: []map[string]interface{}{{"disallowed_names": []string{}}},
	}
	forbidEverything := config.RuleSpec{
		Name: "names-txt", Check: "IsValidName", Enabled: true, Include: []string{`\.txt$`},
		Params: []map[string]interface{}{{"disallowed_names": []string{""}}},
	}

	orders := []struct {
		name  string
		specs []config.RuleSpec
	}{
		{"the empty list first", []config.RuleSpec{forbidNothing, forbidEverything}},
		{"the empty string first", []config.RuleSpec{forbidEverything, forbidNothing}},
	}
	files := []struct {
		name string
		want []model.Message
	}{
		{"a.csv", nil},
		{"a.txt", []model.Message{{Content: "File has an invalid suffix: a.txt"}}},
	}

	for _, order := range orders {
		t.Run(order.name, func(t *testing.T) {
			def, rules, batch := bindTestRule(t, "IsValidName", config.Config{Rules: order.specs}, ScopeFile)
			if got := len(batch.merged.units); got != 2 {
				t.Fatalf("two different disallowed-name lists must be two units, got %d", got)
			}
			for _, tc := range files {
				file := model.File{Name: tc.name, RelPath: tc.name}
				// The selection the dispatch runs per (file, rule) before it
				// invokes the check: one rule admits each of these files.
				var subjects gateSubjects
				subjects.set(file)
				var matched []*BoundRule
				for _, rule := range rules {
					if rule.match(&subjects) {
						matched = append(matched, rule)
					}
				}
				if len(matched) != 1 {
					t.Fatalf("%s: %d rules admit the file, want 1", tc.name, len(matched))
				}
				msgs := def.RunFile(context.Background(), file, ScopeFile, batch, matched)
				if len(msgs) != len(tc.want) {
					t.Fatalf("%s: rule %q reported %v, want %v", tc.name, matched[0].Rule, msgs, tc.want)
				}
				for i, want := range tc.want {
					if msgs[i].Content != want.Content {
						t.Errorf("%s: finding %q, want %q", tc.name, msgs[i].Content, want.Content)
					}
					if !slices.Equal(msgs[i].Rules, []string{matched[0].Rule}) {
						t.Errorf("%s: the finding names %q, want the rule that produced it, %q", tc.name, msgs[i].Rules, matched[0].Rule)
					}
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

func TestIsTextFileExampleFiles(t *testing.T) {
	tests := []struct {
		filepath string
		expected bool
	}{
		{
			filepath: "../testdata/readme.txt",
			expected: true,
		},
		{
			filepath: "../testdata/test_ckan_metadata.json",
			expected: true,
		},
		{
			filepath: "../testdata/test_config.toml",
			expected: true,
		},
		{
			filepath: "../testdata/archives/test.7z",
			expected: false,
		},
		{
			filepath: "../testdata/test.docx",
			expected: false,
		},
		{
			filepath: "../testdata/test.xml",
			expected: true,
		},
		{
			filepath: "../testdata/test.html",
			expected: true,
		},
	}
	for _, test := range tests {
		actual, err := isTextFile(test.filepath, filepath.Base(test.filepath))
		if err != nil {
			t.Errorf("Error: %v", err)
		}
		if actual != test.expected {
			t.Errorf("File: %s Expected: %v, Actual: %v", test.filepath, test.expected, actual)
		}
	}
}

// TestIsArchiveFreeOfKeywordsMemberFilterWiring is the wiring guard for the
// call site: the keyword rules' exclude patterns must reach the iterator in
// the right role. one_of_each holds the keyword "password" in BOTH the .blst
// and the .wlst member, so an exclude naming .blst must silence exactly one of
// them. Swapping include and exclude at the call site inverts both assertions.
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
		if f, ok := m.Source.(model.File); ok && !m.Skipped {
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
				if m.Skipped && m.Content == "Skipped content scan of archive member: member is binary." {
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
func newKeywordConfig(maxContentScan, maxArchiveFile, maxUnpacked int64) config.Config {
	return config.Config{
		General: &config.GeneralConfig{
			MaxContentScanFileSize: maxContentScan,
			MaxArchiveFileSize:     maxArchiveFile,
			MaxUnpackedSize:        maxUnpacked,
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

// TestKeywordScanZeroContentLimitIsDefault: maxContentScanFileSize = 0 is
// the default limit, so a small file is scanned, not skipped as oversize.
func TestKeywordScanZeroContentLimitIsDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	testkit.WriteFile(t, path, []byte("password = x\n"))
	msgs := runRule(t, "IsFreeOfKeywords", newKeywordConfig(0, 0, 0), ScopeFile, model.ToFile(path, "notes.txt", -1, ""))
	if len(msgs) != 1 || msgs[0].Skipped {
		t.Fatalf("want one finding and no skip, got %+v", msgs)
	}
}

func TestOOXMLGateEmitsSkipAck(t *testing.T) {
	// A container whose zip index declares far more than the limits allow is
	// rejected before parsing, with an acknowledgement.
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "bomb.xlsx"), testkit.DeclaredZip(t, "xl/worksheets/sheet1.xml", 1<<40))

	cfg := newKeywordConfig(1024*1024*1024, 10*1024*1024, 100*1024*1024)
	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, model.File{Path: path, Name: "bomb.xlsx"})
	found := false
	for _, m := range msgs {
		if m.Skipped && strings.Contains(m.Content, "container declares more data") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected declared-size gate ack, got %v", msgs)
	}
}

func TestOOXMLParseErrorEmitsSkipAck(t *testing.T) {
	// Valid zip, not a valid xlsx: parse fails AFTER the container opened ->
	// acknowledgement instead of the former silent warning.
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "odd.xlsx"), testkit.Member{"not-an-xlsx.txt", "hello"})

	cfg := newKeywordConfig(1024*1024*1024, 10*1024*1024, 100*1024*1024)
	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, model.File{Path: path, Name: "odd.xlsx"})
	found := false
	for _, m := range msgs {
		if m.Skipped && strings.Contains(m.Content, "could not be parsed") {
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
	const parseAck = "Skipped content scan of file: container could not be parsed."
	const incompleteAck = "Content scan of file incomplete: parts of the document could not be read; scanned the rest."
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

		cfg := newKeywordConfig(1024*1024*1024, 10*1024*1024, 100*1024*1024)
		msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, model.File{Path: path, Name: "notes.docx"})
		var acks []string
		var findings int
		for _, m := range msgs {
			if m.Skipped {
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
	if len(msgs) != 1 || !msgs[0].Skipped || !msgs[0].Transient || msgs[0].Content != fileUnreadableReason {
		t.Errorf("want one transient read skip ack, got %+v", msgs)
	}
}

func TestOOXMLMisnamedTextFileStillScanned(t *testing.T) {
	// A CSV misnamed .xlsx does not open as zip -> falls through to the text
	// flow and its content keeps being keyword-scanned (no silent coverage loss).
	path := filepath.Join(t.TempDir(), "data.xlsx")
	testkit.WriteFile(t, path, []byte("col1,col2\npassword,value\n"))
	cfg := newKeywordConfig(1024*1024*1024, 10*1024*1024, 100*1024*1024)
	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, model.File{Path: path, Name: "data.xlsx"})
	found := false
	for _, m := range msgs {
		if !m.Skipped && strings.Contains(m.Content, "Possible credentials") {
			found = true
		}
	}
	if !found {
		t.Errorf("misnamed text file must still be keyword-scanned, got %v", msgs)
	}
}

func TestIsFreeOfKeywords_OversizedFileEmitsSkipMessage(t *testing.T) {
	path := tempFile(t, []byte("password is hunter2 and more text"))
	defer os.Remove(path)

	file := model.File{Path: path, Name: "big.txt", DisplayName: "big.txt"}

	// MaxContentScanFileSize of 1 byte forces the size-skip branch.
	cfg := newKeywordConfig(1, 10*1024*1024, 100*1024*1024)

	messages := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)

	if len(messages) != 1 {
		t.Fatalf("expected exactly 1 skip message, got %d: %+v", len(messages), messages)
	}
	m := messages[0]
	if !m.Skipped {
		t.Errorf("expected Skipped=true")
	}
	if m.Content == "" {
		t.Errorf("expected non-empty Content")
	}
	if !strings.Contains(m.Content, "exceeds maximum") {
		t.Errorf("unexpected skip content: %q", m.Content)
	}
	if src, ok := m.Source.(model.File); !ok || src.Path != path {
		t.Errorf("expected File source with path %q, got %+v", path, m.Source)
	}
}

// TestIsFreeOfKeywords_OversizedArchiveSilentAtFileScope pins which pass
// acknowledges an over-cap file: an archive is skipped SILENTLY here, because
// the archive-member pass is dispatched on the same IsArchive flag and hits the
// same gate, which acknowledges it there - one message, not two. That the two
// passes together leave exactly one acknowledgement is pinned end to end in
// dispatch_test.go, where the dispatch is tested.
func TestIsFreeOfKeywords_OversizedArchiveSilentAtFileScope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.zip")
	testkit.WriteFile(t, path, []byte("password is hunter2"))
	// Built the way the collectors build it, so the suffix decides IsArchive
	// here exactly as it does in a real run.
	file := model.ToFile(path, "data.zip", -1, "")

	// MaxContentScanFileSize of 1 byte forces the size-skip branch.
	cfg := newKeywordConfig(1, 10*1024*1024, 100*1024*1024)

	messages := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)
	if len(messages) != 0 {
		t.Fatalf("expected no file-scope message for an archive, got %+v", messages)
	}
}

func TestIsFreeOfKeywords_NormalFileNotSkipped(t *testing.T) {
	path := tempFile(t, []byte("password is hunter2"))
	defer os.Remove(path)

	file := model.File{Path: path, Name: "ok.txt", DisplayName: "ok.txt"}

	// Generous limit: content scan proceeds, no skip message expected.
	cfg := newKeywordConfig(1024*1024*1024, 10*1024*1024, 100*1024*1024)

	messages := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)

	// The scan must NOT have been skipped...
	for _, m := range messages {
		if m.Skipped {
			t.Errorf("did not expect any skip message for a normally-sized file, got %q", m.Content)
		}
	}

	// ...and it must have actually RUN: the planted "password" keyword
	// (configured in newKeywordConfig) must be reported. Asserting the positive
	// finding catches a regression where the file is silently not scanned (no
	// skip message, but also no findings - which the old test would have passed).
	var found bool
	for _, m := range messages {
		if !m.Skipped && strings.Contains(m.Content, "password") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected the planted keyword 'password' to be reported, proving the content scan ran; got messages: %+v", messages)
	}
}

func TestIsArchiveFreeOfKeywords_OversizedArchiveEmitsSkipMessage(t *testing.T) {
	// Use a real archive but set MaxContentScanFileSize below its size so the
	// archive-too-large branch fires.
	archivePath := "../testdata/archives/complex_archive.zip"
	info, err := os.Stat(archivePath)
	if err != nil {
		t.Skipf("test archive not available: %v", err)
	}

	file := model.File{Path: archivePath, Name: "complex_archive.zip", DisplayName: "complex_archive.zip", IsArchive: true}

	cfg := newKeywordConfig(info.Size()-1, 10*1024*1024, 100*1024*1024)

	messages := runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, file)

	if len(messages) != 1 {
		t.Fatalf("expected exactly 1 archive skip message, got %d: %+v", len(messages), messages)
	}
	if !messages[0].Skipped {
		t.Errorf("expected Skipped=true for oversized archive")
	}
	if !strings.Contains(messages[0].Content, "archive") {
		t.Errorf("unexpected archive skip content: %q", messages[0].Content)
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
			if len(msgs) != 1 || !msgs[0].Skipped || !msgs[0].Transient || msgs[0].Content != fileUnreadableReason {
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

// TestUnreadableArchiveAtFileScope: the file-scope content scan of an archive
// it cannot read stays silent when the archive pass reads the same file and
// acknowledges it once. An archive of a format that pass cannot open is
// acknowledged here.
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
		file := model.File{Path: tt.path, Name: filepath.Base(tt.path), IsArchive: true}
		msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
		if !tt.wantAck {
			if len(msgs) != 0 {
				t.Errorf("%s: file scope must leave the archive to the archive pass, got %+v", file.Name, msgs)
			}
			continue
		}
		if len(msgs) != 1 || !msgs[0].Skipped || !msgs[0].Transient || msgs[0].Content != fileUnreadableReason {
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
			if len(msgs) != 1 || !msgs[0].Skipped || !msgs[0].Transient || msgs[0].Content != archiveUnreadableReason {
				t.Errorf("want one transient archive read skip ack, got %+v", msgs)
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		file := model.File{Path: filepath.Join(t.TempDir(), "gone.zip"), Name: "gone.zip", IsArchive: true}
		msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, file)
		if len(msgs) != 1 || !msgs[0].Skipped || !msgs[0].Transient || msgs[0].Content != archiveUnreadableReason {
			t.Errorf("want one transient archive read skip ack, got %+v", msgs)
		}
	})
}

func TestIsArchiveFreeOfKeywords_MemberSkipsEmitMessages(t *testing.T) {
	archivePath := "../testdata/archives/complex_archive.zip"
	if _, err := os.Stat(archivePath); err != nil {
		t.Skipf("test archive not available: %v", err)
	}

	file := model.File{Path: archivePath, Name: "complex_archive.zip", DisplayName: "complex_archive.zip", IsArchive: true}

	// A tiny per-member size limit forces member skips while the archive
	// itself is still under MaxContentScanFileSize.
	cfg := newKeywordConfig(1024*1024*1024, 4, 16)

	messages := runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, file)

	skipCount := 0
	for _, m := range messages {
		if m.Skipped {
			skipCount++
			if src, ok := m.Source.(model.File); !ok || src.ArchiveName != "complex_archive.zip" {
				t.Errorf("expected member skip Source to reference archive, got %+v", m.Source)
			}
		}
	}
	if skipCount == 0 {
		t.Errorf("expected at least one archive-member skip message, got none (messages: %+v)", messages)
	}
}

// streamTestFile writes a text file of the given size into t.TempDir, filled
// with keyword-free filler lines, then copies each plant over its offset. Files
// larger than streamChunkSize (the production chunk size and streaming
// threshold) take the streamed scan path; the first chunk boundary the tests
// plant keywords around sits exactly at streamChunkSize.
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

// TestIsFreeOfKeywords_StreamedLargeFile pins the streamed acquisition for text
// files past the streaming threshold: the chunk/overlap loop must not lose a
// keyword on a chunk boundary, a keyword repeated across chunks is named once,
// keywords found in different chunks are one finding, and findings carry the
// FILE's casing - exactly what the whole-file path reports.
func TestIsFreeOfKeywords_StreamedLargeFile(t *testing.T) {
	// 512KB past the streaming threshold, read as two chunks.
	const fileSize = streamChunkSize + 512*1024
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
			plants:   map[int]string{streamChunkSize - 4: "password"},
			expect:   []string{"Keywords found: 'password'"},
		},
		{
			name:     "keyword entirely inside a later chunk is found",
			keywords: []string{"password"},
			plants:   map[int]string{streamChunkSize + 200*1024: "password"},
			expect:   []string{"Keywords found: 'password'"},
		},
		{
			// The same keyword in two chunks is named once.
			name:     "same keyword in two chunks deduplicates to one message",
			keywords: []string{"password"},
			plants:   map[int]string{1000: "password", streamChunkSize + 200*1024: "password"},
			expect:   []string{"Keywords found: 'password'"},
		},
		{
			// Keywords found in different chunks are one finding, joined
			// and sorted, exactly as the whole-file path reports them.
			name:     "two different keywords in two chunks are one finding",
			keywords: []string{"secretkey", "password"},
			plants:   map[int]string{1000: "secretkey", streamChunkSize + 200*1024: "password"},
			expect:   []string{"Keywords found: 'password', 'secretkey'"},
		},
		{
			// Matching is case-insensitive and the message carries the file's
			// spelling, consistent with the <=1MB path.
			name:     "uppercased keyword matches and keeps the file's casing",
			keywords: []string{"password"},
			plants:   map[int]string{streamChunkSize + 100*1024: "PASSWORD"},
			expect:   []string{"Keywords found: 'PASSWORD'"},
		},
		{
			// Casings of one keyword are one keyword, named with the casing
			// of the chunk it was first found in. The second keyword keeps
			// the set searched in the later chunk, where the first one
			// repeats.
			name:     "differently cased repeats collapse to the first chunk's casing",
			keywords: []string{"admin", "root"},
			plants:   map[int]string{1000: "Admin", streamChunkSize + 200*1024: "ADMIN root"},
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
				General: &config.GeneralConfig{MaxContentScanFileSize: 1024 * 1024 * 1024},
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
				if m.Skipped {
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

// failingReadPath is a file that opens and stats but fails its first read with
// EIO: /proc/self/mem at offset 0, unmapped in every process. chmod cannot give
// that to root.
func failingReadPath(t *testing.T) string {
	t.Helper()
	const path = "/proc/self/mem"
	f, err := os.Open(path)
	if err != nil {
		t.Skipf("no %s: %v", path, err)
	}
	defer f.Close()
	if _, err := f.Read(make([]byte, 1)); !parsers.IsTransientReadError(err) {
		t.Skipf("%s read = %v, want a read failure", path, err)
	}
	return path
}

// TestStreamKeywordsAcknowledgesFailures: a streamed read that fails is
// acknowledged as unreadable.
func TestStreamKeywordsAcknowledgesFailures(t *testing.T) {
	_, rules, batch := bindTestRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile)

	msgs := streamKeywords(context.Background(), model.File{Path: failingReadPath(t), Name: "big.txt"}, streamChunkSize+1, batch, rules)
	if len(msgs) != 1 || !msgs[0].Transient || msgs[0].Content != fileUnreadableReason {
		t.Errorf("failed read: want one transient read skip ack, got %+v", msgs)
	}
}

// TestStreamedDedupIsPerUnit pins that the streamed scan collects matches per
// unit. Two units that report the SAME content on one streamed file are two
// findings, one each: the whole-file acquisition reports both, and a file must
// not lose a unit's verdict - or its rule's name off the finding - by growing
// past the streaming threshold. What the CHUNKS repeat is named once, never
// what two units say about one file.
func TestStreamedDedupIsPerUnit(t *testing.T) {
	// The keyword sits in both chunks, so the counts below also prove the dedup
	// still spans the file: one finding per unit, not one per unit per chunk.
	file := streamTestFile(t, streamChunkSize+512*1024, map[int]string{1000: "password", streamChunkSize + 200*1024: "password"})
	// Two keyword lists, one info: the lists differ - so the rules bind two
	// units rather than sharing one - while only "password" is in the file, so
	// their findings stay identical down to the message text, which is what the
	// unit half of the key must separate.
	cfg := config.Config{
		General: &config.GeneralConfig{MaxContentScanFileSize: 1024 * 1024 * 1024},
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
		if m.Skipped {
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

// TestStreamedSharedUnitNamesEveryMatchingRule is the merge's own case on the
// streamed path: two rules with the same keywords and info bind ONE unit, so a
// file both gates admit is scanned once and reports ONE finding naming both,
// while a file only one gate admits reports one naming only that rule. It is
// the multi-contributor case - every other merged-path pin in this package
// runs a unit one rule contributed.
func TestStreamedSharedUnitNamesEveryMatchingRule(t *testing.T) {
	// Same parameters, different selectors: that is what makes these two rules
	// one unit. The loader admits the pair on the case folding, which is a
	// property of the rule and not of the set it binds; the fixture's names are
	// lower case, so the folded gate admits exactly what an unfolded one would.
	params := []map[string]interface{}{{"keywords": []string{"password"}, "info": "Keywords found:"}}
	cfg := config.Config{
		General: &config.GeneralConfig{MaxContentScanFileSize: 1024 * 1024 * 1024},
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
	plants := map[int]string{1000: "password", streamChunkSize + 200*1024: "password"}
	cases := []struct {
		file model.File
		want []string
	}{
		{streamTestFile(t, streamChunkSize+512*1024, plants), []string{"credentials-by-name", "credentials-by-suffix"}},
		{streamTestFileNamed(t, "notes.txt", streamChunkSize+512*1024, plants), []string{"credentials-by-suffix"}},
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
	return model.ToFile(path, "bundle.zip", -1, "")
}

// memberKeywordConfig is the config the two archive-member cases below share:
// the given member rules of the keyword check, plus the scan bounds the walk
// reads from the batch.
func memberKeywordConfig(rules ...config.RuleSpec) config.Config {
	return config.Config{
		General: &config.GeneralConfig{MaxContentScanFileSize: 1024 * 1024 * 1024},
		Rules:   rules,
	}
}

// TestArchiveMemberSharedUnitNamesEveryMatchingRule is the merge's own case on
// the archive-member walk: two member rules with the same keywords and info
// bind ONE unit, so a member both gates admit is scanned once and reports ONE
// finding naming both, while a member only one gate admits reports one naming
// only that rule.
func TestArchiveMemberSharedUnitNamesEveryMatchingRule(t *testing.T) {
	// Same parameters, different member selectors: that is what makes these
	// two rules one unit. The loader admits the pair on the case folding, which
	// is a property of the rule and not of the set it binds; every member path
	// below is lower case, so the folded gate admits exactly what an unfolded
	// one would. A member under data/raw/ is what both gates admit.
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
		if m.Skipped {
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

// TestArchiveMemberGateSkipsUnadmittedMember is the other half of the walk's
// member selection: an ignoreCase member rule disables the union pre-filter
// (TestBuildMemberAdmissionTwoRules), so the iterator yields EVERY member and
// the per-rule gates are the only thing keeping a member no rule addresses out
// of the scan.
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
		if m.Skipped {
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
	cfg := newKeywordConfig(1024*1024*1024, 10*1024*1024, 100*1024*1024)

	messages := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)
	if len(messages) != 1 || !messages[0].Skipped || messages[0].Content != "Skipped content scan of file: file is binary." {
		t.Fatalf("want one binary skip, got %+v", messages)
	}
	if src, ok := messages[0].Source.(model.File); !ok || src.Path != path {
		t.Errorf("expected File source with path %q, got %+v", path, messages[0].Source)
	}

	// The same bytes as an archive member get the same skip, on the member,
	// in every archive format.
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			archive := model.ToFile(testkit.WriteFile(t, filepath.Join(t.TempDir(), "a."+format),
				testkit.Archive(t, format, testkit.Member{"dir/blob.bin", string(data)})), "a."+format, -1, "")
			messages := runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive)
			if len(messages) != 1 || !messages[0].Skipped || messages[0].Content != "Skipped content scan of archive member: member is binary." {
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
// Routing on the path sends OOXML to the binary skip, a PDF to the raw scan
// (which finds its PDF syntax), and text that fails the content sniff to the
// binary skip.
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
				if !m.Skipped && strings.Contains(strings.ToLower(m.Content), tt.keyword) {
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
				if !m.Skipped {
					t.Errorf("%s at an extensionless path was scanned raw: %v", tt.name, m)
				}
			}
		})
	}
}

// TestKeywordFindingsCarryTheScannedFile pins the attribution of a keyword
// finding over every acquisition that stamps one: the scan reports without a
// Source - so one box serves every parameter set of every rule - and the
// acquisition stamps the file it read, through sourceAll for the whole-file,
// streamed, OOXML and PDF paths and through its own lazily built member file
// for an archive member. Drop the stamp from one acquisition and its case
// reports a finding no renderer can attribute.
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
			file:     streamTestFile(t, streamChunkSize+512*1024, map[int]string{1000: "password"}),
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
				if m.Skipped {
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

// TestLowerIntoRandomizedMatchesBytesToLower cross-checks lowerInto against
// bytes.ToLower on random mixes of ASCII, valid UTF-8 and garbage bytes, and
// guards against stale-tail leftovers by following every random call with a
// pure-ASCII call on the same scratch.
func TestLowerIntoRandomizedMatchesBytesToLower(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	scratch := make([]byte, 0, 8)
	asciiProbe := []byte("Stale TAIL Probe 0123")
	probeWant := bytes.ToLower(asciiProbe)

	for i := 0; i < 3000; i++ {
		n := rng.Intn(200)
		src := make([]byte, 0, n*3)
		for len(src) < n {
			switch rng.Intn(3) {
			case 0: // ASCII byte
				src = append(src, byte(rng.Intn(utf8.RuneSelf)))
			case 1: // valid UTF-8 rune (surrogates encode as U+FFFD)
				src = utf8.AppendRune(src, rune(rng.Intn(utf8.MaxRune+1)))
			default: // raw byte, often invalid UTF-8
				src = append(src, byte(rng.Intn(256)))
			}
		}
		want := bytes.ToLower(src)
		scratch = lowerInto(scratch, src)
		if !bytes.Equal(scratch, want) {
			t.Fatalf("iteration %d: lowerInto(%q) = %q, want %q", i, src, scratch, want)
		}
		scratch = lowerInto(scratch, asciiProbe)
		if !bytes.Equal(scratch, probeWant) {
			t.Fatalf("iteration %d: stale tail after %q: got %q, want %q", i, src, scratch, probeWant)
		}
	}
}

// TestStreamReadsNoFurtherThanTheGatedSize: the streamed read stops at the size
// the content-scan gate passed, so a file that grew after the gate - here, by a
// keyword past that size - is scanned as it was.
func TestStreamReadsNoFurtherThanTheGatedSize(t *testing.T) {
	_, rules, batch := bindTestRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile)
	file := streamTestFile(t, 2*streamChunkSize, map[int]string{2*streamChunkSize - 100: "password"})
	if msgs := streamKeywords(context.Background(), file, streamChunkSize+1, batch, rules); len(msgs) != 0 {
		t.Errorf("read past the gated size: %+v", msgs)
	}
	if msgs := streamKeywords(context.Background(), file, 2*streamChunkSize, batch, rules); len(msgs) != 1 {
		t.Errorf("the whole file must find the keyword, got %+v", msgs)
	}
}

// TestMemberSkipsFollowEachRulesOwnFilter: with several member rules the walk
// runs the union of their filters and each rule's own filter is applied after
// it. A binary member's skip - like any member skip - stands only where one
// rule's own filter admits the member, on the subject that filter declares:
// photo.jpg, which r1 excludes and no other rule includes, gets none, and
// sub/data.dat stands only through r3, which matches the base name.
func TestMemberSkipsFollowEachRulesOwnFilter(t *testing.T) {
	binary := "\x00\x01\x02\x00\xff\xfe"
	archive := model.ToFile(testkit.WriteFile(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Zip(t,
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
		"notes.bin: Skipped content scan of archive member: member is binary.",
		"data.dat: Skipped content scan of archive member: member is binary.",
		"sub/data.dat: Skipped content scan of archive member: member is binary.",
	}
	if !slices.Equal(got, want) {
		t.Errorf("skips\n %q\nwant %q", got, want)
	}
}
