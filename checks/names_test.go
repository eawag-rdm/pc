package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

func TestHasOnlyASCII(t *testing.T) {
	tests := []struct {
		name     string
		file     model.File
		expected []model.Message
	}{
		{name: "ASCII only", file: model.File{Name: "testfile.txt"}},
		{name: "ASCII only but space", file: model.File{Name: "test file.txt"}},
		{name: "Non-ASCII character", file: model.File{Name: "testfile_ñ_ñ.txt"}, expected: []model.Message{{Content: "File name contains non-ASCII character: ññ", Source: model.File{Name: "testfile_ñ_ñ.txt"}}}},
		{name: "Empty file name", file: model.File{Name: ""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := hasOnlyASCII(tt.file)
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

func TestHasNoWhiteSpace(t *testing.T) {
	tests := []struct {
		name     string
		file     model.File
		expected []model.Message
	}{
		{name: "No spaces", file: model.File{Name: "testfile.txt"}},
		{name: "Contains spaces", file: model.File{Name: "test file.txt"}, expected: []model.Message{{Content: "File name contains spaces.", Source: model.File{Name: "test file.txt"}}}},
		{name: "Empty file name", file: model.File{Name: ""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := hasNoWhiteSpace(tt.file)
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

func TestIsFileNameTooLong(t *testing.T) {
	tests := []struct {
		name     string
		file     model.File
		expected []model.Message
	}{
		{name: "Not too long", file: model.File{Name: "This-is-okay.txt"}},
		{name: "Empty file name", file: model.File{Name: ""}},
		{name: "Exactly max ASCII length", file: model.File{Name: strings.Repeat("a", 64)}},
		{name: "One byte over ASCII limit", file: model.File{Name: strings.Repeat("b", 65)}, expected: []model.Message{{Content: "File name is too long.", Source: model.File{Name: strings.Repeat("b", 65)}}}},
		{name: "Multi-byte runes exactly 64 bytes", file: model.File{Name: strings.Repeat("é", 32)}},
		{name: "Multi-byte runes over 64 bytes", file: model.File{Name: strings.Repeat("é", 33)}, expected: []model.Message{{Content: "File name is too long.", Source: model.File{Name: strings.Repeat("é", 33)}}}},
		// Only the last component of a member path is the file name, whichever separator.
		{name: "Archive member path over the limit, base name under it", file: model.File{Name: strings.Repeat("nested/", 12) + "notes.txt"}},
		{name: "Backslash-separated member path over the limit, base name under it", file: model.File{Name: strings.Repeat("nested\\", 12) + "notes.txt"}},
		{name: "Archive member base name over the limit", file: model.File{Name: "bundle/raw/" + strings.Repeat("d", 65)}, expected: []model.Message{{Content: "File name is too long.", Source: model.File{Name: "bundle/raw/" + strings.Repeat("d", 65)}}}},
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
		{name: "Clean name", file: model.File{Name: "This-is-okay.txt"}},
		{name: "Empty file name", file: model.File{Name: ""}},
		{name: "Special character", file: model.File{Name: "!Attention.xlsx"}, expected: []model.Message{{Content: "File name contains invalid character: '!'", Source: model.File{Name: "!Attention.xlsx"}}}},
		{name: "Multiple specials report the first", file: model.File{Name: "file[name]{ok}.txt"}, expected: []model.Message{{Content: "File name contains invalid character: '['", Source: model.File{Name: "file[name]{ok}.txt"}}}},
		{name: "Last character", file: model.File{Name: "report.pdf#"}, expected: []model.Message{{Content: "File name contains invalid character: '#'", Source: model.File{Name: "report.pdf#"}}}},
		{name: "Non-ASCII allowed", file: model.File{Name: "café.txt"}},
		// A member name is its whole path: the separator is no special character.
		{name: "Archive member path is clean", file: model.File{Name: "bundle/raw/2026/report.csv"}},
		{name: "Special char in a directory component", file: model.File{Name: "bundle/raw[1]/report.csv"}, expected: []model.Message{{Content: "File name contains invalid character: '['", Source: model.File{Name: "bundle/raw[1]/report.csv"}}}},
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

func TestIsValidName(t *testing.T) {
	tests := []struct {
		name             string
		file             model.File
		invalidFileNames []string
		expected         []model.Message
	}{
		{name: "Valid file name", file: model.File{Name: "validfile.txt"}, invalidFileNames: []string{"invalidfile.txt", "badfile.txt"}},
		{name: "Invalid file name", file: model.File{Name: "invalidfile.txt"}, invalidFileNames: []string{"invalidfile.txt", "badfile.txt"}, expected: []model.Message{{Content: "File or Folder has an invalid name: invalidfile.txt", Source: model.File{Name: "invalidfile.txt"}}}},
		{name: "Empty file name", file: model.File{Name: ""}, invalidFileNames: []string{"invalidfile.txt", "badfile.txt"}},
		{name: "No invalid file names", file: model.File{Name: "somefile.txt"}, invalidFileNames: []string{}},
		{name: "Name after a backslash is a name, not a suffix", file: model.File{Name: `dir\.RData`}, invalidFileNames: []string{".RData"}, expected: []model.Message{{Content: `File or Folder has an invalid name: dir\.RData`, Source: model.File{Name: `dir\.RData`}}}},
		{name: "Suffix ignores case like the exact match", file: model.File{Name: "x.RDATA"}, invalidFileNames: []string{".RData"}, expected: []model.Message{{Content: "File has an invalid suffix: x.RDATA", Source: model.File{Name: "x.RDATA"}}}},
		{name: "Is invalid case instead of invalid name", file: model.File{Name: "invalidfile.txt"}, invalidFileNames: []string{"Invalidfile.txt", "badfile.txt"}, expected: []model.Message{{Content: "File or Folder has an invalid name: invalidfile.txt", Source: model.File{Name: "invalidfile.txt"}}}},
		{name: "Checking file endings", file: model.File{Name: "abc.doc"}, invalidFileNames: []string{".doc", ".xls"}, expected: []model.Message{{Content: "File has an invalid suffix: abc.doc", Source: model.File{Name: "abc.doc"}}}},
		// The folders above a file are the junk test's, not the file's.
		{name: "Folder above the file, after a backslash", file: model.File{Name: `__pycache__\invalidfile.txt`}, invalidFileNames: []string{"__pycache__"}},
		{name: "Folder entry after a backslash", file: model.File{Name: `src\__pycache__\`}, invalidFileNames: []string{"__pycache__"}, expected: []model.Message{{Content: `Folder has an invalid name: src\__pycache__\. Its contents were not checked.`, Source: model.File{Name: `src\__pycache__\`}}}},
		{name: "Folder in the file name", file: model.File{Name: "__pycache__/invalidfile.txt"}, invalidFileNames: []string{"__pycache__", "invalidfile.txt", ".txt"}, expected: []model.Message{{Content: "File or Folder has an invalid name: __pycache__/invalidfile.txt", Source: model.File{Name: "__pycache__/invalidfile.txt"}}, {Content: "File has an invalid suffix: __pycache__/invalidfile.txt", Source: model.File{Name: "__pycache__/invalidfile.txt"}}}},
		// One finding however many names the folder matches.
		{name: "Folder entry matching twice", file: model.File{Name: "proj/mypkg.egg-info/"}, invalidFileNames: []string{"mypkg.egg-info", ".egg-info"}, expected: []model.Message{{Content: "Folder has an invalid name: proj/mypkg.egg-info/. Its contents were not checked.", Source: model.File{Name: "proj/mypkg.egg-info/"}}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isValidNameCore(tt.file, tt.invalidFileNames)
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

// TestValidNameRefusesTheEmptyName: disallowed_names = [""] would flag every
// file - "" ends every name - and drop the contents of every folder, so it is
// refused at load. The empty list forbids nothing and loads.
func TestValidNameRefusesTheEmptyName(t *testing.T) {
	def, _ := NewRegistry().lookup("IsValidName")
	bind := func(names []string) error {
		_, err := def.Bind(config.RuleSpec{Name: "n", Check: "IsValidName", Enabled: true,
			Params: []map[string]interface{}{{"disallowed_names": []string{"x"}}, {"disallowed_names": names}}}, &config.GeneralConfig{})
		return err
	}
	if err := bind([]string{".pyc", ""}); err == nil || !strings.Contains(err.Error(), `parameter set 2: "disallowed_names" holds an empty name`) {
		t.Errorf("[\".pyc\", \"\"]: err %v, want the empty name refused", err)
	}
	if err := bind([]string{}); err != nil {
		t.Errorf("[]: %v, want it to load", err)
	}
}

// TestBindValidNameMultipleParamSets is the same pin for the check that
// reads no content: ONE rule carries N disallowed-name lists, and the file
// is matched against every one of them.
func TestBindValidNameMultipleParamSets(t *testing.T) {
	general := &config.GeneralConfig{}
	def, _ := NewRegistry().lookup("IsValidName")
	rule, err := def.Bind(config.RuleSpec{
		Name: "multi", Check: "IsValidName", Enabled: true,
		Params: []map[string]interface{}{
			{"disallowed_names": []string{"notes.Rhistory"}},
			{"disallowed_names": []string{".Rhistory"}},
		},
	}, general)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	file := model.File{Name: "notes.Rhistory", Path: "notes.Rhistory"}
	rules := []*BoundRule{rule}
	msgs := def.RunFile(context.Background(), file, ScopeFile, mergedBatch(t, general, rules...), rules)
	if len(msgs) != 2 {
		t.Fatalf("expected one finding per parameter set, got %v", msgs)
	}
	if !strings.Contains(msgs[0].Content, "invalid name") || !strings.Contains(msgs[1].Content, "invalid suffix") {
		t.Errorf("each set must report its own verdict: %v", msgs)
	}
}

// TestBindFileNameTooLongMaxLength pins the bound limit: a rule's maxLength is
// what the scan compares against, and a rule without one takes 64.
func TestBindFileNameTooLongMaxLength(t *testing.T) {
	cases := []struct {
		name   string
		params []map[string]interface{}
		file   string
		want   int
	}{
		{"default at the limit", nil, strings.Repeat("a", 64), 0},
		{"default over the limit", nil, strings.Repeat("a", 65), 1},
		{"custom at the limit", []map[string]interface{}{{"maxLength": int64(10)}}, strings.Repeat("a", 10), 0},
		{"custom over the limit", []map[string]interface{}{{"maxLength": int64(10)}}, strings.Repeat("a", 11), 1},
	}
	general := &config.GeneralConfig{}
	def, _ := NewRegistry().lookup("IsFileNameTooLong")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule, err := def.Bind(config.RuleSpec{Name: "name-length", Check: "IsFileNameTooLong", Enabled: true, Params: tc.params}, general)
			if err != nil {
				t.Fatalf("bind: %v", err)
			}
			rules := []*BoundRule{rule}
			msgs := def.RunFile(context.Background(), model.File{Name: tc.file}, ScopeFile, mergedBatch(t, general, rules...), rules)
			if len(msgs) != tc.want {
				t.Errorf("%q: expected %d finding(s), got %v", tc.file, tc.want, msgs)
			}
		})
	}
}

// TestBindFileNameTooLongDistinctLimits pins the unit key: two rules with
// different limits stay two scans, so a name between the limits is reported
// once and a name over both is reported by each rule.
func TestBindFileNameTooLongDistinctLimits(t *testing.T) {
	general := &config.GeneralConfig{}
	def, _ := NewRegistry().lookup("IsFileNameTooLong")
	var rules []*BoundRule
	for _, r := range []struct {
		name  string
		limit int64
	}{{"name-length-10", 10}, {"name-length-20", 20}} {
		rule, err := def.Bind(config.RuleSpec{
			Name: r.name, Check: "IsFileNameTooLong", Enabled: true,
			Params: []map[string]interface{}{{"maxLength": r.limit}},
		}, general)
		if err != nil {
			t.Fatalf("bind: %v", err)
		}
		rules = append(rules, rule)
	}
	batch := mergedBatch(t, general, rules...)
	for _, tc := range []struct {
		length, want int
	}{{15, 1}, {25, 2}} {
		file := model.File{Name: strings.Repeat("a", tc.length)}
		if msgs := def.RunFile(context.Background(), file, ScopeFile, batch, rules); len(msgs) != tc.want {
			t.Errorf("%d-byte name: expected %d finding(s), got %v", tc.length, tc.want, msgs)
		}
	}
}
