package testkit

import (
	"errors"
	"path/filepath"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// Fixture is one run's output as the frontends receive it.
type Fixture struct {
	Messages []model.Message
	// Files is the collected file list the messages refer to, with the
	// directory entries the local collector lists beside the files.
	Files []model.File
	// PDFs is the run's PDF list: a top-level file and an archive member.
	PDFs []model.File
	// Rules is the rules' data by rule name, as the compiled plan gives it:
	// every rule of the fixture but "secrets" has a message; the levels mix,
	// and one finding names a should and a must rule.
	Rules map[string]model.RuleInfo
}

// The fixture's files. Local files live under /scan, CKAN resources under
// /store; base names repeat on purpose.
var (
	notesA     = local("a/notes.txt")
	notesB     = local("b/notes.txt")
	zipA       = local("a/data.zip")
	zipB       = local("b/data.zip")
	repoFile   = local("repository")
	readmeTop  = local("readme.txt")
	bigXLSX    = local("tables/big.xlsx")
	resultsOne = ckan("/store/resources/abc/def/0123456789", "results.csv")
	resultsTwo = ckan("/store/resources/fed/cba/9876543210", "results.csv")
	manualPDF  = local("manual.pdf")
	license    = local("LICENSE")
	cleanCSV   = local("tables/clean.csv")
)

func dir(rel string) model.File {
	f := local(rel)
	f.IsDir = true
	return f
}

func local(rel string) model.File {
	name := filepath.Base(rel)
	return model.File{
		Path:        "/scan/" + rel,
		Name:        name,
		RelPath:     rel,
		DisplayName: name,
		Suffix:      filepath.Ext(name),
		IsArchive:   filepath.Ext(name) == ".zip",
	}
}

func ckan(path, name string) model.File {
	return model.File{Path: path, Name: name, RelPath: name, DisplayName: name, Suffix: filepath.Ext(name)}
}

func finding(src model.Source, check, content string, rules ...string) model.Message {
	return model.Message{Content: content, Source: src, Check: check, Rules: rules}
}

func checkNote(src model.Source, check string, what model.Subtype, c model.Cause) model.Message {
	m := model.NewNote(src, what, c)
	m.Check = check
	return m
}

// Build returns the fixture.
func Build() Fixture {
	pkg := &model.Entity{Kind: "package", Name: "pkg-one"}
	res := &model.Entity{Kind: "resource", Name: "results.csv"}
	msgs := []model.Message{
		finding(pkg, "MetadataField", `package "pkg-one", field "author": required, but not set`, "author-set"),
		finding(res, "MetadataField", `resource "results.csv", field "restricted_level": must be "public", got: private`, "resources-public"),
	}

	repo := model.Repository{}
	readmeA := model.NewMember(zipA, "readme.txt", 10)
	readmeB := model.NewMember(zipB, "readme.txt", 12)
	envB := model.NewMember(zipB, "config/.env", 40)
	secretA := model.NewMember(zipA, "secret.txt", 8)
	guideA := model.NewMember(zipA, "docs/guide.pdf", 100)

	msgs = append(msgs,
		finding(notesA, "IsFreeOfKeywords", "Found keyword 'password' in line 3", "keywords"),
		finding(notesA, "IsValidName", "File name 'notes.txt' does not follow the naming convention", "names"),
		finding(notesB, "IsFreeOfKeywords", "Found keyword 'secret' in line 7", "keywords"),
		finding(zipA, "IsValidName", "File name 'data.zip' is too generic", "names"),
		finding(zipB, "IsValidName", "File name 'data.zip' is too generic", "names"),
		finding(readmeA, "IsFreeOfKeywords", "Found keyword 'password' in line 1", "keywords"),
		finding(readmeB, "IsFreeOfKeywords", "Found keyword 'token' in line 2", "keywords", "keywords-strict"),
		finding(readmeTop, "IsFreeOfKeywords", "Found keyword 'todo' in line 5", "keywords"),
		finding(envB, "IsFreeOfSecrets", "Possible secret detected: generic-api-key (line 1)", "secrets"),
		finding(resultsOne, "IsFreeOfKeywords", "Found keyword 'confidential' in line 4", "keywords"),
		finding(resultsTwo, "IsFreeOfKeywords", "Found keyword 'internal' in line 9", "keywords"),
		finding(repoFile, "IsValidName", "File name 'repository' has no extension", "names"),
		finding(repo, "HasReadme", "No ReadMe file found in the package.", "readme"),

		checkNote(bigXLSX, "IsFreeOfKeywords", model.ContentScan, model.Cause{Reason: model.ReasonOOXMLUnparsable}),
		checkNote(bigXLSX, "IsFreeOfSecrets", model.SecretsScan, model.Cause{Reason: model.ReasonOOXMLUnparsable}),
		checkNote(resultsOne, "IsFreeOfSecrets", model.SecretsScan, model.Cause{Reason: model.ReasonSize, Limit: 1000}),
		checkNote(repo, "IsFreeOfSecrets", model.SecretsScan, model.Cause{Reason: model.ReasonScanTimeout, Limit: 90, Count: 1}),
		checkNote(secretA, "IsFreeOfKeywords", model.ContentScan, model.Cause{Reason: model.ReasonUnreadable, Level: model.CauseMember}),
		checkNote(notesB, "IsFreeOfKeywords", model.ContentScan, model.Cause{Reason: model.ReasonUnreadable, Transient: true, Err: errors.New("open /scan/b/notes.txt: permission denied")}),
		checkNote(repoFile, "IsFreeOfKeywords", model.ContentScan, model.Cause{Reason: model.ReasonBinary}),
		checkNote(zipA, "", model.NameChecks, model.Cause{Reason: model.ReasonZipDirectory, Limit: 64 << 20}),
		checkNote(guideA, "IsFreeOfKeywords", model.ContentScan, model.Cause{Reason: model.ReasonPDFTruncated, Limit: config.PDFPageText, Page: 4}),
	)

	return Fixture{
		Messages: msgs,
		Files: []model.File{
			dir("a"), notesA, zipA, dir("b"), notesB, zipB, repoFile, readmeTop,
			dir("tables"), bigXLSX, cleanCSV, manualPDF, license, resultsOne, resultsTwo,
		},
		PDFs: []model.File{manualPDF, guideA},
		Rules: map[string]model.RuleInfo{
			"author-set":       {Priority: model.PriorityMust, Message: "Name every author, the first one with an e-mail address."},
			"resources-public": {Priority: model.PriorityShould, Message: "Make every resource public before you publish."},
			"keywords":         {Priority: model.PriorityShould, Message: "Sensitive words were found. Remove or anonymise them before you publish."},
			"keywords-strict":  {Priority: model.PriorityMust, Message: "These words must never appear in a published file."},
			"names":            {Priority: model.PriorityRecommended, Message: "Use descriptive file names, e.g. 2024_lake_temperature.csv instead of data.csv."},
			"readme":           {Priority: model.PriorityMust, Message: "Every package needs a readme at the top level that explains its files."},
			"secrets":          {Priority: model.PriorityMust},
		},
	}
}
