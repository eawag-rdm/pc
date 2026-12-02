package checks

import (
	"testing"
)

// TestRegistryScopesCoverDispatch pins that every check names a scope, sets the runner that
// scope needs, and the keyword check owns both the file and the archive-member scope.
func TestRegistryScopesCoverDispatch(t *testing.T) {
	want := map[string][]Scope{
		"HasOnlyASCII":            {ScopeFile, ScopeArchiveFileList},
		"HasNoWhiteSpace":         {ScopeArchiveFileList},
		"IsValidName":             {ScopeFile, ScopeArchiveFileList},
		"HasFileNameSpecialChars": {ScopeFile, ScopeArchiveFileList},
		"IsFileNameTooLong":       {ScopeFile, ScopeArchiveFileList},
		"IsFreeOfKeywords":        {ScopeFile, ScopeArchiveMember},
		"HasReadme":               {ScopeRepository},
		"ReadMeContainsTOC":       {ScopeRepository},
		"IsFreeOfSecrets":         {ScopeRepository},
		"IsNotPublisherPDF":       {ScopeFile, ScopeArchiveFileList},
	}
	registry := NewRegistry()
	if registry.len() != len(want) {
		t.Fatalf("registry holds %d checks, want %d", registry.len(), len(want))
	}
	for name, scopes := range want {
		def, known := registry.lookup(name)
		if !known {
			t.Fatalf("check %q is not registered", name)
		}
		for scope := Scope(0); scope < numScopes; scope++ {
			expected := false
			for _, s := range scopes {
				expected = expected || s == scope
			}
			if def.Scopes.has(scope) != expected {
				t.Errorf("%s: scope %s = %v, want %v", name, scope, def.Scopes.has(scope), expected)
			}
		}
	}
	for _, def := range registry.checkDefs() {
		if def.Scopes == 0 {
			t.Errorf("%s: no scopes", def.Name)
		}
		fileScoped := def.Scopes.has(ScopeFile) || def.Scopes.has(ScopeArchiveFileList) || def.Scopes.has(ScopeArchiveMember)
		if fileScoped && (def.RunFile == nil || def.RunRepository != nil) {
			t.Errorf("%s: a file-scoped check must set RunFile and only that", def.Name)
		}
		if def.Scopes.has(ScopeRepository) && (def.RunRepository == nil || def.RunFile != nil) {
			t.Errorf("%s: a repository check must set RunRepository and only that", def.Name)
		}
		if (def.RunFile == nil) == (def.RunRepository == nil) {
			t.Errorf("%s: exactly one of RunFile / RunRepository must be set", def.Name)
		}
		if def.Bind == nil {
			t.Errorf("%s: no Bind", def.Name)
		}
	}
}
