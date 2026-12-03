package checks

import (
	"testing"
)

func TestCheckScopes(t *testing.T) {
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
}
