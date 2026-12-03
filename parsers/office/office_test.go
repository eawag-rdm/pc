package office

import (
	"bytes"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
)

func TestOOXMLGateSumLimit(t *testing.T) {
	// Three 600-byte parts; a docx counts only the two its reader decompresses.
	data := testkit.Zip(t, testkit.Member{"word/document.xml", strings.Repeat("a", 600)},
		testkit.Member{"word/header1.xml", strings.Repeat("a", 600)}, testkit.Member{"word/media/a.xml", strings.Repeat("a", 600)})
	r := bytes.NewReader(data)
	for kind, sum := range map[string]int64{"xlsx": 1800, "docx": 1200} {
		_, declared, err := Open(r, int64(len(data)), kind, Limits{MaxDeclared: sum})
		assert.NoError(t, err, "%s at the limit", kind)
		assert.Equal(t, sum, declared, kind)
		_, _, err = Open(r, int64(len(data)), kind, Limits{MaxDeclared: sum - 1})
		assert.ErrorIs(t, err, ErrDeclaredSize, "%s one byte under the sum", kind)
	}
}
