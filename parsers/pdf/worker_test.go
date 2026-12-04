package pdf

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPDFErrFromWire(t *testing.T) {
	err := pdfErrFromWire(pdfErrRuntime, "wasm init failed")
	assert.ErrorIs(t, err, ErrRuntime)
	assert.EqualError(t, err, "pdf engine unavailable: wasm init failed")
}
