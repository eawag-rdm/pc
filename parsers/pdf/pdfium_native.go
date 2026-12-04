//go:build pdfium_native

// Built with the pdfium_native tag, the PDF helpers run native pdfium through
// cgo instead of WebAssembly: faster and smaller, but the build needs a C
// compiler and the pdfium library, and the binary needs libpdfium.so to run.

package pdf

import (
	pdfium "github.com/klippa-app/go-pdfium"
	"github.com/klippa-app/go-pdfium/single_threaded"
)

func initPDFWorkerRuntime() (pdfium.Pool, string, error) {
	return single_threaded.Init(single_threaded.Config{}), "", nil
}
