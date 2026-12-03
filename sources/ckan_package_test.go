package sources

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestPackageShowDecodesLeniently(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"success":true,"result":{"private":false,"usage_contact":null,"author":["a","b"]}}`)
	}))
	defer srv.Close()

	pkg, err := newClient(t, srv.URL, false).PackageShow(context.Background(), "pkg", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := pkg.Private.Text(); got != "false" {
		t.Errorf("private = %q, want \"false\"", got)
	}
	if got := pkg.UsageContact.Text(); got != "" || !pkg.UsageContact.empty() {
		t.Errorf("usage_contact null = %q, want empty", got)
	}
	if !slices.Equal(pkg.Author, Strings{"a", "b"}) {
		t.Errorf("author = %v, want [a b]", pkg.Author)
	}
}
