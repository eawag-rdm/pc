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
		io.WriteString(w, `{"success":true,"result":{"private":false,"usage_contact":null,"author":["a",1,"b"],"size":12.5}}`)
	}))
	defer srv.Close()

	pkg, err := newClient(t, srv.URL, false).PackageShow(context.Background(), "pkg", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for key, want := range map[string][]string{"private": {"false"}, "usage_contact": {""}, "author": {"a", "b"}, "size": {"12.5"}} {
		if got := pkg.Fields[key].Texts(); !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
}
