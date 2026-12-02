package sources

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestPackageShowDecodesLeniently pins that a field of an unexpected type never
// makes the document unusable: it reads as the metadata checks read it, a
// non-array list is empty, and a list element that is not an object is nil.
func TestPackageShowDecodesLeniently(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"success":true,"result":{"title":true,"private":false,"review_level":3.5,`+
			`"status":null,"embargo":{},"author":["a",5,"b"],`+
			`"resources":["x",{"name":7,"url_type":"upload","size":"12"},null]}}`)
	}))
	defer srv.Close()

	pkg, err := newClient(t, srv.URL, false).PackageShow(context.Background(), "pkg", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for field, tc := range map[string]struct{ got, want string }{
		"title":        {pkg.Title.Text(), "true"},
		"private":      {pkg.Private.Text(), "false"},
		"review_level": {pkg.ReviewLevel.Text(), "3.5"},
		"status":       {pkg.Status.Text(), ""},
		"embargo":      {pkg.Embargo.Text(), ""},
		"name":         {pkg.Name.Text(), ""},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", field, tc.got, tc.want)
		}
	}
	if !pkg.Status.empty() || !pkg.Name.empty() || pkg.Embargo.empty() {
		t.Errorf("Empty: null and absent are empty, an object is not")
	}
	if len(pkg.Author) != 2 || pkg.Author[0] != "a" || pkg.Author[1] != "b" {
		t.Errorf("author = %v, want [a b]", pkg.Author)
	}
	if len(pkg.Resources) != 3 || pkg.Resources[0] != nil || pkg.Resources[2] != nil || pkg.Resources[1] == nil {
		t.Fatalf("resources = %v, want [nil, resource, nil]", pkg.Resources)
	}
	res := pkg.Resources[1]
	if _, ok := res.Name.Str(); ok || res.Name.Text() != "7" {
		t.Errorf("name 7 must read as text %q but not as a string", res.Name.Text())
	}
	if _, ok := res.Size.number(); ok {
		t.Error("size \"12\" is not a number")
	}
}
