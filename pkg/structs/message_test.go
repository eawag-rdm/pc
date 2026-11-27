package structs

import (
	"reflect"
	"testing"
)

func TestSkip(t *testing.T) {
	file := File{Name: "big.bin", Path: "/path/to/big.bin"}
	got := Skip(file, "too big")
	want := Message{Content: "too big", Source: file, Skipped: true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Skip = %+v, want %+v", got, want)
	}
}
