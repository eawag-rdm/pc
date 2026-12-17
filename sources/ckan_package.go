package sources

import (
	"encoding/json"
	"strconv"
)

// Package is a package_show result: the fields pc reads itself, and every
// top-level field for the metadata rules. Every field is decoded leniently, so
// an unexpected type in one field never makes the whole document unusable.
type Package struct {
	Name             Value
	Title            Value
	MetadataModified Value
	Resources        List[Resource]
	Fields           Fields // every top-level field but resources
}

func (p *Package) UnmarshalJSON(b []byte) error {
	p.Fields = Fields{}
	err := decodeFields(b, func(key string) json.Unmarshaler {
		if key == "resources" {
			return &p.Resources
		}
		return field{p.Fields, key}
	})
	p.Name, p.Title, p.MetadataModified = p.Fields["name"], p.Fields["title"], p.Fields["metadata_modified"]
	return err
}

// Resource is one entry of a package's resources.
type Resource struct {
	ID      Value
	Name    Value
	URL     Value
	URLType Value
	Size    Value
	Fields  Fields // every top-level field
}

func (r *Resource) UnmarshalJSON(b []byte) error {
	r.Fields = Fields{}
	err := decodeFields(b, func(key string) json.Unmarshaler { return field{r.Fields, key} })
	f := r.Fields
	r.ID, r.Name, r.URL, r.URLType, r.Size = f["id"], f["name"], f["url"], f["url_type"], f["size"]
	return err
}

// Fields holds the top-level fields of a package or a resource by name, as
// CKAN sent them.
type Fields map[string]Value

// field is where decodeFields puts one key of a Fields.
type field struct {
	fields Fields
	key    string
}

func (f field) UnmarshalJSON(b []byte) error {
	var v Value
	if err := v.UnmarshalJSON(b); err != nil {
		return err
	}
	f.fields[f.key] = v
	return nil
}

// decodeFields decodes the JSON object b by exact key, the way a lookup in a
// decoded map reads it: field names the destination for a key, nil ignores the
// key, and of two equal keys the last wins.
func decodeFields(b []byte, field func(key string) json.Unmarshaler) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	for key, value := range raw {
		if dst := field(key); dst != nil {
			if err := dst.UnmarshalJSON(value); err != nil {
				return err
			}
		}
	}
	return nil
}

// kind is the JSON type a Value arrived as.
type kind uint8

const (
	kindAbsent kind = iota
	kindNull
	kindString
	kindBool
	kindNumber
	kindList  // array: its string elements are kept
	kindOther // object
)

// Value is one JSON field of a CKAN response, whatever its type.
type Value struct {
	kind kind
	str  string // the string, or "true"/"false"
	num  float64
	list []string // an array's string elements
}

func (v *Value) UnmarshalJSON(b []byte) error {
	var x any
	if err := json.Unmarshal(b, &x); err != nil {
		return err
	}
	*v = Value{kind: kindOther}
	switch t := x.(type) {
	case nil:
		v.kind = kindNull
	case string:
		v.kind, v.str = kindString, t
	case bool:
		v.kind, v.str = kindBool, strconv.FormatBool(t)
	case float64:
		v.kind, v.num = kindNumber, t
	case []any:
		v.kind = kindList
		for _, item := range t {
			if text, ok := item.(string); ok {
				v.list = append(v.list, text)
			}
		}
	}
	return nil
}

// Str returns the value and true when CKAN sent a string.
func (v Value) Str() (string, bool) {
	return v.str, v.kind == kindString
}

// number returns the value and true when CKAN sent a number.
func (v Value) number() (float64, bool) {
	return v.num, v.kind == kindNumber
}

// Text returns the value as text: a string as sent, a bool or number in its
// JSON spelling, and "" for anything else (absent, null, object, array).
func (v Value) Text() string {
	if v.kind == kindNumber {
		return strconv.FormatFloat(v.num, 'f', -1, 64)
	}
	return v.str
}

// Texts returns the value as a list of texts: an array its strings, anything
// else its Text.
func (v Value) Texts() []string {
	if v.kind == kindList {
		return v.list
	}
	return []string{v.Text()}
}

// empty reports whether the field is absent, null or the empty string.
func (v Value) empty() bool {
	return v.kind == kindAbsent || v.kind == kindNull || (v.kind == kindString && v.str == "")
}

// List is a JSON array of objects: an element that is not an object is nil,
// and anything but an array is an empty list.
type List[T any] []*T

func (l *List[T]) UnmarshalJSON(b []byte) error {
	var raw []json.RawMessage
	if json.Unmarshal(b, &raw) != nil {
		*l = nil
		return nil
	}
	out := make(List[T], len(raw))
	for i, item := range raw {
		if len(item) == 0 || item[0] != '{' {
			continue
		}
		out[i] = new(T)
		if err := json.Unmarshal(item, out[i]); err != nil {
			return err
		}
	}
	*l = out
	return nil
}
