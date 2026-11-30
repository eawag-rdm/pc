package sources

import (
	"encoding/json"
	"strconv"
)

// Package is the part of a package_show result pc reads: what the files and
// the Eawag metadata checks need. Every field is decoded leniently, so an
// unexpected type in one field never makes the whole document unusable.
type Package struct {
	Name             Value
	Title            Value
	MetadataModified Value
	Author           Strings
	Private          Value
	Status           Value
	ReviewLevel      Value
	ReviewedBy       Value
	UsageContact     Value
	Embargo          Value
	Resources        List[Resource]
}

func (p *Package) UnmarshalJSON(b []byte) error {
	return decodeFields(b, func(key string) json.Unmarshaler {
		switch key {
		case "name":
			return &p.Name
		case "title":
			return &p.Title
		case "metadata_modified":
			return &p.MetadataModified
		case "author":
			return &p.Author
		case "private":
			return &p.Private
		case "status":
			return &p.Status
		case "review_level":
			return &p.ReviewLevel
		case "reviewed_by":
			return &p.ReviewedBy
		case "usage_contact":
			return &p.UsageContact
		case "embargo":
			return &p.Embargo
		case "resources":
			return &p.Resources
		}
		return nil
	})
}

// Resource is one entry of a package's resources.
type Resource struct {
	ID              Value
	Name            Value
	URL             Value
	URLType         Value
	Size            Value
	RestrictedLevel Value
}

func (r *Resource) UnmarshalJSON(b []byte) error {
	return decodeFields(b, func(key string) json.Unmarshaler {
		switch key {
		case "id":
			return &r.ID
		case "name":
			return &r.Name
		case "url":
			return &r.URL
		case "url_type":
			return &r.URLType
		case "size":
			return &r.Size
		case "restricted_level":
			return &r.RestrictedLevel
		}
		return nil
	})
}

// decodeFields decodes the JSON object b by exact key, the way a lookup in a
// decoded map reads it: field names the destination for a key, nil ignores
// the key, and of two equal keys the last wins. Struct decoding would not do:
// encoding/json also matches a key that differs only in case, which would let
// a package extra like "URL" or "Name" override the field pc reads.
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
	kindOther // object or array
)

// Value is one JSON field of a CKAN response, whatever its type.
type Value struct {
	kind kind
	str  string // the string, or "true"/"false"
	num  float64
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

// empty reports whether the field is absent, null or the empty string.
func (v Value) empty() bool {
	return v.kind == kindAbsent || v.kind == kindNull || (v.kind == kindString && v.str == "")
}

// Strings is a JSON array of strings: other elements are dropped, and anything
// but an array is no strings at all.
type Strings []string

func (s *Strings) UnmarshalJSON(b []byte) error {
	var raw []json.RawMessage
	if json.Unmarshal(b, &raw) != nil || raw == nil {
		*s = nil
		return nil
	}
	out := make(Strings, 0, len(raw))
	for _, item := range raw {
		var x any
		if err := json.Unmarshal(item, &x); err != nil {
			return err
		}
		if str, ok := x.(string); ok {
			out = append(out, str)
		}
	}
	*s = out
	return nil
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
