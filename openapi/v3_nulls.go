package openapi

import (
	"encoding/json"
	"reflect"
	"sort"

	"github.com/team-kielo-app/kielo-shared/jsonx"
)

// NullOnWire is a response field that encodes as null although its schema
// does not admit null.
type NullOnWire struct {
	// Type is the Go type that owns the field, as reflect prints it (pkg.Name).
	Type string
	// Path is the JSON path of the field below Type (dotted through inline
	// anonymous structs).
	Path string
}

// NullsOnWire encodes the zero value of every struct type a response can put on
// the wire through jsonx, the serializer services install, and reports each
// field that comes out as null while its generated schema says non-null. A
// field is allowed to be null when it is a pointer without omitempty/omitzero,
// carries kielo:"nullable", or is free-form (any). Nil slices and maps never
// show up here: jsonx writes them as [] and {} unless the field is declared
// nullable. What does show up is what jsonx cannot fix: nil []byte and
// json.RawMessage fields and fields whose own marshaler writes null.
func (r *Registry) NullsOnWire() []NullOnWire {
	scratch := NewRegistry("nulls", "nulls", "0")
	var out []NullOnWire
	for t := range r.responseReachable() {
		if t.Kind() != reflect.Struct || t.Name() == "" {
			continue
		}
		raw, err := jsonx.Marshal(reflect.New(t).Elem().Interface())
		if err != nil {
			continue
		}
		var obj map[string]any
		if json.Unmarshal(raw, &obj) != nil {
			continue
		}
		for _, p := range nullPaths(t, obj, "", scratch) {
			out = append(out, NullOnWire{Type: t.String(), Path: p})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Path < out[j].Path
	})
	return out
}

func nullPaths(t reflect.Type, obj map[string]any, prefix string, scratch *Registry) []string {
	var paths []string
	for _, jf := range jsonFields(t) {
		val, present := obj[jf.name]
		if !present {
			continue
		}
		ft := jf.field.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if val == nil {
			if !fieldAdmitsNull(jf, scratch) {
				paths = append(paths, prefix+jf.name)
			}
			continue
		}
		if sub, ok := val.(map[string]any); ok && ft.Kind() == reflect.Struct && ft.Name() == "" && !hasCustomEncoding(ft) {
			paths = append(paths, nullPaths(ft, sub, prefix+jf.name+".", scratch)...)
		}
	}
	return paths
}

func fieldAdmitsNull(jf jsonField, scratch *Registry) bool {
	schema, _ := applyNullability(fieldSchema(jf.field.Type, scratch), jf, true)
	return schemaAdmitsNull(schema)
}

func schemaAdmitsNull(schema any) bool {
	m, ok := schema.(map[string]any)
	if !ok {
		return false
	}
	switch typ := m["type"].(type) {
	case string:
		return typ == "null"
	case []any:
		for _, v := range typ {
			if v == "null" {
				return true
			}
		}
		return false
	}
	if branches, ok := m["anyOf"].([]any); ok {
		for _, b := range branches {
			if schemaAdmitsNull(b) {
				return true
			}
		}
		return false
	}
	_, isRef := m["$ref"]
	return !isRef
}
