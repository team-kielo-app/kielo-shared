package openapi

import (
	"encoding"
	"encoding/json"
	"reflect"
)

var (
	jsonMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
)

// hasCustomEncoding reports whether encoding/json hands t to its own encoder,
// so the struct fields say nothing about which keys are on the wire.
func hasCustomEncoding(t reflect.Type) bool {
	pt := reflect.PointerTo(t)
	return pt.Implements(jsonMarshalerType) || pt.Implements(textMarshalerType)
}

// responseReachable returns every struct type a route's success, accepted or
// error body can put on the wire: the bodies themselves and everything their
// JSON fields reference (slices, arrays, maps, pointers, embedded structs and
// registered union variants). A schema for such a type describes bytes the
// server encodes, so a field it always emits is required.
func (r *Registry) responseReachable() map[reflect.Type]bool {
	seen := map[reflect.Type]bool{}
	for _, rt := range r.routes {
		for _, body := range []any{rt.responseBody, rt.acceptedBody} {
			if body != nil {
				walkWireTypes(reflect.TypeOf(body), seen)
			}
		}
		for _, body := range rt.errorBodies {
			if body != nil {
				walkWireTypes(reflect.TypeOf(body), seen)
			}
		}
	}
	return seen
}

func walkWireTypes(t reflect.Type, seen map[reflect.Type]bool) {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array:
		walkWireTypes(t.Elem(), seen)
	case reflect.Map:
		walkWireTypes(t.Elem(), seen)
	case reflect.Interface:
		if def, ok := registeredUnion(t); ok && !seen[t] {
			seen[t] = true
			for _, vt := range def.types {
				walkWireTypes(vt, seen)
			}
		}
	case reflect.Struct:
		if seen[t] || wireSchemaForNamedType(t) != nil || hasCustomEncoding(t) {
			return
		}
		seen[t] = true
		for _, jf := range jsonFields(t) {
			walkWireTypes(jf.field.Type, seen)
		}
	}
}
