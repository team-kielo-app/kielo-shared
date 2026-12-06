package openapi

import (
	"fmt"
	"iter"
	"reflect"
	"strings"

	"github.com/team-kielo-app/kielo-shared/envelope"
)

// wrapperWraps reports whether middleware.SingletonEnvelopeWrapper rewrites a
// 2xx JSON body encoded from t into {"data": body}. It mirrors the runtime
// rule through envelope.HasCanonicalKey: only an object that has a canonical
// top-level key passes through. Arrays, maps (their keys are dynamic),
// primitives and types with a custom wire form are wrapped. Interfaces are
// left alone because their wire shape is not known statically.
func wrapperWraps(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Interface:
		return false
	case reflect.Struct:
		if wireSchemaForNamedType(t) != nil {
			return true
		}
		return !envelope.HasCanonicalKey(topLevelNames(t))
	default:
		return true
	}
}

func topLevelNames(t reflect.Type) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, jf := range jsonFields(t) {
			if !yield(jf.name) {
				return
			}
		}
	}
}

// envelopedResponseSchema is responseSchema for a route behind the singleton
// envelope wrapper: a body the wrapper would wrap is documented as the
// Singleton[T] schema, under the same component name pagination.Singleton[T]
// gets, so the two dedupe.
func envelopedResponseSchema(v any, r *Registry) map[string]any {
	t := reflect.TypeOf(v)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if !wrapperWraps(t) {
		return responseSchema(v, r)
	}
	schema := map[string]any{
		"type":       "object",
		"properties": map[string]any{"data": fieldSchema(t, r)},
		"required":   []string{"data"},
	}
	name := "Singleton[" + wireTypeName(t) + "]"
	if strings.Contains(name, "struct {") {
		return schema
	}
	if r.schemas == nil {
		r.schemas = map[string]any{}
	}
	if r.schemas[name] == nil {
		r.schemas[name] = schema
	}
	return map[string]any{"$ref": "#/components/schemas/" + name}
}

// wireTypeName spells t the way reflect.Type.Name spells a generic type
// argument, with fully qualified package paths.
func wireTypeName(t reflect.Type) string {
	switch t.Kind() {
	case reflect.Pointer:
		return "*" + wireTypeName(t.Elem())
	case reflect.Slice:
		return "[]" + wireTypeName(t.Elem())
	case reflect.Array:
		return fmt.Sprintf("[%d]%s", t.Len(), wireTypeName(t.Elem()))
	case reflect.Map:
		return "map[" + wireTypeName(t.Key()) + "]" + wireTypeName(t.Elem())
	}
	if t.Name() == "" {
		return t.String()
	}
	if t.PkgPath() == "" {
		return t.Name()
	}
	return t.PkgPath() + "." + t.Name()
}
