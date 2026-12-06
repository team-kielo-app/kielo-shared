package openapi

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/team-kielo-app/kielo-shared/envelope"
)

// wrapPolicy says what middleware.SingletonEnvelopeWrapper does to a 2xx JSON
// body encoded from a Go type.
type wrapPolicy int

const (
	// policyWrap: the body always becomes {"data": body}.
	policyWrap wrapPolicy = iota
	// policyBare: the body always passes through unchanged.
	policyBare
	// policyMixed: the body passes through when its optional canonical key is
	// emitted and is wrapped when that key is omitted.
	policyMixed
)

// wrapPolicyOf mirrors the runtime rule through envelope.HasCanonicalKey: an
// object passes through exactly when it has a canonical top-level key on the
// wire. A canonical field the encoder always emits (no omitempty/omitzero, not
// promoted through an embedded pointer) is present even when its value is null,
// because the wrapper only inspects key names, so the body is bare. A canonical
// field that can be omitted makes the outcome depend on the value. Arrays, maps
// (their keys are dynamic), primitives and types with a custom wire form are
// always wrapped. Interfaces are left alone because their wire shape is not
// known statically.
func wrapPolicyOf(t reflect.Type) wrapPolicy {
	switch t.Kind() {
	case reflect.Interface:
		return policyBare
	case reflect.Struct:
		if wireSchemaForNamedType(t) != nil {
			return policyWrap
		}
		return structWrapPolicy(t)
	default:
		return policyWrap
	}
}

func structWrapPolicy(t reflect.Type) wrapPolicy {
	policy := policyWrap
	for _, jf := range jsonFields(t) {
		if !envelope.IsCanonicalKey(jf.name) {
			continue
		}
		if !fieldMayBeOmitted(jf) {
			return policyBare
		}
		policy = policyMixed
	}
	return policy
}

func fieldMayBeOmitted(jf jsonField) bool {
	if jf.viaPointer || contains(jf.opts, "omitzero") {
		return true
	}
	if !contains(jf.opts, "omitempty") {
		return false
	}
	switch ft := jf.field.Type; ft.Kind() {
	case reflect.Struct:
		return false
	case reflect.Array:
		return ft.Len() == 0
	default:
		return true
	}
}

// envelopedResponseSchema is responseSchema for a route behind the singleton
// envelope wrapper. A body the wrapper always wraps is documented as the
// Singleton[T] schema, under the same component name pagination.Singleton[T]
// gets, so the two dedupe. A body it never wraps keeps its bare schema. A body
// that is wrapped only when its optional canonical key is omitted is documented
// as anyOf[Singleton[T], T], the same shape the engine's _classify emits.
func envelopedResponseSchema(v any, r *Registry) map[string]any {
	t := reflect.TypeOf(v)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	policy := wrapPolicyOf(t)
	if policy == policyBare {
		return responseSchema(v, r)
	}
	schema := map[string]any{
		"type":       "object",
		"properties": map[string]any{"data": fieldSchema(t, r)},
		"required":   []string{"data"},
	}
	name := "Singleton[" + wireTypeName(t) + "]"
	singleton := schema
	if !strings.Contains(name, "struct {") {
		if r.schemas == nil {
			r.schemas = map[string]any{}
		}
		if r.schemas[name] == nil {
			r.schemas[name] = schema
		}
		singleton = map[string]any{"$ref": "#/components/schemas/" + name}
	}
	if policy == policyMixed {
		return map[string]any{"anyOf": []any{singleton, responseSchema(v, r)}}
	}
	return singleton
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
