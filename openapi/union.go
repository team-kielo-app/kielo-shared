package openapi

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
)

// UnionVariant is one member of a registered union: the discriminator value a
// wire object carries and the zero value of the struct that describes it.
type UnionVariant struct {
	Value string
	Type  any
}

// Variant builds a UnionVariant for RegisterUnion.
func Variant(value string, zero any) UnionVariant {
	return UnionVariant{Value: value, Type: zero}
}

type unionDef struct {
	discriminator string
	values        []string
	types         []reflect.Type
}

var (
	unionMu       sync.RWMutex
	unionRegistry = map[reflect.Type]unionDef{}
)

// RegisterUnion declares a discriminated union over a named interface type T,
// so every field, slice element or map value of type T renders as a
// component schema
//
//	{oneOf: [{$ref: Variant}, ...],
//	 discriminator: {propertyName: <discriminator>, mapping: {<value>: <ref>}}}
//
// (OpenAPI 3.1). Call it from an init or main of the package that owns T.
//
// Each variant must be a struct type (a pointer is unwrapped) that implements
// T and declares the discriminator as a JSON string field whose `enum` tag is
// exactly the variant's value (`json:"exercise_type" enum:"flashcard"`), so
// the variant schema carries a single-value enum and generators narrow on it
// (a TypeScript literal, a pydantic Literal). Anything else panics, as does
// a duplicate value or registering T twice with a different definition.
func RegisterUnion[T any](discriminator string, variants ...UnionVariant) {
	it := reflect.TypeOf((*T)(nil)).Elem()
	if it.Kind() != reflect.Interface || it.Name() == "" {
		panic("openapi: RegisterUnion needs a named interface type, not " + it.String())
	}
	if discriminator == "" || len(variants) < 2 {
		panic("openapi: RegisterUnion " + it.String() + " needs a discriminator and at least two variants")
	}
	def := unionDef{discriminator: discriminator}
	seen := map[string]bool{}
	seenType := map[reflect.Type]bool{}
	for _, v := range variants {
		vt := unionVariantType(it, v)
		if seen[v.Value] || seenType[vt] {
			panic(fmt.Sprintf("openapi: RegisterUnion %s repeats variant %q (%s)", it, v.Value, vt))
		}
		checkDiscriminator(it, vt, discriminator, v.Value)
		seen[v.Value] = true
		seenType[vt] = true
		def.values = append(def.values, v.Value)
		def.types = append(def.types, vt)
	}
	unionMu.Lock()
	defer unionMu.Unlock()
	if prev, ok := unionRegistry[it]; ok && !reflect.DeepEqual(prev, def) {
		panic("openapi: RegisterUnion called twice for " + it.String() + " with different variants")
	}
	unionRegistry[it] = def
}

func unionVariantType(it reflect.Type, v UnionVariant) reflect.Type {
	vt := reflect.TypeOf(v.Type)
	for vt != nil && vt.Kind() == reflect.Pointer {
		vt = vt.Elem()
	}
	if vt == nil || vt.Kind() != reflect.Struct || vt.Name() == "" {
		panic(fmt.Sprintf("openapi: RegisterUnion %s variant %q must be a named struct", it, v.Value))
	}
	if !vt.Implements(it) && !reflect.PointerTo(vt).Implements(it) {
		panic(fmt.Sprintf("openapi: RegisterUnion %s variant %s does not implement it", it, vt))
	}
	return vt
}

func checkDiscriminator(it, vt reflect.Type, property, value string) {
	for _, jf := range jsonFields(vt) {
		if jf.name != property {
			continue
		}
		ft := jf.field.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		tag := strings.TrimSpace(jf.field.Tag.Get("enum"))
		if ft.Kind() != reflect.String || tag != value || jf.viaPointer || contains(jf.opts, "omitempty") {
			panic(fmt.Sprintf("openapi: RegisterUnion %s: %s.%s must be a required string with enum:%q", it, vt, property, value))
		}
		return
	}
	panic(fmt.Sprintf("openapi: RegisterUnion %s: variant %s has no %q field", it, vt, property))
}

func registeredUnion(t reflect.Type) (unionDef, bool) {
	unionMu.RLock()
	defer unionMu.RUnlock()
	def, ok := unionRegistry[t]
	return def, ok
}

// unionSchema renders a registered union's component schema, registering each
// variant's struct schema along the way.
func unionSchema(def unionDef, r *Registry) map[string]any {
	branches := make([]any, 0, len(def.types))
	mapping := make(map[string]any, len(def.types))
	for i, vt := range def.types {
		ref := "#/components/schemas/" + r.refFor(vt)
		branches = append(branches, map[string]any{"$ref": ref})
		mapping[def.values[i]] = ref
	}
	return map[string]any{
		"oneOf": branches,
		"discriminator": map[string]any{
			"propertyName": def.discriminator,
			"mapping":      mapping,
		},
	}
}
