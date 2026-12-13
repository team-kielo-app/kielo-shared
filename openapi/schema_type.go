package openapi

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
)

var (
	schemaTypeMu       sync.RWMutex
	schemaTypeRegistry = map[string]reflect.Type{}
)

// RegisterSchemaType makes the struct type of zero nameable from a field tag,
// `kielo:"as=<TypeName>"`, which replaces that field's schema with a $ref to the
// type. It is for a field whose Go type must stay opaque at runtime (json.RawMessage,
// map[string]any) while the spec describes what it carries; nothing is decoded
// into the named type. Call it from an init or main of the package that owns it.
func RegisterSchemaType(zero any) {
	t := reflect.TypeOf(zero)
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() != reflect.Struct || t.Name() == "" {
		panic(fmt.Sprintf("openapi: RegisterSchemaType needs a named struct, not %T", zero))
	}
	schemaTypeMu.Lock()
	defer schemaTypeMu.Unlock()
	if prev, ok := schemaTypeRegistry[t.Name()]; ok && prev != t {
		panic("openapi: RegisterSchemaType " + t.Name() + " is already registered for " + prev.String())
	}
	schemaTypeRegistry[t.Name()] = t
}

func kieloAsDirective(tag string) (string, bool) {
	for _, p := range strings.Split(tag, ",") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(p), "as="); ok && name != "" {
			return name, true
		}
	}
	return "", false
}

func schemaTypeFor(name string) (reflect.Type, bool) {
	schemaTypeMu.RLock()
	defer schemaTypeMu.RUnlock()
	t, ok := schemaTypeRegistry[name]
	return t, ok
}
