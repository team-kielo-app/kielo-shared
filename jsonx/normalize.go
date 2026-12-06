package jsonx

import (
	"encoding"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"unsafe"
)

var (
	jsonMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
)

// Normalize returns v with nil slices and maps replaced by empty ones under the
// package rules. v is never mutated; the result shares unchanged parts with it.
func Normalize(v any) any {
	nv, _ := normalize(v)
	return nv
}

// NonNil returns v, or an empty slice or map when v is a nil slice or map (also
// when v is an interface holding one). Byte slices are left alone.
func NonNil[T any](v T) T {
	rv := reflect.ValueOf(&v).Elem()
	switch rv.Kind() { //nolint:exhaustive // only collections and interfaces matter
	case reflect.Slice, reflect.Map, reflect.Interface:
		if out, changed := norm(rv, false); changed {
			rv.Set(out)
		}
	}
	return v
}

func normalize(v any) (any, bool) {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() {
		return v, false
	}
	out, changed := norm(rv, false)
	if !changed {
		return v, false
	}
	return out.Interface(), true
}

// norm returns v with nil collections made empty, and whether anything changed.
// keepNil keeps a nil slice or map at v itself (not below it) as nil.
func norm(v reflect.Value, keepNil bool) (reflect.Value, bool) {
	if !needsWalk(v.Type()) {
		return v, false
	}
	switch v.Kind() { //nolint:exhaustive // other kinds hold no collections
	case reflect.Interface:
		if v.IsNil() {
			return v, false
		}
		return norm(v.Elem(), false)
	case reflect.Pointer:
		if v.IsNil() {
			return v, false
		}
		out, changed := norm(v.Elem(), true)
		if !changed {
			return v, false
		}
		p := reflect.New(v.Type().Elem())
		p.Elem().Set(out)
		return p, true
	case reflect.Slice:
		return normSlice(v, keepNil)
	case reflect.Array:
		return normArray(v)
	case reflect.Map:
		return normMap(v, keepNil)
	case reflect.Struct:
		return normStruct(v)
	}
	return v, false
}

func normSlice(v reflect.Value, keepNil bool) (reflect.Value, bool) {
	t := v.Type()
	if v.IsNil() {
		if keepNil {
			return v, false
		}
		return reflect.MakeSlice(t, 0, 0), true
	}
	if !needsWalk(t.Elem()) {
		return v, false
	}
	var ns reflect.Value
	for i := 0; i < v.Len(); i++ {
		out, changed := norm(v.Index(i), false)
		if !changed {
			continue
		}
		if !ns.IsValid() {
			ns = reflect.MakeSlice(t, v.Len(), v.Len())
			reflect.Copy(ns, v)
		}
		ns.Index(i).Set(out)
	}
	return ns, ns.IsValid()
}

func normArray(v reflect.Value) (reflect.Value, bool) {
	var na reflect.Value
	for i := 0; i < v.Len(); i++ {
		out, changed := norm(v.Index(i), false)
		if !changed {
			continue
		}
		if !na.IsValid() {
			na = reflect.New(v.Type()).Elem()
			na.Set(v)
		}
		na.Index(i).Set(out)
	}
	return na, na.IsValid()
}

func normMap(v reflect.Value, keepNil bool) (reflect.Value, bool) {
	t := v.Type()
	if v.IsNil() {
		if keepNil {
			return v, false
		}
		return reflect.MakeMap(t), true
	}
	if !needsWalk(t.Elem()) {
		return v, false
	}
	var keys, vals []reflect.Value
	it := v.MapRange()
	for it.Next() {
		if out, changed := norm(it.Value(), false); changed {
			keys = append(keys, it.Key())
			vals = append(vals, out)
		}
	}
	if len(keys) == 0 {
		return v, false
	}
	nm := reflect.MakeMapWithSize(t, v.Len())
	it = v.MapRange()
	for it.Next() {
		nm.SetMapIndex(it.Key(), it.Value())
	}
	for i, k := range keys {
		nm.SetMapIndex(k, vals[i])
	}
	return nm, true
}

type fieldPlan struct {
	index   int
	keepNil bool
	hidden  bool
}

func normStruct(v reflect.Value) (reflect.Value, bool) {
	t := v.Type()
	var nv reflect.Value
	for _, f := range plansFor(t) {
		if f.hidden {
			if !nv.IsValid() {
				nv = reflect.New(t).Elem()
				nv.Set(v)
			}
			hf := nv.Field(f.index)
			hf = reflect.NewAt(hf.Type(), unsafe.Pointer(hf.UnsafeAddr())).Elem() //nolint:gosec // our own copy, only to reach an unexported embed
			if out, changed := norm(hf, false); changed {
				hf.Set(out)
			}
			continue
		}
		out, changed := norm(v.Field(f.index), f.keepNil)
		if !changed {
			continue
		}
		if !nv.IsValid() {
			nv = reflect.New(t).Elem()
			nv.Set(v)
		}
		nv.Field(f.index).Set(out)
	}
	if !nv.IsValid() {
		return v, false
	}
	return nv, true
}

var planCache sync.Map

func plansFor(t reflect.Type) []fieldPlan {
	if p, ok := planCache.Load(t); ok {
		return p.([]fieldPlan) //nolint:forcetypeassert // only []fieldPlan is stored
	}
	var plans []fieldPlan
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		tag := sf.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		embeddedStruct := sf.Anonymous && name == "" && isStructOrPtr(sf.Type)
		if !sf.IsExported() && !embeddedStruct {
			continue
		}
		if !needsWalk(sf.Type) {
			continue
		}
		plans = append(plans, fieldPlan{
			index:   i,
			hidden:  !sf.IsExported(),
			keepNil: hasOption(opts, "omitempty") || hasOption(opts, "omitzero") || nullableTag(sf.Tag.Get("kielo")),
		})
	}
	planCache.Store(t, plans)
	return plans
}

func isStructOrPtr(t reflect.Type) bool {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.Kind() == reflect.Struct
}

func hasOption(opts, want string) bool {
	for _, o := range strings.Split(opts, ",") {
		if o == want {
			return true
		}
	}
	return false
}

func nullableTag(tag string) bool {
	for _, p := range strings.Split(tag, ",") {
		if strings.TrimSpace(p) == "nullable" {
			return true
		}
	}
	return false
}

var walkCache sync.Map

// needsWalk reports whether a value of type t can hold a nil collection that
// the encoder would write. Opaque types (own marshaler) never do.
func needsWalk(t reflect.Type) bool {
	if w, ok := walkCache.Load(t); ok {
		return w.(bool) //nolint:forcetypeassert // only bool is stored
	}
	w := reaches(t, map[reflect.Type]bool{})
	walkCache.Store(t, w)
	return w
}

func reaches(t reflect.Type, seen map[reflect.Type]bool) bool {
	if seen[t] {
		return false
	}
	seen[t] = true
	if t.Kind() != reflect.Interface && opaque(t) {
		return false
	}
	switch t.Kind() { //nolint:exhaustive // scalars hold no collections
	case reflect.Interface, reflect.Map:
		return true
	case reflect.Slice:
		return t.Elem().Kind() != reflect.Uint8 || opaque(t.Elem())
	case reflect.Pointer, reflect.Array:
		return reaches(t.Elem(), seen)
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			sf := t.Field(i)
			if sf.Tag.Get("json") == "-" || (!sf.IsExported() && !(sf.Anonymous && isStructOrPtr(sf.Type))) {
				continue
			}
			if reaches(sf.Type, seen) {
				return true
			}
		}
	}
	return false
}

func opaque(t reflect.Type) bool {
	pt := reflect.PointerTo(t)
	return t.Implements(jsonMarshalerType) || pt.Implements(jsonMarshalerType) ||
		t.Implements(textMarshalerType) || pt.Implements(textMarshalerType)
}
