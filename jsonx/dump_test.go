package jsonx_test

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// deepDump renders v including nil-ness of every slice, map and pointer, so a
// test can prove normalization left the input exactly as it was.
func deepDump(v reflect.Value) string {
	var sb strings.Builder
	dump(&sb, v)
	return sb.String()
}

func dump(sb *strings.Builder, v reflect.Value) {
	switch v.Kind() { //nolint:exhaustive // scalars fall to the default
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			sb.WriteString("<nil>")
			return
		}
		sb.WriteString("&")
		dump(sb, v.Elem())
	case reflect.Slice:
		if v.IsNil() {
			sb.WriteString("<nilslice>")
			return
		}
		sb.WriteString("[")
		for i := 0; i < v.Len(); i++ {
			dump(sb, v.Index(i))
			sb.WriteString(",")
		}
		sb.WriteString("]")
	case reflect.Array:
		sb.WriteString("[")
		for i := 0; i < v.Len(); i++ {
			dump(sb, v.Index(i))
			sb.WriteString(",")
		}
		sb.WriteString("]")
	case reflect.Map:
		if v.IsNil() {
			sb.WriteString("<nilmap>")
			return
		}
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
		sb.WriteString("{")
		for _, k := range keys {
			fmt.Fprintf(sb, "%v:", k)
			dump(sb, v.MapIndex(k))
			sb.WriteString(",")
		}
		sb.WriteString("}")
	case reflect.Struct:
		sb.WriteString("(")
		for i := 0; i < v.NumField(); i++ {
			dump(sb, v.Field(i))
			sb.WriteString(";")
		}
		sb.WriteString(")")
	default:
		if v.CanInterface() {
			fmt.Fprintf(sb, "%v", v.Interface())
		} else {
			fmt.Fprintf(sb, "%v", v)
		}
	}
}
