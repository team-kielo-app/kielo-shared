package openapi

import (
	"fmt"
	"mime/multipart"
	"reflect"
	"strings"
)

const defaultBinaryContentType = "application/octet-stream"

func validateRequestBodies(method, path string, route Route) {
	kinds := 0
	if route.RequestBody != nil {
		kinds++
	}
	if route.MultipartBody != nil {
		kinds++
	}
	if len(route.BinaryRequest) > 0 {
		kinds++
	}
	if kinds > 1 {
		panic(fmt.Sprintf("openapi: %s %s: RequestBody, MultipartBody and BinaryRequest are mutually exclusive", method, path))
	}
	if route.MultipartBody != nil {
		t := reflect.TypeOf(route.MultipartBody)
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			panic(fmt.Sprintf("openapi: %s %s: MultipartBody must be a struct", method, path))
		}
	}
}

// requestBodyDoc renders the OpenAPI requestBody object, or nil when the
// route declares none. JSON bodies keep their original shape byte for byte.
func (r *Registry) requestBodyDoc(rt routeEntry) map[string]any {
	switch {
	case rt.requestBody != nil:
		return map[string]any{
			"required": true,
			"content": map[string]any{
				"application/json": map[string]any{
					"schema": map[string]any{"$ref": schemaRef(rt.requestBody, r)},
				},
			},
		}
	case rt.multipartBody != nil:
		return map[string]any{
			"required": true,
			"content": map[string]any{
				"multipart/form-data": map[string]any{
					"schema": multipartSchema(reflect.TypeOf(rt.multipartBody), r),
				},
			},
		}
	case len(rt.binaryRequest) > 0:
		content := map[string]any{}
		for _, ct := range rt.binaryRequest {
			if ct == "" {
				ct = defaultBinaryContentType
			}
			content[ct] = map[string]any{
				"schema": map[string]any{"type": "string", "format": "binary"},
			}
		}
		return map[string]any{"required": true, "content": content}
	}
	return nil
}

var fileHeaderType = reflect.TypeOf(multipart.FileHeader{})

func isFileFormType(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	return t == fileHeaderType
}

// multipartSchema builds the object schema of a multipart/form-data body from
// a struct with `form:"name[,required]"` tags. Fields typed
// *multipart.FileHeader (or []byte) become `type: string, format: binary`;
// a slice of file headers becomes an array of binary strings. Untagged and
// `form:"-"` fields are skipped.
func multipartSchema(t reflect.Type, r *Registry) map[string]any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	props := map[string]any{}
	var required []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get("form"), ",")
		if name == "" || name == "-" || !f.IsExported() {
			continue
		}
		props[name] = formFieldSchema(f.Type, r)
		if contains(strings.Split(opts, ","), "required") {
			required = append(required, name)
		}
	}
	out := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

func formFieldSchema(t reflect.Type, r *Registry) any {
	binary := map[string]any{"type": "string", "format": "binary"}
	switch {
	case isFileFormType(t):
		if t.Kind() == reflect.Slice {
			return map[string]any{"type": "array", "items": binary}
		}
		return binary
	case t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8:
		return binary
	}
	return fieldSchema(t, r)
}
