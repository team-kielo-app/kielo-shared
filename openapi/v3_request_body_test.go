package openapi

import (
	"encoding/json"
	"mime/multipart"
	"net/http"
	"reflect"
	"testing"
)

type uploadForm struct {
	WordID  string                  `form:"base_word_id,required"`
	Credit  bool                    `form:"credit"`
	Limit   int                     `form:"limit"`
	File    *multipart.FileHeader   `form:"file,required"`
	Extras  []*multipart.FileHeader `form:"extras"`
	Raw     []byte                  `form:"raw"`
	Skipped string                  `form:"-"`
	Plain   string
}

func requestBodyOf(t *testing.T, route Route) (map[string]any, bool) {
	t.Helper()
	reg := NewRegistry("test", "Test", "test")
	reg.Record(http.MethodPost, "/api/v3/upload", route)
	raw, err := reg.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	op := doc["paths"].(map[string]any)["/api/v3/upload"].(map[string]any)["post"].(map[string]any)
	body, ok := op["requestBody"].(map[string]any)
	return body, ok
}

func TestMultipartBodyDocumentsFormFields(t *testing.T) {
	body, ok := requestBodyOf(t, Route{MultipartBody: uploadForm{}})
	if !ok || body["required"] != true {
		t.Fatalf("requestBody missing or optional: %#v", body)
	}
	content := body["content"].(map[string]any)
	if len(content) != 1 {
		t.Fatalf("want only multipart/form-data, got %#v", content)
	}
	schema := content["multipart/form-data"].(map[string]any)["schema"].(map[string]any)
	want := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"base_word_id": map[string]any{"type": "string"},
			"credit":       map[string]any{"type": "boolean"},
			"limit":        map[string]any{"type": "integer"},
			"file":         map[string]any{"type": "string", "format": "binary"},
			"extras":       map[string]any{"type": "array", "items": map[string]any{"type": "string", "format": "binary"}},
			"raw":          map[string]any{"type": "string", "format": "binary"},
		},
		"required": []any{"base_word_id", "file"},
	}
	if !reflect.DeepEqual(schema, want) {
		got, _ := json.MarshalIndent(schema, "", " ")
		t.Fatalf("schema mismatch:\n%s", got)
	}
}

func TestBinaryRequestDocumentsEachContentType(t *testing.T) {
	body, ok := requestBodyOf(t, Route{BinaryRequest: []string{"image/png", "image/jpeg", ""}})
	if !ok || body["required"] != true {
		t.Fatalf("requestBody missing or optional: %#v", body)
	}
	content := body["content"].(map[string]any)
	for _, ct := range []string{"image/png", "image/jpeg", "application/octet-stream"} {
		schema := content[ct].(map[string]any)["schema"].(map[string]any)
		if schema["type"] != "string" || schema["format"] != "binary" {
			t.Fatalf("%s schema = %#v", ct, schema)
		}
	}
}

func TestJSONRequestBodyUnchanged(t *testing.T) {
	type req struct {
		Name string `json:"name"`
	}
	body, _ := requestBodyOf(t, Route{RequestBody: req{}})
	schema := body["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if schema["$ref"] != "#/components/schemas/req" {
		t.Fatalf("json body = %#v", body)
	}
}

func TestRequestBodyKindsAreExclusive(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected a panic when two body kinds are declared")
		}
	}()
	NewRegistry("test", "Test", "test").Record(http.MethodPost, "/x", Route{MultipartBody: uploadForm{}, BinaryRequest: []string{"image/png"}})
}

func TestMultipartBodyMustBeStruct(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected a panic for a non-struct multipart body")
		}
	}()
	NewRegistry("test", "Test", "test").Record(http.MethodPost, "/x", Route{MultipartBody: "nope"})
}
