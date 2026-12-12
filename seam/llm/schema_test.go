package llm

import (
	"reflect"
	"strings"
	"testing"
)

func TestNormalizeSchemaDoesNotMutateTheCallersSchema(t *testing.T) {
	schema := map[string]any{
		"type": "OBJECT",
		"properties": map[string]any{
			"n":    map[string]any{"type": "INTEGER", "minimum": 1, "nullable": true},
			"tags": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1},
			"sub":  map[string]any{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "string"}}},
		},
		"required": []string{"n"},
	}
	before := map[string]any{}
	for k, v := range schema {
		before[k] = v
	}
	out := normalizeSchema(schema, false)
	props := out["properties"].(map[string]any)
	if out["type"] != "object" || out["additionalProperties"] != false {
		t.Fatalf("root: %v", out)
	}
	n := props["n"].(map[string]any)
	if n["type"] != "integer" || n["minimum"] != nil || n["nullable"] != nil {
		t.Fatalf("n: %v", n)
	}
	if props["sub"].(map[string]any)["additionalProperties"] != false {
		t.Fatal("nested objects need additionalProperties:false")
	}
	if !reflect.DeepEqual(schema["required"], before["required"]) || schema["type"] != "OBJECT" {
		t.Fatal("input schema changed")
	}
	strict := normalizeSchema(schema, true)
	if len(strict["required"].([]any)) != 3 {
		t.Fatalf("strict required: %v", strict["required"])
	}
}

func TestValidateJSON(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"title": map[string]any{"type": "string", "minLength": 2},
			"level": map[string]any{"type": "string", "enum": []any{"A1", "A2"}},
			"score": map[string]any{"type": "integer", "minimum": 0, "maximum": 10},
			"tags":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1},
			"note":  map[string]any{"type": "string", "nullable": true},
		},
		"required": []string{"title"},
	}
	cases := map[string]string{
		`{"title":"ok","level":"A1","score":3,"tags":["a"],"note":null}`: "",
		"```json\n{\"title\":\"ok\"}\n```":                               "",
		`{"level":"A1"}`:                                                 "missing required",
		`{"title":"x"}`:                                                  "at least 2",
		`{"title":"ok","level":"C2"}`:                                    "allowed values",
		`{"title":"ok","score":11}`:                                      "above the maximum",
		`{"title":"ok","score":1.5}`:                                     "want integer",
		`{"title":"ok","tags":[]}`:                                       "at least 1",
		`{"title":"ok","tags":[1]}`:                                      "want string",
		`{"title":"ok"} trailing`:                                        "trailing",
		`not json`:                                                       "not valid JSON",
		`{"title":null}`:                                                 "got null",
	}
	for raw, want := range cases {
		_, err := checkSchemaReply(raw, schema)
		switch {
		case want == "" && err != nil:
			t.Errorf("%s: unexpected %v", raw, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%s: want %q, got %v", raw, want, err)
		}
	}
}

func TestValidateAnyOfAndArrayRoot(t *testing.T) {
	schema := map[string]any{"type": "array", "items": map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "integer"}}}}
	if _, err := checkSchemaReply(`["a",2]`, schema); err != nil {
		t.Fatal(err)
	}
	if _, err := checkSchemaReply(`["a",true]`, schema); err == nil {
		t.Fatal("boolean matches neither alternative")
	}
}
