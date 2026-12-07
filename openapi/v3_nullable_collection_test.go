package openapi

import (
	"slices"
	"testing"
)

type nullableCollections struct {
	Plain     []string          `json:"plain"`
	PlainMap  map[string]string `json:"plain_map"`
	Nullable  []string          `json:"nullable" kielo:"nullable"`
	NullMap   map[string]string `json:"null_map" kielo:"nullable"`
	OptionalL []string          `json:"optional_l,omitempty" kielo:"nullable"`
	Opt       []string          `json:"opt,omitempty"`
}

func TestNullableTagMakesCollectionsNullableAndRequired(t *testing.T) {
	s := schemaOf(t, nullableCollections{})
	for _, name := range []string{"nullable", "null_map"} {
		if got := asJSON(prop(t, s, name)["type"]); got != `["array","null"]` && got != `["object","null"]` {
			t.Errorf("%s type = %s, want a nullable array or object", name, got)
		}
		if !slices.Contains(s["required"].([]string), name) {
			t.Errorf("%s must stay required: the server always writes the key", name)
		}
	}
	for _, name := range []string{"plain", "plain_map"} {
		if got := prop(t, s, name)["type"]; got != "array" && got != "object" {
			t.Errorf("%s type = %v, want a non-null array or object", name, got)
		}
		if !slices.Contains(s["required"].([]string), name) {
			t.Errorf("%s must be required", name)
		}
	}
	for _, name := range []string{"optional_l", "opt"} {
		if slices.Contains(s["required"].([]string), name) {
			t.Errorf("%s has omitempty and must not be required", name)
		}
	}
}
