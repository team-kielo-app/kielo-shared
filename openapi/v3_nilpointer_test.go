package openapi

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"
)

type nilPtrInner struct {
	ID string `json:"id"`
}

type nilPtrEmbedBase struct {
	Promoted *string `json:"promoted"`
	Plain    string  `json:"plain_promoted"`
}

type nilPtrPtrEmbed struct {
	Via *string `json:"via"`
}

type nilPtrBody struct {
	nilPtrEmbedBase
	*nilPtrPtrEmbed
	Str    *string      `json:"str"`
	Num    *int         `json:"num"`
	When   *time.Time   `json:"when"`
	Ref    *nilPtrInner `json:"ref"`
	List   *[]string    `json:"list"`
	Tagged *string      `json:"tagged" kielo:"nullable"`
	Opt    *string      `json:"opt,omitempty"`
	Zero   *string      `json:"zero,omitzero"`
	Value  string       `json:"value"`
	Nested struct {
		Deep *string `json:"deep"`
	} `json:"nested"`
	Level *string `json:"level" enum:"a,b"`
}

type nilPtrRequest struct {
	Gender *string `json:"gender"`
	Name   string  `json:"name"`
}

type nilPtrWrapper struct {
	Items []nilPtrBody `json:"items"`
}

func specSchemas(t *testing.T, reg *Registry) map[string]map[string]any {
	t.Helper()
	raw, err := reg.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Components.Schemas
}

func requiredOf(s map[string]any) []string {
	var out []string
	for _, n := range s["required"].([]any) {
		out = append(out, n.(string))
	}
	return out
}

func nullable(s map[string]any, name string) bool {
	p := s["properties"].(map[string]any)[name].(map[string]any)
	if branches, ok := p["anyOf"].([]any); ok {
		for _, b := range branches {
			if b.(map[string]any)["type"] == "null" {
				return true
			}
		}
		return false
	}
	if types, ok := p["type"].([]any); ok {
		return slices.Contains(types, any("null"))
	}
	return false
}

func nilPtrWire(t *testing.T) map[string]any {
	t.Helper()
	raw, err := json.Marshal(nilPtrBody{})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestNilPointerFieldsMatchTheWire marshals a struct whose pointers are all
// nil and checks the emitted response schema against the bytes: every key the
// encoder wrote is required and admits null, every key it left out is optional.
func TestNilPointerFieldsMatchTheWire(t *testing.T) {
	reg := NewRegistry("svc", "Svc", "test")
	reg.Record(http.MethodGet, "/api/v3/things", Route{Response: nilPtrWrapper{}})
	s := specSchemas(t, reg)["nilPtrBody"]
	wire := nilPtrWire(t)
	required := requiredOf(s)

	for key, val := range wire {
		if !slices.Contains(required, key) {
			t.Errorf("%s is on the wire but not required", key)
		}
		if val == nil && !nullable(s, key) {
			t.Errorf("%s is null on the wire but the schema rejects null", key)
		}
	}
	for _, key := range []string{"opt", "zero", "promoted", "via"} {
		_, onWire := wire[key]
		if key == "promoted" {
			if !onWire {
				t.Errorf("promoted must be on the wire")
			}
			continue
		}
		if onWire {
			t.Errorf("%s must be omitted on the wire", key)
		}
		if slices.Contains(required, key) {
			t.Errorf("%s is omitted on the wire but required", key)
		}
	}
	if !nullable(s, "via") {
		t.Error("via is a pointer behind a pointer embed: optional, but null when present")
	}
	for _, key := range []string{"opt", "zero"} {
		if nullable(s, key) {
			t.Errorf("%s is omitted when nil, so it must not admit null", key)
		}
	}
	if got := s["properties"].(map[string]any)["level"].(map[string]any)["enum"]; !slices.Contains(got.([]any), nil) {
		t.Errorf("nullable enum must list null, got %v", got)
	}
}

func TestNilPointerInRequestOnlySchemaStaysOptional(t *testing.T) {
	reg := NewRegistry("svc", "Svc", "test")
	reg.Record(http.MethodPost, "/api/v3/things", Route{RequestBody: nilPtrRequest{}})
	s := specSchemas(t, reg)["nilPtrRequest"]
	if !nullable(s, "gender") {
		t.Error("gender must admit null")
	}
	if got := requiredOf(s); !slices.Equal(got, []string{"name"}) {
		t.Errorf("required = %v, want only name", got)
	}
}

func TestNilPointerRequiredWhenReachableFromAnyResponse(t *testing.T) {
	reg := NewRegistry("svc", "Svc", "test")
	reg.Record(http.MethodPost, "/api/v3/things", Route{
		RequestBody:    nilPtrRequest{},
		Response:       []nilPtrRequest{},
		ErrorResponses: map[int]any{http.StatusConflict: nilPtrInnerHolder{}},
	})
	schemas := specSchemas(t, reg)
	if got := requiredOf(schemas["nilPtrRequest"]); !slices.Contains(got, "gender") {
		t.Errorf("a type some response encodes requires gender, got %v", got)
	}
	if got := requiredOf(schemas["nilPtrInnerHolder"]); !slices.Contains(got, "inner") {
		t.Errorf("error bodies count as responses, got %v", got)
	}
	if got := requiredOf(schemas["nilPtrInner2"]); !slices.Contains(got, "note") {
		t.Errorf("types reached through a response field count, got %v", got)
	}
}

type nilPtrInner2 struct {
	Note *string `json:"note"`
}

type nilPtrInnerHolder struct {
	Inner *nilPtrInner2 `json:"inner"`
}

// TestNilPointerCanonicalKeyIsAlwaysPresent keeps the envelope classifier and
// the schema in step: a pointer canonical key without omitempty is on the wire
// as null, so the body is bare and the key is required.
func TestNilPointerCanonicalKeyIsAlwaysPresent(t *testing.T) {
	type payload struct {
		Data *nilPtrInner `json:"data"`
	}
	if got := wrapPolicyOf(reflect.TypeOf(payload{})); got != policyBare {
		t.Fatalf("policy = %v, want bare", got)
	}
	enveloped, _ := newGroups()
	schema := okSchema(t, specFor(t, enveloped, payload{}))
	if _, wrapped := schema["anyOf"]; wrapped || schema["properties"] != nil {
		t.Fatalf("pointer data key is always present, body must stay bare, got %v", schema)
	}
	if wireWrapped(t, payload{}) {
		t.Fatal("wrapper wrapped a body that carries data: null")
	}
	doc := specFor(t, enveloped, payload{})
	s := doc["components"].(map[string]any)["schemas"].(map[string]any)["payload"].(map[string]any)
	if got := s["required"].([]any); len(got) != 1 || got[0] != "data" {
		t.Fatalf("required = %v, want [data]", got)
	}
}

type nilPtrCustom struct {
	A *string `json:"a"`
}

func (nilPtrCustom) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

type nilPtrCustomHolder struct {
	C nilPtrCustom  `json:"c"`
	D *nilPtrCustom `json:"d"`
}

func TestNilPointerNotRequiredInCustomMarshalerTypes(t *testing.T) {
	reg := NewRegistry("svc", "Svc", "test")
	reg.Record(http.MethodGet, "/api/v3/things", Route{Response: nilPtrCustomHolder{}})
	s := specSchemas(t, reg)["nilPtrCustom"]
	raw, err := json.Marshal(nilPtrCustomHolder{C: nilPtrCustom{}, D: &nilPtrCustom{}})
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		C map[string]any `json:"c"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if _, ok := wire.C["a"]; ok {
		t.Fatal("custom marshaler wrote a")
	}
	if req, ok := s["required"].([]any); ok && len(req) > 0 {
		t.Errorf("a is absent on the wire but required: %v", req)
	}
}
