package openapi

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
)

type testLevel string

type testRank int

var _ = registerTestEnums()

func registerTestEnums() bool {
	RegisterEnum(testLevel("easy"), testLevel("hard"))
	RegisterEnum(testRank(1), testRank(2))
	return true
}

type enumHolder struct {
	Kind     string      `json:"kind" enum:"lesson, article ,video"`
	Maybe    *string     `json:"maybe,omitempty" enum:"a,b"`
	Tags     []string    `json:"tags" enum:"x,y"`
	Count    int         `json:"count" enum:"1,2,3"`
	BadCount int         `json:"bad_count" enum:"1,two"`
	Flag     bool        `json:"flag" enum:"true"`
	Level    testLevel   `json:"level"`
	Levels   []testLevel `json:"levels"`
	Rank     testRank    `json:"rank"`
	Override testLevel   `json:"override" enum:"only"`
	Plain    string      `json:"plain"`
}

func schemaOf(t *testing.T, v any) map[string]any {
	t.Helper()
	r := NewRegistry("svc", "Svc", "test")
	return structSchema(reflect.TypeOf(v), r).(map[string]any)
}

func prop(t *testing.T, schema map[string]any, name string) map[string]any {
	t.Helper()
	p, ok := schema["properties"].(map[string]any)[name].(map[string]any)
	if !ok {
		t.Fatalf("property %s missing: %#v", name, schema)
	}
	return p
}

func asJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestEnumTagAndRegisteredEnumRenderEnum(t *testing.T) {
	s := schemaOf(t, enumHolder{})
	want := map[string]string{
		"kind":     `["lesson","article","video"]`,
		"maybe":    `["a","b"]`,
		"count":    `[1,2,3]`,
		"level":    `["easy","hard"]`,
		"rank":     `[1,2]`,
		"override": `["only"]`,
	}
	for name, enum := range want {
		if got := asJSON(prop(t, s, name)["enum"]); got != enum {
			t.Errorf("%s enum = %s, want %s", name, got, enum)
		}
	}
	if got := asJSON(prop(t, s, "tags")["items"]); got != `{"enum":["x","y"],"type":"string"}` {
		t.Errorf("tags items = %s", got)
	}
	if got := asJSON(prop(t, s, "levels")["items"]); got != `{"enum":["easy","hard"],"type":"string"}` {
		t.Errorf("levels items = %s", got)
	}
	for _, name := range []string{"bad_count", "flag", "plain"} {
		if _, has := prop(t, s, name)["enum"]; has {
			t.Errorf("%s must not carry an enum", name)
		}
	}
	if got := prop(t, s, "rank")["type"]; got != "integer" {
		t.Errorf("rank type = %v", got)
	}
}

func TestRegisterEnumRejectsUnnamedTypes(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("RegisterEnum(string) must panic")
		}
	}()
	RegisterEnum("a")
}

type nullableDoc struct {
	Ref       *enumInner  `json:"ref" kielo:"nullable"`
	Name      *string     `json:"name" kielo:"nullable"`
	Opt       *string     `json:"opt,omitempty" kielo:"nullable"`
	Zero      *string     `json:"zero,omitzero" kielo:"nullable"`
	Legacy    *string     `json:"legacy"`
	LegacyOpt *string     `json:"legacy_opt,omitempty"`
	Mode      *string     `json:"mode" kielo:"nullable" enum:"a,b"`
	Count     *int        `json:"count" kielo:"nullable"`
	Free      any         `json:"free" kielo:"nullable"`
	Old       *string     `json:"old" kielo:"deprecated,nullable"`
	Plain     string      `json:"plain"`
	Slice     []enumInner `json:"slice" kielo:"nullable"`
}

type enumInner struct {
	ID string `json:"id"`
}

func TestNullableTagRendersRequiredNullable(t *testing.T) {
	s := schemaOf(t, nullableDoc{})

	if got := asJSON(prop(t, s, "name")["type"]); got != `["string","null"]` {
		t.Errorf("name type = %s", got)
	}
	if got := asJSON(prop(t, s, "count")["type"]); got != `["integer","null"]` {
		t.Errorf("count type = %s", got)
	}
	if got := asJSON(prop(t, s, "ref")); got != `{"anyOf":[{"$ref":"#/components/schemas/enumInner"},{"type":"null"}]}` {
		t.Errorf("ref = %s", got)
	}
	mode := prop(t, s, "mode")
	if asJSON(mode["type"]) != `["string","null"]` || asJSON(mode["enum"]) != `["a","b",null]` {
		t.Errorf("mode = %s", asJSON(mode))
	}
	if got := asJSON(prop(t, s, "free")); got != `{}` {
		t.Errorf("free-form stays open, got %s", got)
	}
	old := prop(t, s, "old")
	if old["deprecated"] != true || asJSON(old["type"]) != `["string","null"]` {
		t.Errorf("old = %s", asJSON(old))
	}
	if got := asJSON(prop(t, s, "slice")["type"]); got != `["array","null"]` {
		t.Errorf("slice type = %s", got)
	}

	required := map[string]bool{}
	for _, n := range s["required"].([]string) {
		required[n] = true
	}
	for _, n := range []string{"ref", "name", "mode", "count", "free", "old", "plain", "slice"} {
		if !required[n] {
			t.Errorf("%s must be required", n)
		}
	}
	for _, n := range []string{"opt", "zero", "legacy", "legacy_opt"} {
		if required[n] {
			t.Errorf("%s must stay optional", n)
		}
	}
	if got := asJSON(prop(t, s, "legacy")["type"]); got != `["string","null"]` {
		t.Errorf("legacy is a pointer the encoder writes as null, got %s", got)
	}
	if got := prop(t, s, "legacy_opt")["type"]; got != "string" {
		t.Errorf("legacy_opt is omitted when nil, so it stays non-nullable, got %v", got)
	}
	if got := asJSON(prop(t, s, "opt")["type"]); got != `["string","null"]` {
		t.Errorf("opt keeps nullable when optional, got %s", got)
	}
}

type conflictBody struct {
	ConflictingID string `json:"conflicting_id"`
}

func TestErrorResponsesRenderTypedNon2xxBodies(t *testing.T) {
	type created struct {
		ID string `json:"id"`
	}
	type pending struct {
		JobID string `json:"job_id"`
	}
	reg := NewRegistry("svc", "Svc", "test")
	reg.Record(http.MethodPost, "/api/v3/things", Route{
		Summary:          "Create a thing",
		Response:         created{},
		SuccessStatus:    http.StatusCreated,
		AcceptedResponse: pending{},
		ErrorCodes:       []int{404, 409},
		ErrorResponses:   map[int]any{http.StatusConflict: conflictBody{}},
	})
	encoded, err := reg.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			Responses map[string]map[string]any `json:"responses"`
		} `json:"paths"`
		Components struct {
			Schemas map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(encoded, &doc); err != nil {
		t.Fatal(err)
	}
	responses := doc.Paths["/api/v3/things"]["post"].Responses
	for _, code := range []string{"201", "202"} {
		if responses[code]["content"] == nil {
			t.Errorf("%s must carry a typed body: %v", code, responses[code])
		}
	}
	conflict := asJSON(responses["409"])
	if conflict != `{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/conflictBody"}}},"description":"Error"}` {
		t.Errorf("409 = %s", conflict)
	}
	if _, ok := doc.Components.Schemas["conflictBody"]; !ok {
		t.Error("the 409 body schema must be collected into components")
	}
	if got := asJSON(responses["404"]); got != `{"$ref":"#/components/responses/CanonicalError"}` {
		t.Errorf("404 keeps the canonical envelope, got %s", got)
	}
	if got := asJSON(responses["400"]); got != `{"$ref":"#/components/responses/BadRequest"}` {
		t.Errorf("400 default unchanged, got %s", got)
	}
}

func TestErrorResponsesCanReplaceDefaultErrorEnvelope(t *testing.T) {
	reg := NewRegistry("svc", "Svc", "test")
	reg.Record(http.MethodGet, "/api/v3/x", Route{ErrorResponses: map[int]any{400: conflictBody{}}})
	encoded, _ := reg.MarshalJSON()
	var doc struct {
		Paths map[string]map[string]struct {
			Responses map[string]map[string]any `json:"responses"`
		} `json:"paths"`
	}
	_ = json.Unmarshal(encoded, &doc)
	if doc.Paths["/api/v3/x"]["get"].Responses["400"]["content"] == nil {
		t.Error("typed 400 must replace the canonical ref")
	}
}

func TestErrorResponsesRejectNonErrorCodes(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a 2xx ErrorResponses code must panic")
		}
	}()
	NewRegistry("svc", "Svc", "test").Record(http.MethodGet, "/x", Route{ErrorResponses: map[int]any{200: conflictBody{}}})
}

type resolutionDoc struct {
	Resolution string      `json:"resolution" enum:",done,skip"`
	Trailing   string      `json:"trailing" enum:"a,b,"`
	Spaced     string      `json:"spaced" enum:" , x "`
	Old        *enumInner  `json:"old" kielo:"deprecated,nullable"`
	Opt        *enumInner  `json:"opt,omitempty"`
	Nullable   *testLevel  `json:"nullable" kielo:"nullable"`
	List       []testLevel `json:"list" kielo:"nullable"`
}

func TestEnumTagKeepsEmptyMembers(t *testing.T) {
	s := schemaOf(t, resolutionDoc{})
	want := map[string]string{
		"resolution": `["","done","skip"]`,
		"trailing":   `["a","b",""]`,
		"spaced":     `["","x"]`,
	}
	for name, enum := range want {
		if got := asJSON(prop(t, s, name)["enum"]); got != enum {
			t.Errorf("%s enum = %s, want %s", name, got, enum)
		}
	}
}

func TestDeprecatedNullableRefMergesSiblingAndMarshals(t *testing.T) {
	r := NewRegistry("svc", "Svc", "test")
	r.Record(http.MethodGet, "/api/v3/res", Route{Response: resolutionDoc{}})
	raw, err := r.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	doc := spec["components"].(map[string]any)["schemas"].(map[string]any)["resolutionDoc"].(map[string]any)
	props := doc["properties"].(map[string]any)
	old := props["old"].(map[string]any)
	if old["deprecated"] != true {
		t.Errorf("old lost deprecated: %s", asJSON(old))
	}
	if got := asJSON(old["anyOf"]); got != `[{"$ref":"#/components/schemas/enumInner"},{"type":"null"}]` {
		t.Errorf("old anyOf = %s", got)
	}
	if got := asJSON(props["resolution"].(map[string]any)["enum"]); got != `["","done","skip"]` {
		t.Errorf("marshalled resolution enum = %s", got)
	}
	required := map[string]bool{}
	for _, n := range doc["required"].([]any) {
		required[n.(string)] = true
	}
	if !required["old"] || !required["nullable"] || !required["resolution"] || required["opt"] {
		t.Errorf("required = %v", required)
	}
}

type dupLevel string

func TestRegisterEnumDuplicateRegistration(t *testing.T) {
	RegisterEnum(dupLevel("a"), dupLevel("b"))
	RegisterEnum(dupLevel("a"), dupLevel("b"))
	defer func() {
		if recover() == nil {
			t.Fatal("conflicting re-registration must panic")
		}
	}()
	RegisterEnum(dupLevel("a"))
}

type uintLevel uint8

func TestRegisterEnumAcceptsUnsigned(t *testing.T) {
	RegisterEnum(uintLevel(1), uintLevel(2))
	s := schemaOf(t, struct {
		L uintLevel `json:"l"`
	}{})
	if got := asJSON(prop(t, s, "l")["enum"]); got != `[1,2]` {
		t.Errorf("uint enum = %s", got)
	}
}
