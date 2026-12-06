package openapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v4"

	"github.com/team-kielo-app/kielo-shared/envelope"
	"github.com/team-kielo-app/kielo-shared/middleware"
	"github.com/team-kielo-app/kielo-shared/pagination"
)

type envBare struct {
	Item   string   `json:"item"`
	Recent []string `json:"recent"`
}

type envWithItems struct {
	Items []string `json:"items"`
	Total int      `json:"total"`
}

type envWithError struct {
	Error string `json:"error"`
}

type envInner struct {
	Data string `json:"data"`
}

type envEmbedded struct {
	envInner
	Extra string `json:"extra"`
}

type envEmbeddedPtr struct {
	*envInner
	Extra string `json:"extra"`
}

type envTaggedEmbed struct {
	Inner envInner `json:"inner"`
}

type envUntaggedUpper struct {
	Data string
}

type envOptItems struct {
	Items []string `json:"items,omitempty"`
	Total int      `json:"total"`
}

type envOptData struct {
	Data *string `json:"data,omitempty"`
	Name string  `json:"name"`
}

type envNullableData struct {
	Data *string `json:"data"`
	Name string  `json:"name"`
}

type envOmitZeroError struct {
	Error string `json:"error,omitzero"`
	State string `json:"state"`
}

type envOptAndRequired struct {
	Items []string `json:"items,omitempty"`
	Data  string   `json:"data"`
}

type envStructOmitEmpty struct {
	Data envInner `json:"data,omitempty"`
	Name string   `json:"name"`
}

type envTwoOptional struct {
	Items []string `json:"items,omitempty"`
	Error string   `json:"error,omitempty"`
}

type envCase struct {
	name      string
	value     any
	sample    any
	omitted   any
	wantMixed bool
	wantWrap  bool
	wantRef   string
	wantInner string
	wantData  map[string]any
}

func envCases() []envCase {
	pkg := "github.com/team-kielo-app/kielo-shared/openapi."
	return []envCase{
		{name: "bare struct", value: envBare{}, sample: envBare{Item: "a", Recent: []string{"b"}}, wantWrap: true, wantRef: "Singleton[" + pkg + "envBare]", wantInner: "#/components/schemas/envBare"},
		{name: "pointer to bare struct", value: &envBare{}, sample: envBare{Item: "a"}, wantWrap: true, wantRef: "Singleton[" + pkg + "envBare]", wantInner: "#/components/schemas/envBare"},
		{name: "explicit Singleton", value: pagination.Singleton[envBare]{}, sample: pagination.Singleton[envBare]{Data: envBare{Item: "a"}}},
		{name: "CursorPage", value: pagination.CursorPage[envBare]{}, sample: pagination.CursorPage[envBare]{Items: []envBare{{Item: "a"}}}},
		{name: "top-level items", value: envWithItems{}, sample: envWithItems{Items: []string{"a"}, Total: 1}},
		{name: "top-level error", value: envWithError{}, sample: envWithError{Error: "x"}},
		{name: "embedded struct with data", value: envEmbedded{}, sample: envEmbedded{envInner{"d"}, "e"}},
		{name: "embedded pointer with data", value: envEmbeddedPtr{}, sample: envEmbeddedPtr{&envInner{"d"}, "e"}, omitted: envEmbeddedPtr{nil, "e"}, wantMixed: true, wantRef: "Singleton[" + pkg + "envEmbeddedPtr]"},
		{name: "omitempty items", value: envOptItems{}, sample: envOptItems{Items: []string{"a"}, Total: 1}, omitted: envOptItems{Total: 0}, wantMixed: true, wantRef: "Singleton[" + pkg + "envOptItems]"},
		{name: "pointer data with omitempty", value: envOptData{}, sample: envOptData{Data: new(string), Name: "n"}, omitted: envOptData{Name: "n"}, wantMixed: true, wantRef: "Singleton[" + pkg + "envOptData]"},
		{name: "omitzero error", value: envOmitZeroError{}, sample: envOmitZeroError{Error: "boom", State: "failed"}, omitted: envOmitZeroError{State: "ok"}, wantMixed: true, wantRef: "Singleton[" + pkg + "envOmitZeroError]"},
		{name: "two optional keys", value: envTwoOptional{}, sample: envTwoOptional{Items: []string{"a"}}, omitted: envTwoOptional{}, wantMixed: true, wantRef: "Singleton[" + pkg + "envTwoOptional]"},
		{name: "explicit Singleton of a type with optional canonical keys", value: pagination.Singleton[envOptItems]{}, sample: pagination.Singleton[envOptItems]{Data: envOptItems{Total: 1}}},
		{name: "pointer data without omitempty sends null", value: envNullableData{}, sample: envNullableData{Name: "n"}},
		{name: "omitempty on a struct never omits it", value: envStructOmitEmpty{}, sample: envStructOmitEmpty{Name: "n"}},
		{name: "required key beside optional key", value: envOptAndRequired{}, sample: envOptAndRequired{Data: "d"}},
		{name: "tagged embed hides data", value: envTaggedEmbed{}, sample: envTaggedEmbed{envInner{"d"}}, wantWrap: true, wantRef: "Singleton[" + pkg + "envTaggedEmbed]", wantInner: "#/components/schemas/envTaggedEmbed"},
		{name: "untagged Data is not data", value: envUntaggedUpper{}, sample: envUntaggedUpper{"d"}, wantWrap: true, wantRef: "Singleton[" + pkg + "envUntaggedUpper]", wantInner: "#/components/schemas/envUntaggedUpper"},
		{name: "slice of structs", value: []envBare{}, sample: []envBare{{Item: "a"}}, wantWrap: true, wantRef: "Singleton[[]" + pkg + "envBare]"},
		{name: "map", value: map[string]envBare{}, sample: map[string]envBare{"k": {Item: "a"}}, wantWrap: true, wantRef: "Singleton[map[string]" + pkg + "envBare]", wantData: map[string]any{"type": "object", "additionalProperties": map[string]any{"$ref": "#/components/schemas/envBare"}}},
		{name: "time", value: time.Time{}, sample: time.Unix(0, 0).UTC(), wantWrap: true, wantRef: "Singleton[time.Time]", wantData: map[string]any{"type": "string", "format": "date-time"}},
		{name: "string", value: "", sample: "hello", wantWrap: true, wantRef: "Singleton[string]", wantData: map[string]any{"type": "string"}},
	}
}

func specFor(t *testing.T, group *echo.Group, v any) map[string]any {
	t.Helper()
	reg := NewRegistry("svc", "Svc", "1")
	w := NewWrapper(reg, group, "/api/v3")
	w.GET("/thing", func(c echo.Context) error { return nil }, Route{Response: v})
	raw, err := reg.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func okSchema(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	resp := doc["paths"].(map[string]any)["/api/v3/thing"].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)["200"].(map[string]any)
	return resp["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
}

func newGroups() (enveloped, plain *echo.Group) {
	e := echo.New()
	enveloped = e.Group("/api/v3")
	middleware.UseSingletonEnvelope(enveloped)
	plain = e.Group("/api/v3")
	return enveloped, plain
}

func TestEnvelopedGroupSpecMirrorsWrapper(t *testing.T) {
	for _, tc := range envCases() {
		t.Run(tc.name, func(t *testing.T) {
			enveloped, plain := newGroups()
			plainDoc := specFor(t, plain, tc.value)
			envDoc := specFor(t, enveloped, tc.value)
			plainSchema := okSchema(t, plainDoc)
			gotSchema := okSchema(t, envDoc)

			if tc.wantMixed {
				branches, ok := gotSchema["anyOf"].([]any)
				if !ok || len(branches) != 2 {
					t.Fatalf("schema = %v, want anyOf[Singleton, bare]", gotSchema)
				}
				if want := "#/components/schemas/" + tc.wantRef; !reflect.DeepEqual(branches[0], map[string]any{"$ref": want}) {
					t.Fatalf("first branch = %v, want Singleton ref %s", branches[0], want)
				}
				if !reflect.DeepEqual(branches[1], plainSchema) {
					t.Fatalf("second branch = %v, want bare %v", branches[1], plainSchema)
				}
				if _, ok := envDoc["components"].(map[string]any)["schemas"].(map[string]any)[tc.wantRef]; !ok {
					t.Fatalf("component %s missing", tc.wantRef)
				}
				return
			}
			if !tc.wantWrap {
				if !reflect.DeepEqual(gotSchema, plainSchema) {
					t.Fatalf("schema changed: got %v, want %v", gotSchema, plainSchema)
				}
				return
			}
			if want := "#/components/schemas/" + tc.wantRef; gotSchema["$ref"] != want {
				t.Fatalf("ref = %v, want %v", gotSchema["$ref"], want)
			}
			comp := envDoc["components"].(map[string]any)["schemas"].(map[string]any)[tc.wantRef].(map[string]any)
			data := comp["properties"].(map[string]any)["data"]
			var wantData any = plainSchema
			if tc.wantData != nil {
				raw, _ := json.Marshal(tc.wantData)
				_ = json.Unmarshal(raw, &wantData)
			}
			if !reflect.DeepEqual(data, wantData) {
				t.Fatalf("data schema = %v, want %v", data, wantData)
			}
			if !reflect.DeepEqual(comp["required"], []any{"data"}) {
				t.Fatalf("required = %v", comp["required"])
			}
			if tc.wantInner != "" && plainSchema["$ref"] != tc.wantInner {
				t.Fatalf("plain ref = %v", plainSchema["$ref"])
			}
		})
	}
}

func TestPlainGroupUnchanged(t *testing.T) {
	_, plain := newGroups()
	doc := specFor(t, plain, envBare{})
	if got := okSchema(t, doc)["$ref"]; got != "#/components/schemas/envBare" {
		t.Fatalf("plain group ref = %v", got)
	}
	for name := range doc["components"].(map[string]any)["schemas"].(map[string]any) {
		if strings.HasPrefix(name, "Singleton[") {
			t.Fatalf("plain group emitted %s", name)
		}
	}
}

func TestEnvelopedSchemaDedupesWithExplicitSingleton(t *testing.T) {
	enveloped, _ := newGroups()
	reg := NewRegistry("svc", "Svc", "1")
	w := NewWrapper(reg, enveloped, "/api/v3")
	w.GET("/a", func(c echo.Context) error { return nil }, Route{Response: envBare{}})
	w.GET("/b", func(c echo.Context) error { return nil }, Route{Response: pagination.Singleton[envBare]{}})
	raw, _ := reg.MarshalJSON()
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	n := 0
	for name := range doc["components"].(map[string]any)["schemas"].(map[string]any) {
		if strings.HasPrefix(name, "Singleton[") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want one Singleton schema, got %d", n)
	}
}

func TestAcceptedResponseFollowsWrapperRule(t *testing.T) {
	enveloped, _ := newGroups()
	reg := NewRegistry("svc", "Svc", "1")
	w := NewWrapper(reg, enveloped, "/api/v3")
	w.POST("/job", func(c echo.Context) error { return nil }, Route{Response: envBare{}, AcceptedResponse: envBare{}, SuccessStatus: 201})
	raw, _ := reg.MarshalJSON()
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	resps := doc["paths"].(map[string]any)["/api/v3/job"].(map[string]any)["post"].(map[string]any)["responses"].(map[string]any)
	for _, code := range []string{"201", "202"} {
		s := resps[code].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		if !strings.Contains(s["$ref"].(string), "Singleton[") {
			t.Fatalf("%s schema = %v, want Singleton", code, s)
		}
	}
}

func TestInheritedGroupIsEnveloped(t *testing.T) {
	enveloped, _ := newGroups()
	child := envelope.Inherit(enveloped, enveloped.Group("/sub"))
	if !envelope.IsMarked(child) {
		t.Fatal("child of enveloped group not marked")
	}
	if envelope.IsMarked(echo.New().Group("/x")) {
		t.Fatal("fresh group marked")
	}
}

func TestRoutesRegisteredBeforeWrapperAreNotEnveloped(t *testing.T) {
	e := echo.New()
	g := e.Group("/api/v3")
	reg := NewRegistry("svc", "Svc", "1")
	w := NewWrapper(reg, g, "/api/v3")
	w.GET("/thing", func(c echo.Context) error { return nil }, Route{Response: envBare{}})
	middleware.UseSingletonEnvelope(g)
	raw, _ := reg.MarshalJSON()
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	if got := okSchema(t, doc)["$ref"]; got != "#/components/schemas/envBare" {
		t.Fatalf("ref = %v", got)
	}
}

func TestSingletonNameMatchesGenericName(t *testing.T) {
	for name, pair := range map[string][2]reflect.Type{
		"struct":  {reflect.TypeOf(envBare{}), reflect.TypeOf(pagination.Singleton[envBare]{})},
		"slice":   {reflect.TypeOf([]envBare{}), reflect.TypeOf(pagination.Singleton[[]envBare]{})},
		"map":     {reflect.TypeOf(map[string]envBare{}), reflect.TypeOf(pagination.Singleton[map[string]envBare]{})},
		"array":   {reflect.TypeOf([2]envBare{}), reflect.TypeOf(pagination.Singleton[[2]envBare]{})},
		"string":  {reflect.TypeOf(""), reflect.TypeOf(pagination.Singleton[string]{})},
		"time":    {reflect.TypeOf(time.Time{}), reflect.TypeOf(pagination.Singleton[time.Time]{})},
		"generic": {reflect.TypeOf(pagination.CursorPage[envBare]{}), reflect.TypeOf(pagination.Singleton[pagination.CursorPage[envBare]]{})},
	} {
		if got, want := "Singleton["+wireTypeName(pair[0])+"]", pair[1].Name(); got != want {
			t.Errorf("%s: name %q, want %q", name, got, want)
		}
	}
}

// TestSpecDecisionMatchesWire runs the real wrapper over each case and checks
// the generator wraps exactly what the wrapper wraps.
func wireWrapped(t *testing.T, sample any) bool {
	t.Helper()
	e := echo.New()
	e.GET("/x", func(c echo.Context) error { return c.JSON(http.StatusOK, sample) }, middleware.SingletonEnvelopeWrapper())
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	original, _ := json.Marshal(sample)
	wrapped := compact(t, rec.Body.Bytes()) != compact(t, original)
	if wrapped {
		want := compact(t, []byte(`{"data":`+string(original)+`}`))
		if got := compact(t, rec.Body.Bytes()); got != want {
			t.Fatalf("wire = %s, want %s", got, want)
		}
	}
	return wrapped
}

// TestSpecDecisionMatchesWire runs the real wrapper over each case and checks
// the generator wraps exactly what the wrapper wraps. A mixed case is bare on
// the wire while its optional key is emitted (sample) and wrapped when the key
// is omitted (omitted), and the spec offers both.
func TestSpecDecisionMatchesWire(t *testing.T) {
	for _, tc := range envCases() {
		t.Run(tc.name, func(t *testing.T) {
			enveloped, plain := newGroups()
			envSchema := okSchema(t, specFor(t, enveloped, tc.value))
			plainSchema := okSchema(t, specFor(t, plain, tc.value))

			if tc.wantMixed {
				if wireWrapped(t, tc.sample) {
					t.Fatalf("sample with the key present was wrapped")
				}
				if !wireWrapped(t, tc.omitted) {
					t.Fatalf("sample with the key omitted was not wrapped")
				}
				if _, ok := envSchema["anyOf"]; !ok {
					t.Fatalf("mixed case documented as %v, want anyOf", envSchema)
				}
				return
			}
			wrapped := wireWrapped(t, tc.sample)
			specWrapped := !reflect.DeepEqual(envSchema, plainSchema)
			if specWrapped != wrapped {
				t.Fatalf("spec wraps=%v, wire wraps=%v", specWrapped, wrapped)
			}
			if wrapped != tc.wantWrap {
				t.Fatalf("case table says wrap=%v, wire says %v", tc.wantWrap, wrapped)
			}
		})
	}
}

func compact(t *testing.T, raw []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(v)
	return string(out)
}
