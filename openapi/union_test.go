package openapi

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

type testShape interface{ isTestShape() }

type testCircle struct {
	Kind   string  `json:"kind" enum:"circle"`
	Radius float64 `json:"radius"`
	Label  *string `json:"label,omitempty"`
}

type testBase struct {
	Name string `json:"name"`
}

type testSquare struct {
	testBase
	Kind string `json:"kind" enum:"square"`
	Side int    `json:"side"`
}

func (testCircle) isTestShape() {}
func (testSquare) isTestShape() {}

type testScene struct {
	Main   testShape            `json:"main"`
	Extra  testShape            `json:"extra,omitempty" kielo:"nullable"`
	Shapes []testShape          `json:"shapes"`
	ByName map[string]testShape `json:"by_name"`
}

var _ = registerTestUnion()

func registerTestUnion() bool {
	RegisterUnion[testShape]("kind", Variant("circle", testCircle{}), Variant("square", &testSquare{}))
	return true
}

func TestUnionRendersOneOfWithDiscriminatorAndMapping(t *testing.T) {
	r := NewRegistry("svc", "Svc", "test")
	r.collectSchema(testScene{})
	schemas := r.buildSchemas()

	shape := schemas["testShape"].(map[string]any)
	if got := asJSON(shape["oneOf"]); got != `[{"$ref":"#/components/schemas/testCircle"},{"$ref":"#/components/schemas/testSquare"}]` {
		t.Fatalf("oneOf = %s", got)
	}
	want := `{"mapping":{"circle":"#/components/schemas/testCircle","square":"#/components/schemas/testSquare"},"propertyName":"kind"}`
	if got := asJSON(shape["discriminator"]); got != want {
		t.Fatalf("discriminator = %s", got)
	}

	scene := schemas["testScene"].(map[string]any)
	if got := asJSON(prop(t, scene, "main")); got != `{"$ref":"#/components/schemas/testShape"}` {
		t.Fatalf("main = %s", got)
	}
	if got := asJSON(prop(t, scene, "extra")); got != `{"anyOf":[{"$ref":"#/components/schemas/testShape"},{"type":"null"}]}` {
		t.Fatalf("extra = %s", got)
	}
	if got := asJSON(prop(t, scene, "shapes")); got != `{"items":{"$ref":"#/components/schemas/testShape"},"type":"array"}` {
		t.Fatalf("shapes = %s", got)
	}
	if got := asJSON(prop(t, scene, "by_name")); got != `{"additionalProperties":{"$ref":"#/components/schemas/testShape"},"type":"object"}` {
		t.Fatalf("by_name = %s", got)
	}
	if got := asJSON(scene["required"]); got != `["main","shapes","by_name"]` {
		t.Fatalf("required = %s", got)
	}
}

func TestUnionVariantsCarrySingleValueDiscriminator(t *testing.T) {
	r := NewRegistry("svc", "Svc", "test")
	r.collectSchema(testScene{})
	schemas := r.buildSchemas()
	for name, value := range map[string]string{"testCircle": "circle", "testSquare": "square"} {
		v := schemas[name].(map[string]any)
		if got := asJSON(prop(t, v, "kind")); got != `{"enum":["`+value+`"],"type":"string"}` {
			t.Fatalf("%s kind = %s", name, got)
		}
		if !strings.Contains(asJSON(v["required"]), `"kind"`) {
			t.Fatalf("%s: kind not required: %s", name, asJSON(v["required"]))
		}
	}
	sq := schemas["testSquare"].(map[string]any)
	if _, ok := sq["properties"].(map[string]any)["name"]; !ok {
		t.Fatalf("embedded base not flattened: %s", asJSON(sq))
	}
}

func TestUnionSurvivesMarshalJSON(t *testing.T) {
	r := NewRegistry("svc", "Svc", "test")
	r.collectSchema(testScene{})
	b, err := r.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	comp := doc["components"].(map[string]any)["schemas"].(map[string]any)
	if _, ok := comp["testShape"].(map[string]any)["oneOf"]; !ok {
		t.Fatalf("oneOf missing: %s", b)
	}
}

type badImpl struct {
	Kind string `json:"kind" enum:"bad"`
}

type wrongEnum struct {
	Kind string `json:"kind" enum:"other"`
}

type noEnum struct {
	Kind string `json:"kind"`
}

type optionalKind struct {
	Kind *string `json:"kind,omitempty" enum:"opt"`
}

type noField struct{}

type otherShape interface{ isOtherShape() }

func (wrongEnum) isOtherShape()    {}
func (noEnum) isOtherShape()       {}
func (optionalKind) isOtherShape() {}
func (noField) isOtherShape()      {}

type okOther struct {
	Kind string `json:"kind" enum:"ok"`
}

func (okOther) isOtherShape() {}

func mustPanic(t *testing.T, name string, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatalf("%s: expected panic", name)
		}
	}()
	fn()
}

func TestRegisterUnionRejectsMalformedDefinitions(t *testing.T) {
	mustPanic(t, "non-interface", func() { RegisterUnion[testCircle]("kind", Variant("a", testCircle{}), Variant("b", testSquare{})) })
	mustPanic(t, "no discriminator", func() { RegisterUnion[otherShape]("", Variant("ok", okOther{}), Variant("other", wrongEnum{})) })
	mustPanic(t, "one variant", func() { RegisterUnion[otherShape]("kind", Variant("ok", okOther{})) })
	mustPanic(t, "not implementing", func() {
		RegisterUnion[otherShape]("kind", Variant("ok", okOther{}), Variant("bad", badImpl{}))
	})
	mustPanic(t, "enum mismatch", func() {
		RegisterUnion[otherShape]("kind", Variant("ok", okOther{}), Variant("x", wrongEnum{}))
	})
	mustPanic(t, "no enum", func() { RegisterUnion[otherShape]("kind", Variant("ok", okOther{}), Variant("x", noEnum{})) })
	mustPanic(t, "optional discriminator", func() {
		RegisterUnion[otherShape]("kind", Variant("ok", okOther{}), Variant("opt", optionalKind{}))
	})
	mustPanic(t, "missing field", func() { RegisterUnion[otherShape]("kind", Variant("ok", okOther{}), Variant("x", noField{})) })
	mustPanic(t, "duplicate value", func() {
		RegisterUnion[otherShape]("kind", Variant("ok", okOther{}), Variant("ok", wrongEnum{}))
	})
	mustPanic(t, "re-register different", func() {
		RegisterUnion[testShape]("kind", Variant("circle", testCircle{}), Variant("other", wrongEnum{}))
	})
}

func TestRegisterUnionIsIdempotentForSameDefinition(t *testing.T) {
	RegisterUnion[testShape]("kind", Variant("circle", testCircle{}), Variant("square", testSquare{}))
	if _, ok := registeredUnion(reflect.TypeOf((*testShape)(nil)).Elem()); !ok {
		t.Fatal("union lost")
	}
}

func TestUnregisteredInterfaceStaysFreeForm(t *testing.T) {
	type holder struct {
		V any `json:"v"`
	}
	if got := asJSON(prop(t, schemaOf(t, holder{}), "v")); got != `{}` {
		t.Fatalf("v = %s", got)
	}
}
