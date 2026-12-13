package openapi

import (
	"encoding/json"
	"strings"
	"testing"
)

type asTarget struct {
	Name string `json:"name"`
}

type asHolder struct {
	Raw   json.RawMessage `json:"raw" kielo:"as=asTarget"`
	Loose map[string]any  `json:"loose,omitempty" kielo:"as=asTarget"`
}

var _ = func() bool { RegisterSchemaType(asTarget{}); return true }()

func TestAsDirectiveReplacesOpaqueFieldWithRef(t *testing.T) {
	r := NewRegistry("svc", "Svc", "test")
	r.collectSchema(asHolder{})
	schemas := r.buildSchemas()
	holder := schemas["asHolder"].(map[string]any)
	for _, name := range []string{"raw", "loose"} {
		if got := asJSON(prop(t, holder, name)); got != `{"$ref":"#/components/schemas/asTarget"}` {
			t.Fatalf("%s = %s", name, got)
		}
	}
	if got := asJSON(holder["required"]); got != `["raw"]` {
		t.Fatalf("required = %s", got)
	}
	if _, ok := schemas["asTarget"]; !ok {
		t.Fatalf("asTarget not registered: %v", schemas)
	}
}

func TestAsDirectiveUnknownTypePanics(t *testing.T) {
	type bad struct {
		Raw json.RawMessage `json:"raw" kielo:"as=nobody"`
	}
	defer func() {
		if r := recover(); r == nil || !strings.Contains(r.(string), "nobody") {
			t.Fatalf("recover = %v", r)
		}
	}()
	r := NewRegistry("svc", "Svc", "test")
	r.collectSchema(bad{})
	r.buildSchemas()
}
