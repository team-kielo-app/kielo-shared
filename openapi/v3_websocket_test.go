package openapi

import (
	"encoding/json"
	"net/http"
	"testing"
)

type wsFrame interface{ wsFrame() }

type wsReadyFrame struct {
	Type string `json:"type" enum:"ready"`
}

type wsPartialFrame struct {
	Type string `json:"type" enum:"partial"`
	Text string `json:"text"`
}

func (wsReadyFrame) wsFrame()   {}
func (wsPartialFrame) wsFrame() {}

var _ = func() bool {
	RegisterUnion[wsFrame]("type",
		Variant("ready", wsReadyFrame{}),
		Variant("partial", wsPartialFrame{}),
	)
	return true
}()

func wsOperation(t *testing.T, route Route) (responses, schemas map[string]any) {
	t.Helper()
	registry := NewRegistry("test-service", "Test Service", "test")
	registry.Record(http.MethodGet, "/api/v3/stream", route)
	encoded, err := registry.MarshalJSON()
	if err != nil {
		t.Fatalf("marshal registry: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(encoded, &doc); err != nil {
		t.Fatalf("decode registry: %v", err)
	}
	op := doc["paths"].(map[string]any)["/api/v3/stream"].(map[string]any)["get"].(map[string]any)
	return op["responses"].(map[string]any), doc["components"].(map[string]any)["schemas"].(map[string]any)
}

func TestWebSocketRouteDeclaresOnly101WithUnionFrames(t *testing.T) {
	responses, schemas := wsOperation(t, Route{Summary: "Stream", WebSocketMessages: (*wsFrame)(nil), ErrorCodes: []int{404}})
	for code := range responses {
		if len(code) == 3 && code[0] == '2' {
			t.Fatalf("a WebSocket route declares no 2xx, got %s", code)
		}
	}
	resp, ok := responses["101"].(map[string]any)
	if !ok {
		t.Fatalf("101 missing: %#v", responses)
	}
	schema := resp["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if schema["$ref"] != "#/components/schemas/wsFrame" {
		t.Fatalf("101 schema = %#v", schema)
	}
	union := schemas["wsFrame"].(map[string]any)
	if len(union["oneOf"].([]any)) != 2 || schemas["wsPartialFrame"] == nil || schemas["wsReadyFrame"] == nil {
		t.Fatalf("union or variants not registered: %#v", schemas)
	}
	for _, code := range []string{"400", "401", "404", "500"} {
		if responses[code] == nil {
			t.Fatalf("error %s missing", code)
		}
	}
}

func TestWebSocketRouteAcceptsStructFrame(t *testing.T) {
	responses, schemas := wsOperation(t, Route{Summary: "Stream", WebSocketMessages: wsPartialFrame{}})
	schema := responses["101"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if schema["$ref"] != "#/components/schemas/wsPartialFrame" || schemas["wsPartialFrame"] == nil {
		t.Fatalf("101 schema = %#v", schema)
	}
}

func TestWebSocketRouteIgnoredWhenResponseDeclared(t *testing.T) {
	responses, _ := wsOperation(t, Route{Summary: "Stream", Response: wsPartialFrame{}, WebSocketMessages: wsReadyFrame{}})
	if responses["101"] != nil || responses["200"] == nil {
		t.Fatalf("Response must win: %#v", responses)
	}
}
