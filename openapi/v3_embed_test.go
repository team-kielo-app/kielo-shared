package openapi

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"testing"
)

type embBase struct {
	ID   string `json:"id"`
	Note string `json:"note,omitempty"`
}

type embPtrBase struct {
	Extra int `json:"extra"`
}

type embInner struct {
	Deep string `json:"deep"`
}

type embMid struct {
	embInner
	Mid string `json:"mid"`
}

type embFlat struct {
	embBase
	*embPtrBase
	Own string `json:"own"`
}

type embTagged struct {
	embBase `json:"base"`
	Own     string `json:"own"`
}

type embTagOpts struct {
	embBase `json:",omitempty"`
}

type embShallow struct {
	embMid
	Deep string `json:"deep"`
}

type embDeepDup struct {
	embMid
	ID2 string `json:"mid"`
}

//nolint:govet // intentional json conflicts
type embConflict struct {
	A struct{} `json:"-"`
	embA
	embB
}

//nolint:govet // intentional json conflicts
type embA struct {
	X string `json:"x"`
	Y string `json:"y"`
}

type embB struct {
	X string `json:"x"`
	Y string `json:"y,omitempty"`
}

//nolint:govet // intentional json conflicts
type embTaggedWins struct {
	embA
	embTaggedX
}

type embTaggedX struct {
	X string `json:"x"`
}

type EmbExported struct {
	EID string `json:"eid"`
}

type embExportedHolder struct {
	EmbExported
	embMiddleSame
}

type embMiddleSame struct {
	EID string `json:"other"`
}

type embDupX struct {
	Q string `json:"q"`
}

type embDupA struct{ embDupX }

type embDupB struct{ embDupX }

type embDupDepth struct {
	embDupA
	embDupB
}

type embStr string

type embNamedString struct {
	embStr
	N int `json:"n"`
}

type embIface struct {
	fmt.Stringer
	N int `json:"n"`
}

func schemaKeys(t *testing.T, v any) (props []string, required []string) {
	t.Helper()
	r := NewRegistry("t", "T", "v1")
	m := structSchema(reflect.TypeOf(v), r).(map[string]any)
	for k := range m["properties"].(map[string]any) {
		props = append(props, k)
	}
	sort.Strings(props)
	if req, ok := m["required"].([]string); ok {
		required = append(required, req...)
		sort.Strings(required)
	}
	return
}

func wireKeys(t *testing.T, v any) []string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestEmbeddedFieldsMatchEncodingJSON(t *testing.T) {
	cases := []struct {
		name string
		v    any
	}{
		{"flatten value and pointer embeds", embFlat{embBase{"a", "n"}, &embPtrBase{1}, "o"}},
		{"tagged embed is a named field", embTagged{embBase{"a", "n"}, "o"}},
		{"tag with only options still flattens", embTagOpts{embBase{"a", "n"}}},
		{"nested embeds flatten", embMid{embInner{"d"}, "m"}},
		{"shallower depth wins", embShallow{embMid{embInner{"d"}, "m"}, "top"}},
		{"same depth conflict drops both", embConflict{}},
		{"shallower tag beats deeper", embDeepDup{embMid{embInner{"d"}, "m"}, "x"}},
		{"exactly one tagged wins", embTaggedWins{embA{"1", "2"}, embTaggedX{"3"}}},
		{"same type via two parents at one depth drops fields", embDupDepth{}},
		{"embedded named string", embNamedString{embStr("s"), 1}},
		{"embedded interface", embIface{fmt.Stringer(nil), 1}},
		{"exported embed flattens", embExportedHolder{EmbExported{"e"}, embMiddleSame{"o"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			props, _ := schemaKeys(t, c.v)
			want := wireKeys(t, c.v)
			if !reflect.DeepEqual(props, want) {
				t.Fatalf("schema props %v, json.Marshal keys %v", props, want)
			}
		})
	}
}

func TestEmbeddedRequiredness(t *testing.T) {
	_, req := schemaKeys(t, embFlat{})
	want := []string{"id", "own"}
	if !reflect.DeepEqual(req, want) {
		t.Fatalf("pointer-embed fields must be optional, required=%v want %v", req, want)
	}
}

func TestTaggedEmbedRefsNamedType(t *testing.T) {
	r := NewRegistry("t", "T", "v1")
	props := structSchema(reflect.TypeOf(embTagged{}), r).(map[string]any)["properties"].(map[string]any)
	if _, ok := props["base"].(map[string]any)["$ref"]; !ok {
		t.Fatalf("tagged embed should be a $ref property, got %v", props["base"])
	}
}

func TestSameDepthConflictOneSideKept(t *testing.T) {
	props, _ := schemaKeys(t, embConflict{})
	if len(props) != 0 {
		t.Fatalf("x and y both conflict at same depth, want none, got %v", props)
	}
}
