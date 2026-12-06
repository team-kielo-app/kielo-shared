package jsonx_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/team-kielo-app/kielo-shared/jsonx"
)

type inner struct {
	Tags []string          `json:"tags"`
	Meta map[string]string `json:"meta"`
}

type Promoted struct {
	PromotedList []int `json:"promoted_list"`
}

type hiddenEmbed struct {
	HiddenList []int `json:"hidden_list"`
}

type opaqueList []string

func (o opaqueList) MarshalJSON() ([]byte, error) { return []byte(`null`), nil }

type textKey struct{ v string }

func (k textKey) MarshalText() ([]byte, error) { return []byte(k.v), nil }

type everything struct {
	Promoted
	hiddenEmbed
	*PtrEmbed
	Plain      []string             `json:"plain"`
	PlainMap   map[string]int       `json:"plain_map"`
	Omit       []string             `json:"omit,omitempty"`
	OmitZero   []string             `json:"omit_zero,omitzero"`
	OmitMap    map[string]int       `json:"omit_map,omitempty"`
	Nullable   []string             `json:"nullable" kielo:"nullable"`
	NullMap    map[string]string    `json:"null_map" kielo:"nullable,other"`
	Skipped    []string             `json:"-"`
	PtrSlice   *[]string            `json:"ptr_slice"`
	PtrMap     *map[string]string   `json:"ptr_map"`
	Bytes      []byte               `json:"bytes"`
	Raw        json.RawMessage      `json:"raw"`
	Opaque     opaqueList           `json:"opaque"`
	When       time.Time            `json:"when"`
	Inner      inner                `json:"inner"`
	InnerPtr   *inner               `json:"inner_ptr"`
	Items      []inner              `json:"items"`
	ByName     map[string]inner     `json:"by_name"`
	Matrix     [][]int              `json:"matrix"`
	Iface      any                  `json:"iface"`
	IfaceInner any                  `json:"iface_inner"`
	Arr        [2][]int             `json:"arr"`
	PtrItems   []*inner             `json:"ptr_items"`
	TextKeyed  map[textKey][]string `json:"text_keyed"`
	NilPtr     *string              `json:"nil_ptr"`
	NilIface   any                  `json:"nil_iface"`
}

type PtrEmbed struct {
	PtrEmbedList []string `json:"ptr_embed_list"`
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	return m
}

func TestEveryTagCase(t *testing.T) {
	val := everything{
		Items:      []inner{{}, {Tags: []string{"a"}}},
		ByName:     map[string]inner{"k": {}},
		Matrix:     [][]int{nil, {1}},
		IfaceInner: inner{},
		PtrItems:   []*inner{{}, nil},
		TextKeyed:  map[textKey][]string{{v: "x"}: nil},
		InnerPtr:   &inner{},
		Iface:      []string(nil),
		PtrEmbed:   &PtrEmbed{},
	}
	b, err := jsonx.Marshal(val)
	require.NoError(t, err)
	m := decode(t, b)

	assert.Equal(t, []any{}, m["plain"])
	assert.Equal(t, map[string]any{}, m["plain_map"])
	assert.NotContains(t, m, "omit")
	assert.NotContains(t, m, "omit_zero", "omitzero must keep a nil slice omitted")
	assert.NotContains(t, m, "omit_map")
	assert.Nil(t, m["nullable"])
	assert.Contains(t, m, "nullable")
	assert.Nil(t, m["null_map"])
	assert.Contains(t, m, "null_map")
	assert.NotContains(t, m, "Skipped")
	assert.NotContains(t, m, "-")
	assert.Nil(t, m["ptr_slice"])
	assert.Nil(t, m["ptr_map"])
	assert.Nil(t, m["bytes"])
	assert.Nil(t, m["raw"])
	assert.Nil(t, m["opaque"])
	assert.Equal(t, []any{}, m["promoted_list"])
	assert.Equal(t, []any{}, m["hidden_list"])
	assert.Equal(t, []any{}, m["ptr_embed_list"])
	assert.Equal(t, map[string]any{"tags": []any{}, "meta": map[string]any{}}, m["inner"])
	assert.Equal(t, map[string]any{"tags": []any{}, "meta": map[string]any{}}, m["inner_ptr"])
	assert.Equal(t, []any{
		map[string]any{"tags": []any{}, "meta": map[string]any{}},
		map[string]any{"tags": []any{"a"}, "meta": map[string]any{}},
	}, m["items"])
	assert.Equal(t, map[string]any{"k": map[string]any{"tags": []any{}, "meta": map[string]any{}}}, m["by_name"])
	assert.Equal(t, []any{[]any{}, []any{float64(1)}}, m["matrix"])
	assert.Equal(t, []any{}, m["iface"])
	assert.Equal(t, map[string]any{"tags": []any{}, "meta": map[string]any{}}, m["iface_inner"])
	assert.Equal(t, []any{[]any{}, []any{}}, m["arr"])
	assert.Equal(t, []any{map[string]any{"tags": []any{}, "meta": map[string]any{}}, nil}, m["ptr_items"])
	assert.Equal(t, map[string]any{"x": []any{}}, m["text_keyed"])
	assert.Nil(t, m["nil_ptr"])
	assert.Nil(t, m["nil_iface"])
	assert.Equal(t, "0001-01-01T00:00:00Z", m["when"])
}

func TestTopLevelAndWrappers(t *testing.T) {
	cases := map[string]struct {
		in   any
		want string
	}{
		"nil slice":        {[]string(nil), `[]`},
		"nil map":          {map[string]int(nil), `{}`},
		"nil interface":    {nil, `null`},
		"nil pointer":      {(*inner)(nil), `null`},
		"nil bytes":        {[]byte(nil), `null`},
		"envelope":         {map[string]any{"data": []int(nil)}, `{"data":[]}`},
		"struct by value":  {inner{}, `{"tags":[],"meta":{}}`},
		"struct by ptr":    {&inner{}, `{"tags":[],"meta":{}}`},
		"scalar":           {42, `42`},
		"string with null": {"null", `"null"`},
		"nonnil kept":      {inner{Tags: []string{"a"}, Meta: map[string]string{"b": "c"}}, `{"tags":["a"],"meta":{"b":"c"}}`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			b, err := jsonx.Marshal(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(b))
		})
	}
}

func TestMarshalErrorPropagates(t *testing.T) {
	_, err := jsonx.Marshal(map[string]any{"c": make(chan int)})
	require.Error(t, err)
}

func TestEncodeMatchesEncoderFraming(t *testing.T) {
	var got, want bytes.Buffer
	require.NoError(t, jsonx.Encode(&got, map[string]any{"a": 1, "html": "<b>"}))
	require.NoError(t, json.NewEncoder(&want).Encode(map[string]any{"a": 1, "html": "<b>"}))
	assert.Equal(t, want.String(), got.String())

	got.Reset()
	want.Reset()
	enc := json.NewEncoder(&want)
	enc.SetIndent("", "  ")
	require.NoError(t, enc.Encode(inner{Tags: []string{"a"}, Meta: map[string]string{}}))
	require.NoError(t, jsonx.Encode(&got, inner{Tags: []string{"a"}}, "  "))
	assert.Equal(t, want.String(), got.String())
}

func TestEchoSerializer(t *testing.T) {
	e := echo.New()
	e.JSONSerializer = jsonx.Serializer{}
	e.GET("/x", func(c echo.Context) error { return c.JSON(http.StatusOK, map[string]any{"data": inner{}}) })
	e.GET("/pretty", func(c echo.Context) error { return c.JSONPretty(http.StatusOK, inner{}, "  ") })
	e.GET("/bad", func(c echo.Context) error { return c.JSON(http.StatusOK, make(chan int)) })
	e.POST("/in", func(c echo.Context) error {
		var in inner
		if err := c.Bind(&in); err != nil {
			return err
		}
		return c.JSON(http.StatusOK, in)
	})

	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	assert.Equal(t, `{"data":{"tags":[],"meta":{}}}`+"\n", rec.Body.String())
	assert.Equal(t, echo.MIMEApplicationJSON, rec.Header().Get(echo.HeaderContentType))

	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pretty", nil))
	assert.Equal(t, "{\n  \"tags\": [],\n  \"meta\": {}\n}\n", rec.Body.String())

	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bad", nil))
	assert.Equal(t, http.StatusInternalServerError, rec.Code, "an encode error must reach the error handler uncommitted")

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/in", strings.NewReader(`{"tags":"nope"}`))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	e.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "Deserialize keeps echo's default 400 mapping")
}

func TestNormalizeNeverMutatesInput(t *testing.T) {
	shared := everything{
		Items:    []inner{{}, {Tags: []string{"a"}}},
		ByName:   map[string]inner{"k": {}},
		Matrix:   [][]int{nil, {1}},
		InnerPtr: &inner{},
		PtrItems: []*inner{{}},
		Iface:    []string(nil),
		PtrEmbed: &PtrEmbed{},
	}
	snapshot := func() string { return deepDump(reflect.ValueOf(&shared).Elem()) }
	before := snapshot()
	done := make(chan struct{})
	for i := 0; i < 16; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 200; j++ {
				b, err := jsonx.Marshal(shared)
				if err != nil || !bytes.Contains(b, []byte(`"plain":[]`)) {
					t.Errorf("unexpected marshal result %v %s", err, b)
					return
				}
				if _, err := jsonx.Marshal(&shared); err != nil {
					t.Errorf("marshal ptr: %v", err)
					return
				}
			}
		}()
	}
	for i := 0; i < 16; i++ {
		<-done
	}
	assert.Equal(t, before, snapshot())
	assert.Nil(t, shared.Plain)
	assert.Nil(t, shared.Items[0].Tags)
	assert.Nil(t, shared.InnerPtr.Tags)
	assert.Nil(t, shared.ByName["k"].Tags)
	assert.Nil(t, shared.Matrix[0])
	assert.Nil(t, shared.PtrItems[0].Meta)
	assert.Nil(t, shared.PtrEmbed.PtrEmbedList)
}

func TestNonNil(t *testing.T) {
	assert.NotNil(t, jsonx.NonNil([]int(nil)))
	assert.NotNil(t, jsonx.NonNil(map[string]int(nil)))
	assert.Equal(t, []int{1}, jsonx.NonNil([]int{1}))
	assert.Equal(t, []any{}, jsonx.NonNil(any([]any(nil))))
	assert.Nil(t, jsonx.NonNil([]byte(nil)))
	assert.Equal(t, 3, jsonx.NonNil(3))
	assert.Equal(t, inner{}, jsonx.NonNil(inner{}))
}

func TestJSONStringContainingNullStillByteIdentical(t *testing.T) {
	v := map[string]any{"s": "a null here", "n": nil}
	want, err := json.Marshal(v)
	require.NoError(t, err)
	got, err := jsonx.Marshal(v)
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got))
}
