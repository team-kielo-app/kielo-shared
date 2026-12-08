package spectest

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/team-kielo-app/kielo-shared/envelope"
	"github.com/team-kielo-app/kielo-shared/openapi"
	"github.com/team-kielo-app/kielo-shared/pagination"
)

type okBody struct {
	Name string `json:"name"`
}

type pageBody struct {
	Items []string `json:"items"`
}

type optItems struct {
	Items []string `json:"items,omitempty"`
}

func noop(c echo.Context) error { return nil }

func newApp(t *testing.T) (*echo.Echo, *openapi.Registry) {
	t.Helper()
	e := echo.New()
	reg := openapi.NewRegistry("svc", "Svc", "test")
	g := e.Group("/api/v3")
	envelope.Mark(g)
	w := openapi.NewWrapper(reg, g, "/api/v3")
	w.GET("/ok", noop, openapi.Route{Response: okBody{}})
	w.GET("/items/{id}", noop, openapi.Route{Response: pagination.CursorPage[okBody]{}, PathParams: []openapi.ParamSpec{{Name: "id", In: "path", Type: "string", Required: true}}})
	w.GET("/mixed", noop, openapi.Route{Response: optItems{}})
	w.POST("/none", noop, openapi.Route{})
	e.GET("/health", noop)
	e.GET("/metrics", noop)
	return e, reg
}

func kinds(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Check+"|"+f.Op+"|"+f.Kind)
	}
	return out
}

func TestCleanAppHasNoFindings(t *testing.T) {
	e, reg := newApp(t)
	fs, err := Findings(e, reg, Options{})
	require.NoError(t, err)
	assert.Empty(t, kinds(fs))
}

func TestParityBothDirections(t *testing.T) {
	e, reg := newApp(t)
	e.GET("/api/v3/inline/:slug", noop)
	reg.Record(http.MethodGet, "/api/v3/ghost", openapi.Route{Response: okBody{}})
	fs, err := Findings(e, reg, Options{})
	require.NoError(t, err)
	assert.Equal(t, []string{
		"parity|GET /api/v3/ghost|spec-op-without-route",
		"parity|GET /api/v3/inline/{slug}|route-not-in-spec",
	}, kinds(fs))

	fs, err = Findings(e, reg, Options{Allow: []string{"/api/v3/inline", "GET /api/v3/ghost"}})
	require.NoError(t, err)
	assert.Empty(t, fs)
}

func TestParitySpecPrefix(t *testing.T) {
	e := echo.New()
	e.GET("/api/v3/a", noop)
	s, err := ParseSpec([]byte(`{"paths":{"/a":{"get":{"responses":{"400":{}}}}}}`))
	require.NoError(t, err)
	assert.NotEmpty(t, CheckParity(e, s, nil, ""))
	assert.Empty(t, CheckParity(e, s, nil, "/api/v3"))
}

func TestTypedResponses(t *testing.T) {
	e, reg := newApp(t)
	w := openapi.NewWrapper(reg, e.Group("/other"), "/other")
	w.GET("/untyped", noop, openapi.Route{UntypedResponse: true})
	w.GET("/bin", noop, openapi.Route{BinaryResponse: true})
	w.POST("/accepted", noop, openapi.Route{SuccessStatus: 202})
	raw, err := reg.MarshalJSON()
	require.NoError(t, err)
	s, err := ParseSpec(raw)
	require.NoError(t, err)
	assert.Equal(t, []string{"typed-response|GET /other/untyped|untyped-success"}, kinds(CheckTypedResponses(s)))
}

func TestEnvelopeExplicitSingletonOverCanonicalKey(t *testing.T) {
	e, reg := newApp(t)
	g := e.Group("/self")
	envelope.Mark(g)
	w := openapi.NewWrapper(reg, g, "/self")
	w.GET("/page", noop, openapi.Route{Response: pagination.Singleton[pageBody]{}})
	w.GET("/plain", noop, openapi.Route{Response: pagination.Singleton[okBody]{}})
	fs, err := Findings(e, reg, Options{})
	require.NoError(t, err)
	assert.Equal(t, []string{"envelope|GET /self/page|explicit-singleton-over-canonical-key"}, kinds(fs))
}

func TestEnvelopeSelfEnveloped(t *testing.T) {
	e, reg := newApp(t)
	g := e.Group("/self")
	envelope.Mark(g)
	w := openapi.NewWrapper(reg, g, "/self")
	w.GET("/page", noop, openapi.Route{Response: pagination.Singleton[pageBody]{}, SelfEnveloped: true})
	w.GET("/plain", noop, openapi.Route{Response: pagination.Singleton[okBody]{}, SelfEnveloped: true})
	w.GET("/bare", noop, openapi.Route{Response: okBody{}, SelfEnveloped: true})
	fs, err := Findings(e, reg, Options{})
	require.NoError(t, err)
	assert.Equal(t, []string{"envelope|GET /self/bare|self-enveloped-not-singleton"}, kinds(fs))
}

func TestSelfEnvelopedLeavesSpecUnchanged(t *testing.T) {
	spec := func(self bool) string {
		e, reg := newApp(t)
		g := e.Group("/self")
		envelope.Mark(g)
		w := openapi.NewWrapper(reg, g, "/self")
		w.GET("/page", noop, openapi.Route{Response: pagination.Singleton[pageBody]{}, SelfEnveloped: self})
		raw, err := reg.MarshalJSON()
		require.NoError(t, err)
		return string(raw)
	}
	assert.Equal(t, spec(false), spec(true))
}

func TestEnvelopeRuleOnHandWrittenSpecs(t *testing.T) {
	spec := func(schema string) *Spec {
		s, err := ParseSpec([]byte(fmt.Sprintf(`{"paths":{"/x":{"get":{"responses":{"200":{"content":{"application/json":{"schema":%s}}},"400":{}}}}},
"components":{"schemas":{
 "Plain":{"type":"object","properties":{"a":{"type":"string"}}},
 "Page":{"type":"object","properties":{"items":{"type":"array"}},"required":["items"]},
 "Opt":{"type":"object","properties":{"items":{"type":"array"}}},
 "Singleton[Plain]":{"type":"object","properties":{"data":{"$ref":"#/components/schemas/Plain"}},"required":["data"]}}}}`, schema)))
		require.NoError(t, err)
		return s
	}
	on := func(string, string) bool { return true }
	cases := map[string]string{
		`{"$ref":"#/components/schemas/Plain"}`:                                                              "bare-would-be-wrapped",
		`{"type":"array","items":{"type":"string"}}`:                                                         "bare-would-be-wrapped",
		`{"$ref":"#/components/schemas/Opt"}`:                                                                "bare-but-canonical-key-optional",
		`{"$ref":"#/components/schemas/Page"}`:                                                               "",
		`{"$ref":"#/components/schemas/Singleton[Plain]"}`:                                                   "",
		`{"anyOf":[{"$ref":"#/components/schemas/Singleton[Plain]"},{"$ref":"#/components/schemas/Plain"}]}`: "anyof-without-optional-canonical-key",
		`{}`: "",
	}
	for schema, want := range cases {
		fs := CheckEnvelope(spec(schema), on)
		if want == "" {
			assert.Empty(t, fs, schema)
			continue
		}
		require.Len(t, fs, 1, schema)
		assert.Equal(t, want, fs[0].Kind, schema)
		assert.Empty(t, CheckEnvelope(spec(schema), func(string, string) bool { return false }), "off-group ops are not checked")
	}
}

func TestErrorResponses(t *testing.T) {
	s, err := ParseSpec([]byte(`{"paths":{"/a":{"get":{"responses":{"200":{}}},"post":{"responses":{"200":{},"default":{}}}},"/b":{"get":{"responses":{"200":{},"404":{}}}}}}`))
	require.NoError(t, err)
	assert.Equal(t, []string{"error-responses|GET /a|no-error-response"}, kinds(CheckErrorResponses(s)))
}

type rec struct {
	testing.TB
	errs []string
}

func (r *rec) Errorf(f string, a ...any) { r.errs = append(r.errs, fmt.Sprintf(f, a...)) }

func finding(op string) Finding { return Finding{NameTyped, op, "untyped-success", ""} }

func TestBaselineRatchet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "baseline.json")
	old := []Finding{finding("GET /a"), finding("GET /b")}

	t.Setenv("CI", "")
	t.Setenv("SPECTEST_UPDATE", "1")
	AssertBaseline(t, path, old)
	t.Setenv("SPECTEST_UPDATE", "")

	r := &rec{TB: t}
	AssertBaseline(r, path, old)
	assert.Empty(t, r.errs, "same findings pass")

	r = &rec{TB: t}
	AssertBaseline(r, path, append(old, finding("GET /c")))
	require.Len(t, r.errs, 1)
	assert.Contains(t, r.errs[0], "NEW")
	assert.Contains(t, r.errs[0], "GET /c")
	assert.Contains(t, r.errs[0], "-spectest.update")

	r = &rec{TB: t}
	AssertBaseline(r, path, old[:1])
	require.Len(t, r.errs, 1)
	assert.Contains(t, r.errs[0], "STALE")
	assert.Contains(t, r.errs[0], "GET /b")
}

func TestBaselineReasonRequiredAndPreservedOnUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	f := Finding{NameEnvelope, "GET /s", ReasonRequiredKind, ""}

	t.Setenv("CI", "")
	t.Setenv("SPECTEST_UPDATE", "1")
	AssertBaseline(t, path, []Finding{f})
	t.Setenv("SPECTEST_UPDATE", "")

	r := &rec{TB: t}
	AssertBaseline(r, path, []Finding{f})
	require.Len(t, r.errs, 1)
	assert.Contains(t, r.errs[0], "REASON")

	b, err := LoadBaseline(path)
	require.NoError(t, err)
	b.Entries[0].Reason = "handler wraps itself"
	require.NoError(t, b.Save(path))

	r = &rec{TB: t}
	AssertBaseline(r, path, []Finding{f})
	assert.Empty(t, r.errs)

	t.Setenv("CI", "")
	t.Setenv("SPECTEST_UPDATE", "1")
	AssertBaseline(t, path, []Finding{f, finding("GET /z")})
	b, err = LoadBaseline(path)
	require.NoError(t, err)
	require.Len(t, b.Entries, 2)
	assert.True(t, strings.Contains(b.Entries[0].Reason+b.Entries[1].Reason, "handler wraps itself"))
}

func TestRunEndToEnd(t *testing.T) {
	e, reg := newApp(t)
	path := filepath.Join(t.TempDir(), "baseline.json")
	Run(t, e, reg, path, Options{})
	e.GET("/api/v3/new", noop)
	r := &rec{TB: t}
	Run(r, e, reg, path, Options{})
	require.Len(t, r.errs, 1)
	assert.Contains(t, r.errs[0], "route-not-in-spec")
}

func TestAllowMatchesSegmentBoundaryOnly(t *testing.T) {
	e, reg := newApp(t)
	e.GET("/livekit/sessions", noop)
	e.GET("/readyz", noop)
	e.GET("/live/ping", noop)
	fs, err := Findings(e, reg, Options{})
	require.NoError(t, err)
	assert.Equal(t, []string{"parity|GET /livekit/sessions|route-not-in-spec"}, kinds(fs))
}

func TestUpdateWritesOneEntryPerKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "b.json")
	t.Setenv("CI", "")
	t.Setenv("SPECTEST_UPDATE", "1")
	dup := Finding{NameTyped, "GET /x", "untyped-success", "200 has no schema"}
	AssertBaseline(t, path, []Finding{dup, dup})
	b, err := LoadBaseline(path)
	require.NoError(t, err)
	assert.Len(t, b.Entries, 1)
}

func TestUpdateRefusedInCI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	t.Setenv("CI", "true")
	t.Setenv("SPECTEST_UPDATE", "1")
	r := &rec{TB: t}
	AssertBaseline(r, path, []Finding{finding("GET /x")})
	require.Len(t, r.errs, 1)
	assert.Contains(t, r.errs[0], "CI")
	_, err := os.Stat(path)
	assert.True(t, os.IsNotExist(err))
}

type nullBody struct {
	Items    []string          `json:"items"`
	Lookup   map[string]string `json:"lookup"`
	Optional []string          `json:"optional" kielo:"nullable"`
	Maybe    *string           `json:"maybe"`
	Payload  []byte            `json:"payload"`
	Nested   struct {
		Raw []byte `json:"raw"`
	} `json:"nested"`
}

func TestNullsOnWireFlagsOnlyWhatJSONXCannotFix(t *testing.T) {
	e := echo.New()
	reg := openapi.NewRegistry("svc", "Svc", "test")
	w := openapi.NewWrapper(reg, e.Group("/api/v3"), "/api/v3")
	w.GET("/n", noop, openapi.Route{Response: pagination.Singleton[nullBody]{}})

	fs := CheckNulls(reg)
	assert.Equal(t, []string{
		"nulls-on-wire|spectest.nullBody.nested.raw|null-on-wire",
		"nulls-on-wire|spectest.nullBody.payload|null-on-wire",
	}, kinds(fs), "nil slices and maps, nullable-tagged and pointer fields are fine; nil []byte is not")

	all, err := Findings(e, reg, Options{})
	require.NoError(t, err)
	assert.Contains(t, kinds(all), "nulls-on-wire|spectest.nullBody.payload|null-on-wire")
}

func TestNullsOnWireCleanForOrdinaryBodies(t *testing.T) {
	_, reg := newApp(t)
	assert.Empty(t, CheckNulls(reg))
}
