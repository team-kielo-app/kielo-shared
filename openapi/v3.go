// Package openapi: a typed Echo wrapper that registers routes and emits an
// OpenAPI 3.1 spec for /api/v3 endpoints.
//
// Why this lives in kielo-shared:
//
// Each service that participates in the v3 surface registers its routes
// through this wrapper instead of bare `e.GET(...)`. The wrapper:
//
//  1. Calls the underlying Echo registration (so the route is live).
//  2. Captures path / method / params / request-body type / response type
//     in an in-memory registry.
//  3. Emits an OpenAPI 3.1 JSON document on demand
//     (`spec.MarshalJSON()` or `WriteSpecToFile()`).
//
// On startup, each service writes its spec to docs/api/v3/<service>.json.
// A repo-level merge tool (scripts/api-audit/merge-openapi.sh) combines
// them into docs/api/v3/openapi.json — the artifact the mobile/admin
// codegen consumes.
//
// Why a custom wrapper (vs swaggo annotations or oapi-codegen):
//
//   - swaggo: parses Go struct tags + comment annotations. Comments drift
//     from code; the generated spec is post-hoc and easy to forget.
//   - oapi-codegen: spec-first. We'd hand-author YAML/JSON for 730+
//     endpoints, which is the problem we're trying to escape.
//   - Custom typed wrapper: code IS the spec. Registering a route with the
//     wrong shape fails at compile time. The spec is a derived artifact
//     we never hand-edit.
//
// Scope guard: this wrapper is intentionally minimal. It covers v3
// endpoints' shape (path + method + params + bodies + responses + error
// envelope). It does NOT auto-generate examples, multipart/form, file
// uploads, or websocket — those land if and when v3 gets a use case.
package openapi

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/labstack/echo/v4"

	"github.com/team-kielo-app/kielo-shared/envelope"
)

// Registry collects every v3 route registered through Wrapper. There's
// one Registry per service; Service() and Title() are stamped into the
// emitted spec.
type Registry struct {
	mu      sync.Mutex
	service string
	title   string
	version string
	routes  []routeEntry
	schemas map[string]any // by schema name; populated lazily on use
	// typeNames/nameOwners disambiguate distinct Go types that share a
	// bare name (e.g. two `Morphology` structs in different packages).
	// The first type to claim a bare name keeps it; later different
	// types get a package-qualified name unless structurally identical.
	typeNames  map[reflect.Type]string
	nameOwners map[string]reflect.Type
	// onWire holds the struct types some response can encode (see
	// responseReachable); computed at the start of MarshalJSON.
	onWire map[reflect.Type]bool
}

type routeEntry struct {
	method          string
	path            string
	summary         string
	description     string
	tag             string
	pathParams      []paramSpec
	queryParams     []paramSpec
	headerParams    []paramSpec
	requestBody     any // value of struct type (zero); nil if no body
	multipartBody   any // zero struct with `form` tags; nil if not multipart
	binaryRequest   []string
	responseBody    any   // zero value of response struct
	acceptedBody    any   // optional zero value for an additional typed 202 response
	untypedResponse bool  // true if route returns JSON but the schema is upstream-owned
	binaryResponse  bool  // true if route streams binary (application/octet-stream)
	wsMessages      any   // server-to-client frame type of a WebSocket route
	successStatus   int   // explicit 2xx status; zero keeps the body-derived default
	alsoSuccess     []int // further 2xx statuses the handler returns with the same body
	errorCodes      []int // additional non-2xx HTTP codes documented
	errorBodies     map[int]any
	enveloped       bool // registered on a group behind SingletonEnvelopeWrapper
	selfEnveloped   bool // handler wraps its own body in {"data": ...}; Response is the explicit Singleton
}

type paramSpec struct {
	Name        string
	In          string // "path" | "query" | "header"
	Type        string // "string" | "integer" | ...
	Required    bool
	Description string
}

// NewRegistry creates a fresh registry for one service.
//
// title is the human-readable service name; version typically tracks
// the service's git tag or semver. Both surface in the OpenAPI `info`
// block.
func NewRegistry(service, title, version string) *Registry {
	return &Registry{
		service: service,
		title:   title,
		version: version,
		schemas: map[string]any{},
	}
}

// Wrapper bundles a Registry with an Echo group so service authors can
// register v3 routes through it directly:
//
//	v3 := openapi.NewWrapper(reg, e.Group("/api/v3", auth))
//	v3.GET("/me/notifications", h.GetMyNotificationsV3, openapi.Route{
//	    Summary:      "List my notifications",
//	    Tag:          "notifications",
//	    QueryParams:  []openapi.ParamSpec{{Name: "cursor", In: "query", Type: "string"}, {Name: "page_size", In: "query", Type: "integer"}},
//	    Response:     pagination.CursorPage[models.UserNotification]{},
//	})
type Wrapper struct {
	reg    *Registry
	group  *echo.Group
	prefix string // duplicated from group.Prefix so we can record full paths;
	// echo doesn't export the prefix.
}

// NewWrapper takes the group AND its prefix string explicitly. Pass the
// SAME prefix you used when calling e.Group(prefix, ...) — typically
// "/api/v3". Only this prefix lands in the spec; the group does the
// runtime routing.
func NewWrapper(reg *Registry, group *echo.Group, prefix string) *Wrapper {
	return &Wrapper{reg: reg, group: group, prefix: prefix}
}

// Route is the metadata captured per registration. Fields not relevant
// for a particular method (e.g. RequestBody on GET) are ignored.
type Route struct {
	Summary     string
	Description string
	Tag         string

	// Path params are inferred from the {…} placeholders in the path
	// string and validated against the supplied PathParams (so a typo
	// in either is caught at boot). Each entry also carries a type and
	// description for the spec.
	PathParams   []ParamSpec
	QueryParams  []ParamSpec
	HeaderParams []ParamSpec

	// RequestBody is a zero-value of the request struct (e.g.
	// `models.UpdateProfileRequest{}`). Use nil for GET/DELETE.
	RequestBody any

	// MultipartBody is a zero-value struct describing a multipart/form-data
	// request body. Fields are named by `form:"name[,required]"` tags; fields
	// typed *multipart.FileHeader or []byte render as `type: string,
	// format: binary`, so the generated client takes a Blob/File. Mutually
	// exclusive with RequestBody and BinaryRequest.
	MultipartBody any

	// BinaryRequest lists the content types of a raw binary request body
	// (e.g. "image/png", "application/octet-stream"); each renders as
	// `schema: {type: string, format: binary}`. An empty entry means
	// application/octet-stream.
	BinaryRequest []string

	// Response is a zero-value of the success response struct.
	// pagination.CursorPage[T]{} for lists, pagination.Singleton[T]{} for
	// singletons. On a group behind the singleton envelope wrapper (see
	// middleware.UseSingletonEnvelope) a bare T{}, slice or map is emitted as
	// Singleton[T], because that is what the wrapper puts on the wire; a type
	// with a top-level data, items or error key is emitted as declared.
	Response any

	// AcceptedResponse documents an additional typed 202 response for routes
	// that can either complete synchronously with Response or return an async
	// handoff payload. Leave nil when 202 is not part of the route contract.
	AcceptedResponse any

	// UntypedResponse marks routes that return JSON but whose schema
	// lives in an upstream service that mobile-bff does not import.
	// When true (and Response is nil), the spec emits "200: application/json"
	// with an empty schema instead of falsely advertising "204 No Content".
	// Prefer Response: <typed>{} whenever the type is reachable; reach for
	// this flag only for proxy passthrough where mirroring upstream types
	// would be churn or duplication.
	UntypedResponse bool

	// BinaryResponse marks routes that stream binary bodies (file
	// downloads, video streams, audio TTS). When true (and Response is
	// nil), the spec emits "200: application/octet-stream" with
	// `schema: {type: string, format: binary}` so @hey-api/openapi-ts
	// generates a SDK fn that returns a Blob/ArrayBuffer instead of
	// trying to JSON.parse the body. Prefer this over UntypedResponse
	// for endpoints that c.Stream() or http.ServeContent() so the
	// generated client doesn't crash on non-JSON bytes.
	BinaryResponse bool

	// WebSocketMessages marks a route that upgrades to a WebSocket and names
	// the server-to-client frames: a zero struct, or a pointer to a union
	// interface registered with RegisterUnion ((*Frame)(nil)). The handshake
	// answers 101 Switching Protocols with no body, so the spec emits only a
	// "101" response whose application/json schema describes each text frame
	// (OpenAPI has no WebSocket construct); no 2xx is declared. Put the
	// client-to-server frames in Description. Ignored when Response, Binary
	// or Untyped is set.
	WebSocketMessages any

	// SelfEnveloped marks a route behind SingletonEnvelopeWrapper whose handler
	// writes the {"data": ...} envelope itself, with Response declared as
	// pagination.Singleton[T]{}. The wrapper leaves such a body alone because it
	// already has a top-level data key, so the spec documents Response as
	// declared. spectest accepts an explicit Singleton over a body with an
	// always-present data/items/error key on these routes (and only these), and
	// reports a self-enveloped route whose Response is not a Singleton.
	SelfEnveloped bool

	// SuccessStatus overrides the default success code inferred from the
	// response shape (200 with a body, 204 without one).
	SuccessStatus int

	// AlsoSuccessStatuses lists further 2xx codes the handler returns with the
	// same body as the primary success, e.g. a register that answers 201 for a
	// new account and 200 for one that already exists. The primary stays
	// SuccessStatus (or the body-derived default); a code equal to it is
	// ignored and a code outside 200-299 panics at registration.
	AlsoSuccessStatuses []int

	// ErrorCodes are HTTP codes (besides 200/201/204 implied by the
	// method) that the handler can return. The canonical error envelope
	// is auto-documented for each.
	ErrorCodes []int

	// ErrorResponses documents non-2xx responses that carry a typed body
	// (e.g. a 409 whose body names the conflicting resource). The value is a
	// zero-value struct, like Response. A code listed here replaces the
	// canonical-envelope entry the same code would otherwise get from
	// ErrorCodes or the 400/401/500 defaults. Codes outside 400-599 panic at
	// registration, like the other programmer errors in this wrapper.
	ErrorResponses map[int]any
}

type ParamSpec struct {
	Name        string
	In          string // "path" | "query" | "header"
	Type        string // "string" | "integer" | "boolean"
	Required    bool
	Description string
}

// Per-method registration. The variadic Route argument is required (callers
// always pass exactly one) but typed as variadic so per-route middleware
// can be threaded as the last parameters and still keep the spec metadata
// at a fixed position. The implementation only consults route[0]; passing
// none is a programmer error and panics in register().
func (w *Wrapper) GET(path string, h echo.HandlerFunc, route Route, mw ...echo.MiddlewareFunc) *echo.Route {
	return w.register("GET", path, h, route, mw)
}
func (w *Wrapper) POST(path string, h echo.HandlerFunc, route Route, mw ...echo.MiddlewareFunc) *echo.Route {
	return w.register("POST", path, h, route, mw)
}
func (w *Wrapper) PUT(path string, h echo.HandlerFunc, route Route, mw ...echo.MiddlewareFunc) *echo.Route {
	return w.register("PUT", path, h, route, mw)
}
func (w *Wrapper) PATCH(path string, h echo.HandlerFunc, route Route, mw ...echo.MiddlewareFunc) *echo.Route {
	return w.register("PATCH", path, h, route, mw)
}
func (w *Wrapper) DELETE(path string, h echo.HandlerFunc, route Route, mw ...echo.MiddlewareFunc) *echo.Route {
	return w.register("DELETE", path, h, route, mw)
}

func (w *Wrapper) register(method, path string, h echo.HandlerFunc, route Route, mw []echo.MiddlewareFunc) *echo.Route {
	// Wire the Echo route immediately. The wrapper is intentionally
	// transparent — registering through it doesn't change runtime
	// behavior, only adds the spec capture.
	//
	// Path syntax bridge: callers pass OAS-style `{name}` placeholders
	// (because the spec uses that form). Echo's router only recognizes
	// `:name` placeholders — `{name}` is treated as a literal segment,
	// so a registration like `/users/{user_id}/profile` matched against
	// `/users/abc-123/profile` would 404 silently. Convert at the edge so
	// callers don't have to remember two syntaxes.
	echoPath := echoPathFromOAS(path)
	var er *echo.Route
	switch method {
	case "GET":
		er = w.group.GET(echoPath, h, mw...)
	case "POST":
		er = w.group.POST(echoPath, h, mw...)
	case "PUT":
		er = w.group.PUT(echoPath, h, mw...)
	case "PATCH":
		er = w.group.PATCH(echoPath, h, mw...)
	case "DELETE":
		er = w.group.DELETE(echoPath, h, mw...)
	}

	w.reg.mu.Lock()
	defer w.reg.mu.Unlock()
	entry := newRouteEntry(method, w.prefix+path, route)
	entry.enveloped = envelope.IsMarked(w.group)
	w.reg.routes = append(w.reg.routes, entry)
	return er
}

// Record adds a routeEntry to the Registry WITHOUT wiring an
// Echo handler. Use this when the runtime router isn't Echo (e.g.
// kielo-convo go_orchestrator uses chi) and the spec capture has
// to happen separately from route registration.
//
// path uses OAS-canonical {name} placeholders. method is uppercase
// (GET/POST/PUT/PATCH/DELETE). The route is appended to the registry's
// routes slice under the registry mutex.
//
// Callers should register the actual handler with their own router
// (chi, gorilla, net/http) using whatever path syntax that router
// expects. The spec emit goes through the registry; the runtime
// routing is the caller's responsibility.
func (r *Registry) Record(method, path string, route Route) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.routes = append(r.routes, newRouteEntry(method, path, route))
}

func newRouteEntry(method, path string, route Route) routeEntry {
	validateRequestBodies(method, path, route)
	for code := range route.ErrorResponses {
		if code < 400 || code > 599 {
			panic(fmt.Sprintf("openapi: %s %s: ErrorResponses code %d is not a 4xx/5xx status", method, path, code))
		}
	}
	for _, code := range route.AlsoSuccessStatuses {
		if code < 200 || code > 299 {
			panic(fmt.Sprintf("openapi: %s %s: AlsoSuccessStatuses code %d is not a 2xx status", method, path, code))
		}
	}
	return routeEntry{
		method:          method,
		path:            path,
		summary:         route.Summary,
		description:     route.Description,
		tag:             route.Tag,
		pathParams:      toParamSpecs(route.PathParams),
		queryParams:     toParamSpecs(route.QueryParams),
		headerParams:    toParamSpecs(route.HeaderParams),
		requestBody:     route.RequestBody,
		multipartBody:   route.MultipartBody,
		binaryRequest:   route.BinaryRequest,
		responseBody:    route.Response,
		acceptedBody:    route.AcceptedResponse,
		untypedResponse: route.UntypedResponse,
		binaryResponse:  route.BinaryResponse,
		wsMessages:      route.WebSocketMessages,
		successStatus:   route.SuccessStatus,
		alsoSuccess:     route.AlsoSuccessStatuses,
		errorCodes:      route.ErrorCodes,
		errorBodies:     route.ErrorResponses,
		selfEnveloped:   route.SelfEnveloped,
	}
}

// echoPathFromOAS converts an OAS-style path with `{name}` placeholders
// into Echo's `:name` placeholder form. Both syntaxes coexist in this
// codebase: the spec is OAS-canonical (per ADR-004 §1), Echo's router is
// `:name`-only. Run on every register call so the spec stays clean while
// Echo's tree gets the right placeholder kind.
//
// Edge cases handled:
//   - Non-placeholder braces (e.g. literal "{abc}" inside a path component)
//     would never appear in our routes, but the conversion is a single
//     pass so any sequence of non-`/` chars between `{` and `}` becomes
//     `:<chars>`. If a future route really needs a literal `{`, it can be
//     escaped at the call site.
func echoPathFromOAS(p string) string {
	out := make([]byte, 0, len(p))
	for i := 0; i < len(p); i++ {
		if p[i] != '{' {
			out = append(out, p[i])
			continue
		}
		j := i + 1
		for j < len(p) && p[j] != '}' && p[j] != '/' {
			j++
		}
		if j < len(p) && p[j] == '}' {
			out = append(out, ':')
			out = append(out, p[i+1:j]...)
			i = j
			continue
		}
		// Unmatched `{` — pass through verbatim. Won't happen in our
		// routes; cheap to be defensive.
		out = append(out, p[i])
	}
	return string(out)
}

func toParamSpecs(in []ParamSpec) []paramSpec {
	out := make([]paramSpec, len(in))
	for i, p := range in {
		out[i] = paramSpec(p)
	}
	return out
}

// MarshalJSON emits the captured routes as an OpenAPI 3.1 JSON document.
//
// The document is a minimal but valid OAS 3.1 spec: paths + components +
// info. Servers / security blocks are left for the merge step (which has
// repo-wide context the per-service spec doesn't).
func (r *Registry) MarshalJSON() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.onWire = r.responseReachable()

	// Collect schemas by walking every request/response struct.
	for _, rt := range r.routes {
		if rt.requestBody != nil {
			r.collectSchema(rt.requestBody)
		}
		if rt.responseBody != nil {
			r.collectSchema(rt.responseBody)
		}
		if rt.acceptedBody != nil {
			r.collectSchema(rt.acceptedBody)
		}
		if rt.wsMessages != nil {
			r.collectSchema(rt.wsMessages)
		}
		for _, body := range rt.errorBodies {
			r.collectSchema(body)
		}
	}

	doc := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":   r.title,
			"version": r.version,
			"description": fmt.Sprintf(
				"OpenAPI 3.1 spec for the /api/v3 surface of %s. "+
					"Auto-generated from typed route registrations — do not "+
					"hand-edit. Source: kielo-shared/openapi.",
				r.service,
			),
		},
		"paths": r.buildPaths(),
		"components": map[string]any{
			"schemas":   r.buildSchemas(),
			"responses": canonicalErrorResponses(),
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func (r *Registry) buildPaths() map[string]any {
	paths := map[string]any{}
	// Group routes by path so multiple methods on the same path produce
	// one path-item with multiple operations (the OpenAPI shape).
	byPath := map[string][]routeEntry{}
	for _, rt := range r.routes {
		byPath[rt.path] = append(byPath[rt.path], rt)
	}
	for p, entries := range byPath {
		item := map[string]any{}
		for _, rt := range entries {
			item[strings.ToLower(rt.method)] = r.operationDoc(rt)
		}
		paths[p] = item
	}
	return paths
}

func (r *Registry) operationDoc(rt routeEntry) map[string]any {
	op := map[string]any{
		"summary":     rt.summary,
		"description": rt.description,
		"operationId": opID(rt.method, rt.path),
	}
	if rt.tag != "" {
		op["tags"] = []string{rt.tag}
	}

	var params []any
	for _, p := range rt.pathParams {
		params = append(params, paramDoc(p, true))
	}
	for _, p := range rt.queryParams {
		params = append(params, paramDoc(p, p.Required))
	}
	for _, p := range rt.headerParams {
		params = append(params, paramDoc(p, p.Required))
	}
	if len(params) > 0 {
		op["parameters"] = params
	}

	if body := r.requestBodyDoc(rt); body != nil {
		op["requestBody"] = body
	}

	op["responses"] = r.responsesDoc(rt)

	return op
}

// responsesDoc renders the OpenAPI responses object for a route: the success
// response (typed body, binary stream, upstream-owned JSON, or no-content) plus
// the canonical error envelope every v3 endpoint can return (ADR-004).
func (r *Registry) responsesDoc(rt routeEntry) map[string]any {
	resp := map[string]any{}
	if rt.isWebSocket() {
		r.addWebSocketResponse(resp, rt)
		r.addErrorResponses(resp, rt)
		return resp
	}
	successCode := rt.successStatus
	if successCode == 0 {
		if rt.responseBody != nil || rt.binaryResponse || rt.untypedResponse {
			successCode = 200
		} else {
			successCode = 204
		}
	}
	successKey := fmt.Sprintf("%d", successCode)
	switch {
	case rt.responseBody != nil:
		resp[successKey] = map[string]any{
			"description": "Success",
			"content": map[string]any{
				"application/json": map[string]any{
					"schema": rt.successSchema(rt.responseBody, r),
				},
			},
		}
	case rt.binaryResponse:
		// Streaming binary route (file download, video stream, audio TTS).
		// @hey-api/openapi-ts emits a `Blob` response type for
		// `application/octet-stream` + `format: binary`, so the
		// generated SDK fn returns a Blob the caller can hand to
		// URL.createObjectURL or pipe to FileSaver.
		resp[successKey] = map[string]any{
			"description": "Binary stream",
			"content": map[string]any{
				"application/octet-stream": map[string]any{
					"schema": map[string]any{"type": "string", "format": "binary"},
				},
			},
		}
	case rt.untypedResponse:
		// Honest fallback: route returns JSON but the schema lives in an
		// upstream service we don't yet import. Emit the 200 + content
		// type so codegen knows there's a body, but leave the schema open
		// (`{}` accepts any JSON value per OpenAPI 3.x).
		resp[successKey] = map[string]any{
			"description": "Success (schema upstream-owned)",
			"content": map[string]any{
				"application/json": map[string]any{
					"schema": map[string]any{},
				},
			},
		}
	default:
		description := "No Content"
		if successCode == 202 {
			description = "Accepted"
		}
		resp[successKey] = map[string]any{"description": description}
	}
	if rt.acceptedBody != nil {
		resp["202"] = map[string]any{
			"description": "Accepted",
			"content": map[string]any{
				"application/json": map[string]any{
					"schema": rt.successSchema(rt.acceptedBody, r),
				},
			},
		}
	}
	for _, code := range rt.alsoSuccess {
		if key := fmt.Sprintf("%d", code); resp[key] == nil {
			resp[key] = resp[successKey]
		}
	}
	r.addErrorResponses(resp, rt)
	return resp
}

// isWebSocket reports whether the route is documented as a WebSocket upgrade:
// it names frames and declares no body of its own.
func (rt routeEntry) isWebSocket() bool {
	return rt.wsMessages != nil && rt.responseBody == nil && !rt.binaryResponse && !rt.untypedResponse
}

// addWebSocketResponse documents the 101 upgrade of a WebSocket route, its
// schema naming the server-to-client text frames.
func (r *Registry) addWebSocketResponse(resp map[string]any, rt routeEntry) {
	resp["101"] = map[string]any{
		"description": "Switching Protocols: WebSocket upgrade. The body is a stream of JSON text frames.",
		"content": map[string]any{
			"application/json": map[string]any{"schema": map[string]any{"$ref": schemaRef(rt.wsMessages, r)}},
		},
	}
}

// addErrorResponses documents the canonical error envelope every v3 endpoint
// can return (ADR-004), plus the route's own error codes and typed error bodies.
func (r *Registry) addErrorResponses(resp map[string]any, rt routeEntry) {
	resp["400"] = map[string]any{"$ref": "#/components/responses/BadRequest"}
	resp["401"] = map[string]any{"$ref": "#/components/responses/Unauthorized"}
	resp["500"] = map[string]any{"$ref": "#/components/responses/InternalError"}
	for _, code := range rt.errorCodes {
		resp[fmt.Sprintf("%d", code)] = map[string]any{
			"$ref": "#/components/responses/CanonicalError",
		}
	}
	for code, body := range rt.errorBodies {
		resp[fmt.Sprintf("%d", code)] = map[string]any{
			"description": "Error",
			"content": map[string]any{
				"application/json": map[string]any{
					"schema": responseSchema(body, r),
				},
			},
		}
	}
}

// successSchema renders a 2xx body schema, applying the singleton envelope
// rewrite when the route sits behind SingletonEnvelopeWrapper.
func (rt routeEntry) successSchema(body any, r *Registry) map[string]any {
	if rt.enveloped && !rt.selfEnveloped {
		return envelopedResponseSchema(body, r)
	}
	return responseSchema(body, r)
}

func paramDoc(p paramSpec, required bool) map[string]any {
	return map[string]any{
		"name":        p.Name,
		"in":          p.In,
		"required":    required,
		"description": p.Description,
		"schema":      map[string]any{"type": p.Type},
	}
}

func opID(method, path string) string {
	cleaned := strings.NewReplacer(
		"/", "_", "{", "", "}", "", "-", "_",
	).Replace(strings.TrimPrefix(path, "/"))
	return strings.ToLower(method) + "_" + cleaned
}

func (r *Registry) collectSchema(v any) {
	if v == nil {
		return
	}
	t := reflect.TypeOf(v)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	// Walk into slice/array element types so list responses like
	// Response: []models.Foo{} register the element schema.
	for t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
		t = t.Elem()
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
	}
	if _, ok := registeredUnion(t); ok {
		r.refFor(t)
		return
	}
	if t.Kind() != reflect.Struct {
		return
	}
	if t.Name() == "" {
		return
	}
	r.refFor(t)
}

// refFor returns the schema name for struct type t, registering the
// schema on first use. Distinct Go types that share a bare name get a
// deterministic package-qualified name (see qualifiedSchemaName);
// structurally identical duplicates collapse to the bare name.
func (r *Registry) refFor(t reflect.Type) string {
	// t is a struct, or a named interface registered with RegisterUnion.
	if r.schemas == nil {
		r.schemas = map[string]any{}
	}
	if r.typeNames == nil {
		r.typeNames = map[reflect.Type]string{}
		r.nameOwners = map[string]reflect.Type{}
	}
	if n, ok := r.typeNames[t]; ok {
		return n
	}
	bare := t.Name()
	name := bare
	if owner, taken := r.nameOwners[bare]; taken && owner != t {
		name = qualifiedSchemaName(t)
		for {
			o, used := r.nameOwners[name]
			if !used || o == t {
				break
			}
			name += "X" + shortHash(t.PkgPath()+"."+t.String())
		}
	}
	if _, ok := r.nameOwners[name]; !ok {
		r.nameOwners[name] = t
	}
	r.typeNames[t] = name
	if r.schemas[name] == nil {
		r.schemas[name] = map[string]any{}
		if def, ok := registeredUnion(t); ok {
			r.schemas[name] = unionSchema(def, r)
		} else {
			r.schemas[name] = structSchema(t, r)
		}
	}
	if name != bare {
		if existing, ok := r.schemas[bare]; ok && reflect.DeepEqual(existing, r.schemas[name]) {
			delete(r.schemas, name)
			delete(r.nameOwners, name)
			r.typeNames[t] = bare
			return bare
		}
	}
	return name
}

// qualifiedSchemaName suffixes the bare type name with the PascalCase
// last non-version segment of its package path: Morphology in
// kielo.app/kielo-cms/internal/models becomes MorphologyModels.
func qualifiedSchemaName(t reflect.Type) string {
	segs := strings.Split(t.PkgPath(), "/")
	seg := ""
	for i := len(segs) - 1; i >= 0; i-- {
		if !versionSegment.MatchString(segs[i]) && segs[i] != "" {
			seg = segs[i]
			break
		}
	}
	var b strings.Builder
	up := true
	for _, c := range seg {
		if !unicode.IsLetter(c) && !unicode.IsDigit(c) {
			up = true
			continue
		}
		if up {
			b.WriteRune(unicode.ToUpper(c))
			up = false
		} else {
			b.WriteRune(c)
		}
	}
	return t.Name() + b.String()
}

var versionSegment = regexp.MustCompile(`^v\d+$`)

func shortHash(s string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return fmt.Sprintf("%08x", h.Sum32())
}

// structSchema renders a Go struct as an OpenAPI schema object. Recurses
// into nested struct fields. Generic types (CursorPage[Foo]) get a
// flattened name (CursorPageFoo) so the spec stays clean.
func structSchema(t reflect.Type, r *Registry) any {
	props := map[string]any{}
	var required []string

	for _, jf := range jsonFields(t) {
		f, name := jf.field, jf.name
		schema := fieldSchema(f.Type, r)
		applyEnumTag(schema, f.Type, f.Tag.Get("enum"))
		kt := f.Tag.Get("kielo")
		if as, ok := kieloAsDirective(kt); ok {
			schema = asTypeSchema(as, f, r)
		}
		// `kielo:"deprecated"` struct tag flows through to the OpenAPI
		// spec's per-field `deprecated: true` (OpenAPI 3.0+ supports
		// this on schema objects). Optionally include a sunset date /
		// successor field name via `kielo:"deprecated,since=2026-09-01,use=next_page_key"`
		// — those land in `x-kielo-deprecation` so codegen can hint
		// callers without bloating the spec's standard fields.
		if kt != "" {
			if schemaMap, ok := schema.(map[string]any); ok {
				applyKieloTag(schemaMap, kt)
				schema = schemaMap
			}
		}
		schema, req := applyNullability(schema, jf, r.onWire[t])
		props[name] = schema
		if req {
			required = append(required, name)
		}
	}

	out := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

// asTypeSchema is the schema of a field tagged `kielo:"as=<TypeName>"`: a $ref to
// the type registered with RegisterSchemaType. An unregistered name panics so a typo cannot silently untype a field.
func asTypeSchema(name string, f reflect.StructField, r *Registry) any {
	t, ok := schemaTypeFor(name)
	if !ok {
		panic("openapi: kielo as=" + name + " on " + f.Name + " names no RegisterSchemaType type")
	}
	return map[string]any{"$ref": "#/components/schemas/" + r.refFor(t)}
}

// isFreeFormInterface reports an interface type that carries no schema of its
// own: any, or an interface that is not a registered union.
func isFreeFormInterface(t reflect.Type) bool {
	if t.Kind() != reflect.Interface {
		return false
	}
	_, union := registeredUnion(t)
	return !union
}

func fieldSchema(t reflect.Type, r *Registry) any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	// Special-case well-known stdlib + ecosystem types BEFORE the generic
	// Kind switch. Without this, reflect sees their underlying
	// representation (e.g. uuid.UUID == [16]byte → array<int>;
	// time.Time == struct{} with unexported fields → empty object) which
	// completely disagrees with their JSON wire format. Every UUID/
	// timestamp field in /api/v3 was previously mistyped, forcing every
	// TS consumer to defensively cast around the broken contract.
	if s := wireSchemaForNamedType(t); s != nil {
		return s
	}
	if values, ok := registeredEnum(t); ok {
		return map[string]any{"type": enumJSONType(t), "enum": values}
	}
	switch t.Kind() {
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.Slice, reflect.Array:
		return map[string]any{"type": "array", "items": fieldSchema(t.Elem(), r)}
	case reflect.Map:
		// For `map[string]<X>` with concrete X, emit additionalProperties
		// as the X-schema. For `map[string]any` / `map[string]interface{}`,
		// emit a free-form additionalProperties so consumers see the value
		// as the JSON "any-value" type (Record<string, unknown>) rather
		// than getting an extra Record<string, Record<string, unknown>>
		// nesting from the default Interface handler.
		if isFreeFormInterface(t.Elem()) {
			return map[string]any{"type": "object", "additionalProperties": true}
		}
		return map[string]any{"type": "object", "additionalProperties": fieldSchema(t.Elem(), r)}
	case reflect.Interface:
		if _, ok := registeredUnion(t); ok {
			return map[string]any{"$ref": "#/components/schemas/" + r.refFor(t)}
		}
		// Interface{} field — caller wants "any JSON value" at this slot.
		// Empty schema is the OAS-canonical way to say "no constraint";
		// hey-api emits `unknown` for that, which is exactly what the
		// caller of a map[string]any / any field needs.
		return map[string]any{}
	case reflect.Struct:
		// Register a sub-schema and reference it.
		if t.Name() != "" {
			return map[string]any{"$ref": "#/components/schemas/" + r.refFor(t)}
		}
		// Anonymous struct — inline.
		return structSchema(t, r)
	default:
		return map[string]any{"type": "object"}
	}
}

// wireSchemaForNamedType maps Go types whose JSON wire format does NOT
// match their reflected structure to the correct OpenAPI schema.
//
// Add a new entry here when a Go type:
//   - implements a custom MarshalJSON that emits a primitive (string,
//     number, ...) while its reflected Kind is Struct/Array/Map, OR
//   - is a struct with no exported fields but a meaningful wire format
//     (e.g. time.Time renders to RFC 3339 via MarshalJSON, not "{}").
//
// Returns nil when the type does not need special handling — the caller
// then falls through to the generic Kind switch.
func wireSchemaForNamedType(t reflect.Type) map[string]any {
	// reflect.Type identity check via PkgPath + Name. t.String() collapses
	// to the same value for vendored copies, which is what we want.
	pkg := t.PkgPath()
	name := t.Name()
	if pkg == "" || name == "" {
		return nil
	}
	key := pkg + "." + name
	switch key {
	// Canonical UUIDs serialize as quoted strings via uuid.UUID.MarshalJSON
	// even though they're backed by [16]byte.
	case "github.com/google/uuid.UUID":
		return map[string]any{"type": "string", "format": "uuid"}
	// time.Time.MarshalJSON emits RFC 3339; the struct has only unexported
	// fields so the default reflection renders {}.
	case "time.Time":
		return map[string]any{"type": "string", "format": "date-time"}
	// json.RawMessage is []byte but MarshalJSON passes through arbitrary
	// JSON. The most accurate spec is "any JSON value"; per OpenAPI 3.1
	// that's an empty schema. Use a minimal `{}` so codegen produces an
	// `unknown` (TS) / `any` (Go) rather than `Array<number>`.
	case "encoding/json.RawMessage":
		return map[string]any{}
	}
	return nil
}

// applyKieloTag parses the `kielo:"..."` struct tag and merges its
// directives into the per-field schema map.
//
// Recognized directives:
//   - "deprecated"               → schema.deprecated = true
//   - "since=YYYY-MM-DD"         → x-kielo-deprecation.since = "..."
//   - "use=other_field_name"     → x-kielo-deprecation.use = "..."
//
// Unknown directives are ignored so a future addition doesn't fail
// the spec generation.
func applyKieloTag(schema map[string]any, tag string) {
	parts := strings.Split(tag, ",")
	deprecation := map[string]any{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		switch {
		case p == "deprecated":
			schema["deprecated"] = true
		case strings.HasPrefix(p, "since="):
			deprecation["since"] = strings.TrimPrefix(p, "since=")
		case strings.HasPrefix(p, "use="):
			deprecation["use"] = strings.TrimPrefix(p, "use=")
		}
	}
	if len(deprecation) > 0 {
		schema["x-kielo-deprecation"] = deprecation
	}
}

func splitJSONTag(tag string) (name string, opts []string) {
	parts := strings.Split(tag, ",")
	if len(parts) == 0 {
		return "", nil
	}
	return parts[0], parts[1:]
}

func contains(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

func (r *Registry) buildSchemas() map[string]any {
	keys := make([]string, 0, len(r.schemas))
	for k := range r.schemas {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string]any{}
	for _, k := range keys {
		out[k] = r.schemas[k]
	}
	// Always include the canonical error envelope schema.
	out["CanonicalError"] = map[string]any{
		"type": "object",
		"properties": map[string]any{
			"error": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"code":     map[string]any{"type": "string"},
					"message":  map[string]any{"type": "string"},
					"details":  map[string]any{"type": []string{"object", "array"}},
					"trace_id": map[string]any{"type": "string"},
				},
				"required": []string{"code", "message"},
			},
			"message": map[string]any{"type": "string"},
		},
	}
	return out
}

func canonicalErrorResponses() map[string]any {
	canon := map[string]any{
		"description": "Canonical error envelope per ADR-004 §5",
		"content": map[string]any{
			"application/json": map[string]any{
				"schema": map[string]any{"$ref": "#/components/schemas/CanonicalError"},
			},
		},
	}
	return map[string]any{
		"BadRequest":     canon,
		"Unauthorized":   canon,
		"Forbidden":      canon,
		"NotFound":       canon,
		"Conflict":       canon,
		"InternalError":  canon,
		"CanonicalError": canon,
	}
}

func schemaRef(v any, r *Registry) string {
	t := reflect.TypeOf(v)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if _, ok := registeredUnion(t); ok || (t.Name() != "" && t.Kind() == reflect.Struct) {
		return "#/components/schemas/" + r.refFor(t)
	}
	if t.Name() != "" {
		return "#/components/schemas/" + t.Name()
	}
	return "#/components/schemas/AnonymousSchema"
}

// responseSchema renders the response schema map for a Route.Response
// zero value. Named structs ($ref) and arrays-of-named-structs
// (`{type: array, items: {$ref: ...}}`) both produce typed schemas
// that pass scripts/contract-health.py's "typed" classifier.
// Pointers are unwrapped; anonymous structs fall back to the
// AnonymousSchema $ref (legacy behavior).
func responseSchema(v any, r *Registry) map[string]any {
	t := reflect.TypeOf(v)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Slice, reflect.Array:
		// Walk the element type so its schema is collected.
		elem := t.Elem()
		for elem.Kind() == reflect.Pointer {
			elem = elem.Elem()
		}
		return map[string]any{
			"type":  "array",
			"items": fieldSchema(t.Elem(), r),
		}
	default:
		if t.Kind() == reflect.Struct && t.Name() != "" {
			return map[string]any{"$ref": "#/components/schemas/" + r.refFor(t)}
		}
		// Legacy fallback (anonymous types, maps, primitives).
		return map[string]any{"$ref": schemaRef(v, r)}
	}
}

// WriteSpecToFile serializes the registry to a JSON file. Typically called
// from main() in dev mode, or `go run`-driven from a Makefile target.
func (r *Registry) WriteSpecToFile(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	data, err := r.MarshalJSON()
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

var (
	enumMu       sync.RWMutex
	enumRegistry = map[reflect.Type][]any{}
)

// RegisterEnum declares the closed value set of a named string or integer
// type, so every field of that type renders with `enum`. Call it from an init
// or main of the package that owns the type. A field's `enum:"a,b"` tag
// overrides the registered set for that field. The enum renders inline on each
// field (not hoisted to components), so generators emit one enum type per
// field. Registering the same type twice with a different set panics.
func RegisterEnum[T ~string | ~int | ~int8 | ~int16 | ~int32 | ~int64 | ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64](values ...T) {
	t := reflect.TypeOf(*new(T))
	if t.PkgPath() == "" {
		panic("openapi: RegisterEnum needs a named type, not " + t.String())
	}
	out := make([]any, len(values))
	for i, v := range values {
		out[i] = v
	}
	enumMu.Lock()
	defer enumMu.Unlock()
	if prev, ok := enumRegistry[t]; ok && !reflect.DeepEqual(prev, out) {
		panic("openapi: RegisterEnum called twice for " + t.String() + " with different values")
	}
	enumRegistry[t] = out
}

func registeredEnum(t reflect.Type) ([]any, bool) {
	enumMu.RLock()
	defer enumMu.RUnlock()
	values, ok := enumRegistry[t]
	if !ok {
		return nil, false
	}
	return append([]any(nil), values...), true
}

func enumJSONType(t reflect.Type) string {
	if t.Kind() == reflect.String {
		return "string"
	}
	return "integer"
}

// applyEnumTag reads an `enum:"a,b,c"` struct tag into the field schema's
// `enum` (on `items` for slice fields). String fields keep the values as
// written; integer fields parse them and skip the tag if any value is not an
// integer. Other kinds ignore the tag. Empty members are kept: a leading or
// trailing comma (`enum:",done,skip"`) declares the empty string as a value,
// which servers do send for "no value yet" fields.
//
// An enum is closed: generated Python clients (pydantic Enum) reject a value
// the spec does not list, so a server that adds a value must ship the spec
// change before any producer sends it. The same holds for RegisterEnum.
func applyEnumTag(schema any, ft reflect.Type, tag string) {
	m, ok := schema.(map[string]any)
	if !ok || tag == "" {
		return
	}
	for ft.Kind() == reflect.Pointer {
		ft = ft.Elem()
	}
	if ft.Kind() == reflect.Slice || ft.Kind() == reflect.Array {
		items, ok := m["items"].(map[string]any)
		if !ok {
			return
		}
		applyEnumTag(items, ft.Elem(), tag)
		return
	}
	var values []any
	for _, raw := range strings.Split(tag, ",") {
		raw = strings.TrimSpace(raw)
		switch {
		case ft.Kind() == reflect.String:
			values = append(values, raw)
		case isIntKind(ft.Kind()):
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				return
			}
			values = append(values, n)
		default:
			return
		}
	}
	if len(values) > 0 {
		m["enum"] = values
	}
}

func isIntKind(k reflect.Kind) bool {
	switch k {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return true
	}
	return false
}

func hasKieloDirective(tag, directive string) bool {
	for _, p := range strings.Split(tag, ",") {
		if strings.TrimSpace(p) == directive {
			return true
		}
	}
	return false
}

// makeNullable widens a field schema to admit null the OpenAPI 3.1 way
// (this generator emits 3.1; the 3.0 `nullable` keyword does not exist there):
// a primitive gets `type: [t, "null"]` (and null joins its enum, which would
// otherwise reject it), a $ref becomes `anyOf: [{$ref}, {type: null}]`, and a
// free-form schema already admits null. Note: datamodel-codegen (Python)
// renders the null enum member as a `NoneType_None` class member on the
// generated Enum; the field is still typed `Enum | None`.
func makeNullable(schema map[string]any) map[string]any {
	null := map[string]any{"type": "null"}
	if ref, ok := schema["$ref"]; ok {
		out := map[string]any{"anyOf": []any{map[string]any{"$ref": ref}, null}}
		for k, v := range schema {
			if k != "$ref" {
				out[k] = v
			}
		}
		return out
	}
	if branches, ok := schema["anyOf"].([]any); ok {
		schema["anyOf"] = append(branches, null)
		return schema
	}
	switch typ := schema["type"].(type) {
	case string:
		schema["type"] = []any{typ, "null"}
	case nil:
		return schema
	}
	if enum, ok := schema["enum"].([]any); ok {
		schema["enum"] = append(enum, nil)
	}
	return schema
}

// applyNullability widens a field schema to admit null and decides whether the
// key is required. A pointer field with no omitempty/omitzero is encoded as
// null when nil, so its schema admits null whatever the tag says. Without
// omitempty/omitzero the key is on the wire, but a pointer field is
// nevertheless optional in a schema no response encodes (onWire false): the Go
// side decodes a missing request field as nil, and tagging every pointer
// required would force TS consumers to invent placeholder values (e.g.
// ConvoCreateVoiceAgentRequest.gender). In a schema a response can encode, the
// encoder always writes it, null when nil, so it is required.
// `kielo:"nullable"` is for fields the server always writes, null when unset (a
// FastAPI engine without exclude_none): it is required in any schema. A field
// promoted through an embedded pointer vanishes with that pointer, so it is
// never required through one unless tagged.
func applyNullability(schema any, jf jsonField, onWire bool) (any, bool) {
	ownPointer := jf.field.Type.Kind() == reflect.Pointer
	alwaysEncoded := !contains(jf.opts, "omitempty") && !contains(jf.opts, "omitzero")
	tagged := hasKieloDirective(jf.field.Tag.Get("kielo"), "nullable")
	if tagged || (ownPointer && alwaysEncoded) {
		if schemaMap, ok := schema.(map[string]any); ok {
			schema = makeNullable(schemaMap)
		}
	}
	if !alwaysEncoded {
		return schema, false
	}
	if !ownPointer && !jf.viaPointer {
		return schema, true
	}
	return schema, tagged || (ownPointer && !jf.viaPointer && onWire)
}
