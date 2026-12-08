package spectest

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/labstack/echo/v4"

	"github.com/team-kielo-app/kielo-shared/envelope"
)

// DefaultAllow lists route prefixes that never belong in the spec.
var DefaultAllow = []string{
	"/health", "/healthz", "/readiness", "/readyz", "/ready", "/live", "/livez", "/metrics", "/docs", "/swagger",
	"/openapi", "/internal/openapi", "/api/v3/openapi", "/favicon.ico",
}

var echoParam = regexp.MustCompile(`:([A-Za-z0-9_]+)`)

// CheckParity compares the routes registered on e with the spec's operations.
// allow entries are path prefixes, or exact "METHOD /path" keys, to skip on
// either side. specPrefix is prepended to spec paths that lack it (for specs
// emitted without the group prefix).
func CheckParity(e *echo.Echo, s *Spec, allow []string, specPrefix string) []Finding {
	skip := func(method, path string) bool { return allowed(allow, method, path) }
	specOps := map[string]bool{}
	for _, op := range s.Ops {
		p := withPrefix(op.Path, specPrefix)
		if !skip(op.Method, p) {
			specOps[op.Method+" "+p] = true
		}
	}
	var out []Finding
	routes := map[string]bool{}
	for _, r := range e.Routes() {
		if !standardMethod(r.Method) {
			continue
		}
		p := echoParam.ReplaceAllString(r.Path, "{$1}")
		if skip(r.Method, p) {
			continue
		}
		key := r.Method + " " + p
		routes[key] = true
		if !specOps[key] {
			out = append(out, Finding{NameParity, key, "route-not-in-spec", "registered on the echo instance but absent from the spec"})
		}
	}
	for key := range specOps {
		if !routes[key] {
			out = append(out, Finding{NameParity, key, "spec-op-without-route", "in the spec but not registered on the echo instance"})
		}
	}
	return sortFindings(out)
}

func allowed(allow []string, method, path string) bool {
	for _, a := range allow {
		if a == method+" "+path || (!strings.Contains(a, " ") && pathUnder(path, a)) {
			return true
		}
	}
	return false
}

// pathUnder reports whether path is prefix or sits below it at a segment boundary, so "/live" exempts
// "/live/x" but never a real "/livekit/sessions" route.
func pathUnder(path, prefix string) bool {
	prefix = strings.TrimSuffix(prefix, "/")
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func withPrefix(p, prefix string) string {
	if prefix != "" && !strings.HasPrefix(p, prefix) && !strings.HasPrefix(p, "/internal/") {
		return prefix + p
	}
	return p
}

func standardMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// CheckTypedResponses flags 2xx responses that declare a body with no schema.
// A 2xx with no content at all (204, 205, bare 202) is no-content by design.
func CheckTypedResponses(s *Spec) []Finding {
	var out []Finding
	for _, op := range s.Ops {
		for _, code := range op.successCodes() {
			content := op.content(code)
			if len(content) == 0 {
				continue
			}
			for mt, v := range content {
				m, _ := v.(map[string]any)
				if sc, _ := m["schema"].(map[string]any); len(sc) == 0 {
					out = append(out, Finding{NameTyped, op.Key(), "untyped-success",
						code + " " + mt + " has no schema"})
				}
			}
		}
	}
	return sortFindings(out)
}

// CheckErrorResponses flags operations that declare no 4xx, 5xx or default.
func CheckErrorResponses(s *Spec) []Finding {
	var out []Finding
	for _, op := range s.Ops {
		declared := false
		for c := range op.responses() {
			if c == "default" || strings.HasPrefix(c, "4") || strings.HasPrefix(c, "5") {
				declared = true
			}
		}
		if !declared {
			out = append(out, Finding{NameErrorDecl, op.Key(), "no-error-response", "no 4xx, 5xx or default response declared"})
		}
	}
	return sortFindings(out)
}

type bodyKind int

const (
	bodyBare bodyKind = iota
	bodySingleton
	bodyMixed
)

// keyState reports whether an object schema has a canonical top-level key and
// whether every such key is always present (listed in required).
func keyState(sc schema) (has, always bool) {
	props, _ := sc["properties"].(map[string]any)
	req := map[string]bool{}
	if rs, ok := sc["required"].([]any); ok {
		for _, r := range rs {
			if n, ok := r.(string); ok {
				req[n] = true
			}
		}
	}
	for name := range props {
		if envelope.IsCanonicalKey(name) {
			has = true
			if req[name] {
				always = true
			}
		}
	}
	return has, always
}

func (s *Spec) isSingleton(sc schema) (inner schema, ok bool) {
	if name, isRef := refName(sc); isRef {
		if !strings.HasPrefix(name, "Singleton[") {
			return nil, false
		}
	}
	r := s.resolve(sc)
	props, _ := r["properties"].(map[string]any)
	if len(props) != 1 {
		return nil, false
	}
	data, ok := props["data"].(map[string]any)
	if !ok {
		return nil, false
	}
	return data, true
}

// classify splits a declared 2xx schema into its envelope shape and the schema
// of the underlying body T.
func (s *Spec) classify(sc schema) (kind bodyKind, body schema) {
	if anyOf, ok := sc["anyOf"].([]any); ok && len(anyOf) == 2 {
		first, _ := anyOf[0].(map[string]any)
		second, _ := anyOf[1].(map[string]any)
		if _, isSingle := s.isSingleton(first); isSingle {
			return bodyMixed, s.resolve(second)
		}
	}
	if inner, ok := s.isSingleton(sc); ok {
		return bodySingleton, s.resolve(inner)
	}
	return bodyBare, s.resolve(sc)
}

// CheckEnvelope compares, for every operation where enveloped returns true, the
// declared JSON success schema with what SingletonEnvelopeWrapper does to the
// body at runtime (the rule openapi's generator mirrors): a body whose
// always-present top-level key is data, items or error passes through bare, a
// body with only an optional such key is anyOf[Singleton[T], T], and every
// other body is Singleton[T]. An explicit Singleton[T] over a T with an
// always-present canonical key is reported as "explicit-singleton-over-canonical-key":
// legitimate when the handler wraps itself, so baseline it with that reason.
func CheckEnvelope(s *Spec, enveloped func(method, path string) bool) []Finding {
	return CheckEnvelopeSelf(s, enveloped, nil)
}

// CheckEnvelopeSelf is CheckEnvelope for specs whose routes may opt out of the
// wrapper rule with Route.SelfEnveloped: selfEnveloped reports those routes. On
// one, an explicit Singleton[T] is the documented contract and is accepted even
// over a body with an always-present data/items/error key; any other declared
// shape is reported as "self-enveloped-not-singleton". A nil selfEnveloped
// behaves like CheckEnvelope.
func CheckEnvelopeSelf(s *Spec, enveloped, selfEnveloped func(method, path string) bool) []Finding {
	var out []Finding
	for _, op := range s.Ops {
		if !enveloped(op.Method, op.Path) {
			continue
		}
		for _, code := range op.successCodes() {
			declared := op.jsonSchema(code)
			if len(declared) == 0 {
				continue
			}
			own := selfEnveloped != nil && selfEnveloped(op.Method, op.Path)
			if f, bad := s.envelopeFinding(op, code, declared, own); bad {
				out = append(out, f)
				break
			}
		}
	}
	return sortFindings(out)
}

func (s *Spec) envelopeFinding(op Op, code string, declared schema, selfEnveloped bool) (Finding, bool) {
	kind, body := s.classify(declared)
	if body == nil {
		return Finding{}, false
	}
	if selfEnveloped {
		if kind == bodySingleton {
			return Finding{}, false
		}
		return Finding{NameEnvelope, op.Key(), "self-enveloped-not-singleton",
			code + ": route is marked SelfEnveloped but its declared success schema is not an explicit Singleton[T]"}, true
	}
	has, always := keyState(body)
	mk := func(k, detail string) (Finding, bool) {
		return Finding{NameEnvelope, op.Key(), k, code + ": " + detail}, true
	}
	switch kind {
	case bodySingleton:
		if always {
			return mk("explicit-singleton-over-canonical-key",
				"Singleton over a body with an always-present data/items/error key (legitimate only if the handler wraps itself)")
		}
	case bodyMixed:
		if !has || always {
			return mk("anyof-without-optional-canonical-key", "anyOf[Singleton[T], T] but T has no optional-only data/items/error key")
		}
	default:
		if always {
			return Finding{}, false
		}
		if has {
			return mk("bare-but-canonical-key-optional", "declared bare, but the body is wrapped when its optional key is omitted (want anyOf)")
		}
		if wrapped(body) {
			return mk("bare-would-be-wrapped", "declared bare, but the wrapper puts it under data")
		}
	}
	return Finding{}, false
}

// wrapped reports whether the wrapper certainly wraps a body of this schema.
// Objects with no properties (interfaces, free-form) are left alone: their
// wire shape is not known statically.
func wrapped(body schema) bool {
	if body["type"] == "array" {
		return true
	}
	if _, ok := body["properties"].(map[string]any); ok {
		return true
	}
	if _, ok := body["additionalProperties"]; ok {
		return true
	}
	switch body["type"] {
	case "string", "integer", "number", "boolean":
		return true
	}
	return false
}
