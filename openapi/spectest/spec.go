// Package spectest turns a service's generated OpenAPI spec into ratcheted
// coverage checks. See README.md.
package spectest

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

type schema = map[string]any

// Op is one spec operation.
type Op struct {
	Method string
	Path   string
	Doc    map[string]any
}

// Key is "METHOD path", the identity used in findings and baselines.
func (o Op) Key() string { return o.Method + " " + o.Path }

// Spec is a parsed OpenAPI document.
type Spec struct {
	doc map[string]any
	Ops []Op
}

var httpMethods = map[string]bool{"get": true, "put": true, "post": true, "delete": true, "patch": true}

// ParseSpec parses an OpenAPI JSON document.
func ParseSpec(b []byte) (*Spec, error) {
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("spectest: parse spec: %w", err)
	}
	s := &Spec{doc: doc}
	paths, _ := doc["paths"].(map[string]any)
	for p, item := range paths {
		m, _ := item.(map[string]any)
		for method, op := range m {
			if !httpMethods[method] {
				continue
			}
			d, _ := op.(map[string]any)
			s.Ops = append(s.Ops, Op{Method: strings.ToUpper(method), Path: p, Doc: d})
		}
	}
	sort.Slice(s.Ops, func(i, j int) bool { return s.Ops[i].Key() < s.Ops[j].Key() })
	return s, nil
}

func (s *Spec) schemas() map[string]any {
	c, _ := s.doc["components"].(map[string]any)
	m, _ := c["schemas"].(map[string]any)
	return m
}

// refName returns the component name of a local $ref schema.
func refName(sc schema) (string, bool) {
	ref, _ := sc["$ref"].(string)
	name, ok := strings.CutPrefix(ref, "#/components/schemas/")
	return name, ok
}

// resolve follows $ref chains; it returns nil when the target is missing.
func (s *Spec) resolve(sc schema) schema {
	for i := 0; i < 8 && sc != nil; i++ {
		name, ok := refName(sc)
		if !ok {
			return sc
		}
		next, _ := s.schemas()[name].(map[string]any)
		sc = next
	}
	return sc
}

func (o Op) responses() map[string]any {
	r, _ := o.Doc["responses"].(map[string]any)
	return r
}

func isSuccess(code string) bool { return strings.HasPrefix(code, "2") }

// successCodes returns the op's 2xx codes in ascending order.
func (o Op) successCodes() []string {
	var out []string
	for c := range o.responses() {
		if isSuccess(c) {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

// content returns the content map of a response, following no refs (success
// responses are always inline in the generated spec).
func (o Op) content(code string) map[string]any {
	r, _ := o.responses()[code].(map[string]any)
	c, _ := r["content"].(map[string]any)
	return c
}

func (o Op) jsonSchema(code string) schema {
	m, _ := o.content(code)["application/json"].(map[string]any)
	sc, _ := m["schema"].(map[string]any)
	return sc
}
