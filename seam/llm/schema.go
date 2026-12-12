package llm

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"unicode/utf8"
)

// The callers' ResponseSchema is a Gemini-style JSON Schema. Anthropic's
// output_config.format and OpenAI's strict json_schema accept a narrower subset,
// so each driver sends normalizeSchema(schema, strict), and the reply is then
// checked against the caller's original schema by validateJSON.

// unsupportedKeywords are dropped from the schema sent to Anthropic and OpenAI:
// they are Gemini-only or constraints the structured-output grammars reject.
// validateJSON still enforces the constraints on the reply.
var unsupportedKeywords = map[string]bool{
	"minimum": true, "maximum": true, "exclusiveMinimum": true, "exclusiveMaximum": true, "multipleOf": true,
	"minLength": true, "maxLength": true, "minItems": true, "maxItems": true, "uniqueItems": true,
	"minProperties": true, "maxProperties": true, "format": true, "propertyOrdering": true, "nullable": true,
	"default": true, "example": true, "title": true,
}

// normalizeSchema returns a copy of schema every provider's structured-output
// mode accepts: lower-case type names, additionalProperties:false on objects and
// the unsupported keywords removed. strict (OpenAI) additionally lists every
// property as required and makes the originally optional ones nullable.
func normalizeSchema(schema map[string]any, strict bool) map[string]any {
	out, _ := normalizeNode(schema, strict).(map[string]any)
	return out
}

func normalizeNode(node any, strict bool) any {
	switch v := node.(type) {
	case map[string]any:
		return normalizeObject(v, strict)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = normalizeNode(item, strict)
		}
		return out
	default:
		return v
	}
}

func normalizeObject(in map[string]any, strict bool) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch {
		case unsupportedKeywords[k]:
			continue
		case k == "type":
			out[k] = lowerType(v)
		case k == "properties":
			props, _ := v.(map[string]any)
			norm := make(map[string]any, len(props))
			for name, sub := range props {
				norm[name] = normalizeNode(sub, strict)
			}
			out[k] = norm
		case k == "required":
			out[k] = v
		default:
			out[k] = normalizeNode(v, strict)
		}
	}
	if hasType(out, "object") {
		out["additionalProperties"] = false
		if _, ok := out["properties"]; !ok {
			out["properties"] = map[string]any{}
		}
		if strict {
			requireAll(out)
		}
	}
	return out
}

func lowerType(v any) any {
	switch t := v.(type) {
	case string:
		return strings.ToLower(t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			if s, ok := item.(string); ok {
				out[i] = strings.ToLower(s)
			} else {
				out[i] = item
			}
		}
		return out
	default:
		return v
	}
}

func hasType(node map[string]any, want string) bool {
	switch t := node["type"].(type) {
	case string:
		return t == want
	case []any:
		for _, item := range t {
			if item == want {
				return true
			}
		}
	}
	return false
}

// requireAll lists every property of an object node as required, widening the
// ones that were optional to accept null (OpenAI strict mode has no optionals).
func requireAll(node map[string]any) {
	props, _ := node["properties"].(map[string]any)
	required := map[string]bool{}
	switch r := node["required"].(type) {
	case []any:
		for _, n := range r {
			if s, ok := n.(string); ok {
				required[s] = true
			}
		}
	case []string:
		for _, n := range r {
			required[n] = true
		}
	}
	names := make([]string, 0, len(props))
	for name, sub := range props {
		names = append(names, name)
		if !required[name] {
			props[name] = nullable(sub)
		}
	}
	sort.Strings(names)
	list := make([]any, len(names))
	for i, n := range names {
		list[i] = n
	}
	node["required"] = list
}

func nullable(sub any) any {
	node, ok := sub.(map[string]any)
	if !ok {
		return sub
	}
	switch t := node["type"].(type) {
	case string:
		node["type"] = []any{t, "null"}
		if enum, ok := node["enum"].([]any); ok {
			node["enum"] = append(append([]any{}, enum...), nil)
		}
		return node
	case []any:
		for _, item := range t {
			if item == "null" {
				return node
			}
		}
		node["type"] = append(append([]any{}, t...), "null")
		return node
	default:
		return map[string]any{"anyOf": []any{node, map[string]any{"type": "null"}}}
	}
}

// parseJSONReply decodes a model reply as JSON, tolerating a wrapping code fence.
func parseJSONReply(raw string) (any, error) {
	text := strings.TrimSpace(raw)
	if strings.HasPrefix(text, "```") && strings.HasSuffix(text, "```") && len(text) >= 6 {
		inner := text[3 : len(text)-3]
		if first, rest, found := strings.Cut(inner, "\n"); found && !strings.ContainsAny(strings.TrimSpace(first), "{[\" ") {
			inner = rest
		}
		text = strings.TrimSpace(inner)
	}
	var v any
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing content after the JSON value")
	}
	return v, nil
}

// pruneNulls drops null values of properties the original schema does not list
// as required: the reply to a strict (all-required) OpenAI schema carries null
// for each optional field, which the caller's own schema would reject. It
// reports whether anything was removed.
func pruneNulls(value any, schema map[string]any) bool {
	obj, ok := value.(map[string]any)
	if !ok {
		if arr, isArr := value.([]any); isArr {
			items, _ := schema["items"].(map[string]any)
			changed := false
			for _, el := range arr {
				if items != nil && pruneNulls(el, items) {
					changed = true
				}
			}
			return changed
		}
		return false
	}
	props, _ := schema["properties"].(map[string]any)
	required := requiredSet(schema)
	changed := false
	for name, sub := range props {
		got, present := obj[name]
		if !present {
			continue
		}
		if got == nil && !required[name] {
			delete(obj, name)
			changed = true
			continue
		}
		if subSchema, ok := sub.(map[string]any); ok && pruneNulls(got, subSchema) {
			changed = true
		}
	}
	return changed
}

func requiredSet(schema map[string]any) map[string]bool {
	out := map[string]bool{}
	switch r := schema["required"].(type) {
	case []string:
		for _, n := range r {
			out[n] = true
		}
	case []any:
		for _, n := range r {
			if s, ok := n.(string); ok {
				out[s] = true
			}
		}
	}
	return out
}

// validateJSON checks value (decoded with UseNumber) against the schema subset
// callers use: type, properties, required, items, enum, const, anyOf/oneOf,
// nullable and the numeric, length and item-count bounds. Unknown keywords pass.
func validateJSON(value any, schema map[string]any, path string) error {
	if value == nil {
		if isNullable(schema) {
			return nil
		}
		if types := schemaTypes(schema); len(types) > 0 {
			return fmt.Errorf("%s: got null, want %s", path, strings.Join(types, "|"))
		}
	}
	if err := validateAlternatives(value, schema, path); err != nil {
		return err
	}
	if err := validateValueRules(value, schema, path); err != nil {
		return err
	}
	switch v := value.(type) {
	case map[string]any:
		return validateObject(v, schema, path)
	case []any:
		return validateArray(v, schema, path)
	case string:
		return validateString(v, schema, path)
	case json.Number:
		return validateNumber(v, schema, path)
	}
	return nil
}

// validateValueRules checks the type, enum and const keywords.
func validateValueRules(value any, schema map[string]any, path string) error {
	if types := schemaTypes(schema); len(types) > 0 && value != nil && !matchesAnyType(value, types) {
		return fmt.Errorf("%s: got %s, want %s", path, jsonKind(value), strings.Join(types, "|"))
	}
	if enum, ok := schema["enum"].([]any); ok && value != nil && !inEnum(value, enum) {
		return fmt.Errorf("%s: %v is not one of the allowed values", path, value)
	}
	if want, ok := schema["const"]; ok && !sameJSON(value, want) {
		return fmt.Errorf("%s: %v is not the required constant", path, value)
	}
	return nil
}

func validateAlternatives(value any, schema map[string]any, path string) error {
	for _, key := range []string{"anyOf", "oneOf"} {
		alts, ok := schema[key].([]any)
		if !ok || len(alts) == 0 {
			continue
		}
		var last error
		matched := false
		for _, alt := range alts {
			sub, _ := alt.(map[string]any)
			if last = validateJSON(value, sub, path); last == nil {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: matches none of %s: %w", path, key, last)
		}
	}
	return nil
}

func validateObject(obj, schema map[string]any, path string) error {
	props, _ := schema["properties"].(map[string]any)
	names := make([]string, 0, len(requiredSet(schema)))
	for name := range requiredSet(schema) {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, ok := obj[name]; !ok {
			return fmt.Errorf("%s: missing required property %q", path, name)
		}
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sub, known := props[k].(map[string]any)
		if !known {
			if extra, ok := schema["additionalProperties"].(bool); ok && !extra && props != nil {
				return fmt.Errorf("%s: unexpected property %q", path, k)
			}
			continue
		}
		if err := validateJSON(obj[k], sub, path+"."+k); err != nil {
			return err
		}
	}
	return nil
}

func validateArray(arr []any, schema map[string]any, path string) error {
	if n, ok := intKeyword(schema, "minItems"); ok && len(arr) < n {
		return fmt.Errorf("%s: %d items, want at least %d", path, len(arr), n)
	}
	if n, ok := intKeyword(schema, "maxItems"); ok && len(arr) > n {
		return fmt.Errorf("%s: %d items, want at most %d", path, len(arr), n)
	}
	items, _ := schema["items"].(map[string]any)
	if items == nil {
		return nil
	}
	for i, el := range arr {
		if err := validateJSON(el, items, fmt.Sprintf("%s[%d]", path, i)); err != nil {
			return err
		}
	}
	return nil
}

func validateString(s string, schema map[string]any, path string) error {
	n := utf8.RuneCountInString(s)
	if lo, ok := intKeyword(schema, "minLength"); ok && n < lo {
		return fmt.Errorf("%s: %d characters, want at least %d", path, n, lo)
	}
	if hi, ok := intKeyword(schema, "maxLength"); ok && n > hi {
		return fmt.Errorf("%s: %d characters, want at most %d", path, n, hi)
	}
	return nil
}

func validateNumber(n json.Number, schema map[string]any, path string) error {
	f, err := n.Float64()
	if err != nil {
		return fmt.Errorf("%s: unreadable number %q", path, n.String())
	}
	if lim, ok := floatKeyword(schema, "minimum"); ok && f < lim {
		return fmt.Errorf("%s: %v is below the minimum %v", path, f, lim)
	}
	if lim, ok := floatKeyword(schema, "maximum"); ok && f > lim {
		return fmt.Errorf("%s: %v is above the maximum %v", path, f, lim)
	}
	return nil
}

func intKeyword(schema map[string]any, key string) (int, bool) {
	f, ok := floatKeyword(schema, key)
	return int(f), ok
}

func floatKeyword(schema map[string]any, key string) (float64, bool) {
	switch v := schema[key].(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case float64:
		return v, true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	}
	return 0, false
}

func schemaTypes(schema map[string]any) []string {
	switch t := schema["type"].(type) {
	case string:
		return []string{strings.ToLower(t)}
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, strings.ToLower(s))
			}
		}
		return out
	case []string:
		out := make([]string, len(t))
		for i, s := range t {
			out[i] = strings.ToLower(s)
		}
		return out
	}
	return nil
}

func isNullable(schema map[string]any) bool {
	if b, ok := schema["nullable"].(bool); ok && b {
		return true
	}
	for _, t := range schemaTypes(schema) {
		if t == "null" {
			return true
		}
	}
	return false
}

func matchesAnyType(value any, types []string) bool {
	for _, t := range types {
		if typeMatches(value, t) {
			return true
		}
	}
	return false
}

func typeMatches(value any, t string) bool {
	switch v := value.(type) {
	case string:
		return t == "string"
	case bool:
		return t == "boolean"
	case map[string]any:
		return t == "object"
	case []any:
		return t == "array"
	case json.Number:
		if t == "number" {
			return true
		}
		f, err := v.Float64()
		return t == "integer" && err == nil && f == math.Trunc(f)
	}
	return false
}

func jsonKind(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number:
		return "number"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	}
	return reflect.TypeOf(value).String()
}

func inEnum(value any, enum []any) bool {
	for _, e := range enum {
		if sameJSON(value, e) {
			return true
		}
	}
	return false
}

func sameJSON(a, b any) bool {
	if an, ok := a.(json.Number); ok {
		if bf, ok := toFloat(b); ok {
			af, err := an.Float64()
			return err == nil && af == bf
		}
	}
	return reflect.DeepEqual(a, b)
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// checkSchemaReply parses raw, drops the nulls a strict schema forced onto
// optional fields and validates the result. It returns the text to hand the
// caller: raw itself when it is plain JSON and nothing was pruned, else the
// re-marshaled JSON (a code fence stripped, nulls removed).
func checkSchemaReply(raw string, schema map[string]any) (string, error) {
	value, err := parseJSONReply(raw)
	if err != nil {
		return "", fmt.Errorf("reply is not valid JSON: %w", err)
	}
	pruned := pruneNulls(value, schema)
	if err := validateJSON(value, schema, "$"); err != nil {
		return "", err
	}
	if plain := strings.TrimSpace(raw); !pruned && (strings.HasPrefix(plain, "{") || strings.HasPrefix(plain, "[")) {
		return plain, nil
	}
	b, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
