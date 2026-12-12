package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-kielo-app/kielo-shared/llmroute"
)

// replayServer records every request (path, headers, JSON body) and answers with
// the canned replies in order; the last reply repeats.
type replayServer struct {
	*httptest.Server
	mu       sync.Mutex
	paths    []string
	headers  []http.Header
	bodies   []map[string]any
	statuses []int
	replies  []string
}

func newReplay(t *testing.T, statuses []int, replies ...string) *replayServer {
	t.Helper()
	rs := &replayServer{statuses: statuses, replies: replies}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		rs.mu.Lock()
		i := len(rs.bodies)
		rs.paths, rs.headers, rs.bodies = append(rs.paths, r.URL.Path), append(rs.headers, r.Header.Clone()), append(rs.bodies, body)
		rs.mu.Unlock()
		status := http.StatusOK
		if len(rs.statuses) > 0 {
			status = rs.statuses[min(i, len(rs.statuses)-1)]
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(rs.replies[min(i, len(rs.replies)-1)]))
	}))
	t.Cleanup(rs.Close)
	return rs
}

func (rs *replayServer) calls() int { rs.mu.Lock(); defer rs.mu.Unlock(); return len(rs.bodies) }

func noSleep(t *testing.T) {
	t.Helper()
	prev := retrySleep
	retrySleep = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { retrySleep = prev })
}

func claudeText(text string) string {
	b, _ := json.Marshal(map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}}, "stop_reason": "end_turn",
		"usage": map[string]any{"input_tokens": 100, "output_tokens": 60, "output_tokens_details": map[string]any{"thinking_tokens": 20}},
	})
	return string(b)
}

func openaiText(text string) string {
	b, _ := json.Marshal(map[string]any{
		"status": "completed",
		"output": []map[string]any{{"type": "reasoning"}, {"type": "message", "content": []map[string]any{{"type": "output_text", "text": text}}}},
		"usage":  map[string]any{"input_tokens": 90, "output_tokens": 50, "output_tokens_details": map[string]any{"reasoning_tokens": 30}},
	})
	return string(b)
}

var hintSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"hint_learning_language": map[string]any{"type": "string"},
		"hint_support_language":  map[string]any{"type": "string"},
		"hint_structure":         map[string]any{"type": "string"},
	},
	"required": []string{"hint_learning_language", "hint_support_language"},
}

func anthropicFor(rs *replayServer) *AnthropicProvider {
	p := NewAnthropicProvider("sk-ant-test", rs.Client())
	p.Endpoint = rs.URL
	return p
}

func openaiFor(rs *replayServer) *OpenAIProvider {
	p := NewOpenAIProvider("sk-oai-test", rs.Client())
	p.Endpoint = rs.URL
	return p
}

func TestAnthropicRequestAndUsage(t *testing.T) {
	rs := newReplay(t, nil, claudeText("hei maailma"))
	budget := 0
	res, err := anthropicFor(rs).Generate(context.Background(), Request{
		SystemPrompt: "be brief", Prompt: "say hi", Model: "claude-haiku-5-5", Task: "t",
		Temperature: Temp(0.9), ThinkingBudget: &budget, ResponseMimeType: "application/json",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rs.paths[0] != "/v1/messages" || rs.headers[0].Get("x-api-key") != "sk-ant-test" || rs.headers[0].Get("anthropic-version") != anthropicVersion {
		t.Fatalf("path/headers: %v %v", rs.paths, rs.headers[0])
	}
	body := rs.bodies[0]
	if _, has := body["temperature"]; has {
		t.Fatal("Claude must not receive a temperature")
	}
	if body["model"] != "claude-haiku-5-5" || body["max_tokens"] != float64(DefaultAnthropicMaxTokens) {
		t.Fatalf("model/max_tokens: %v", body)
	}
	if !strings.Contains(body["system"].(string), "be brief") || !strings.Contains(body["system"].(string), "single JSON object") {
		t.Fatalf("system: %v", body["system"])
	}
	oc := body["output_config"].(map[string]any)
	if oc["effort"] != "low" {
		t.Fatalf("budget 0 is low effort on Claude: %v", oc)
	}
	msgs := body["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["content"] != "say hi" {
		t.Fatalf("messages: %v", msgs)
	}
	if res.RawText != "hei maailma" || res.Provider != "anthropic:claude-haiku-5-5" {
		t.Fatalf("result: %+v", res)
	}
	if res.InputTokens != 100 || res.OutputTokens != 40 || res.ThinkingTokens != 20 {
		t.Fatalf("thinking must be split out of output: %+v", res)
	}
}

func TestAnthropicSchemaIsSentNormalizedAndReplyValidated(t *testing.T) {
	rs := newReplay(t, nil, claudeText(`{"hint_learning_language":"Moi","hint_support_language":"Hi"}`))
	res, err := anthropicFor(rs).Generate(context.Background(), Request{
		Prompt: "hint", Model: "claude-haiku-5-5", Task: "convo_hint", ResponseSchema: hintSchema,
	})
	if err != nil {
		t.Fatal(err)
	}
	format := rs.bodies[0]["output_config"].(map[string]any)["format"].(map[string]any)
	schema := format["schema"].(map[string]any)
	if format["type"] != "json_schema" || schema["additionalProperties"] != false {
		t.Fatalf("format: %v", format)
	}
	if _, set := rs.bodies[0]["system"]; set {
		t.Fatal("a schema call needs no JSON-only system line")
	}
	if res.RawText != `{"hint_learning_language":"Moi","hint_support_language":"Hi"}` {
		t.Fatalf("raw: %s", res.RawText)
	}
}

func TestAnthropicSchemaRepairRetryThenSuccess(t *testing.T) {
	rs := newReplay(t, nil, claudeText(`{"hint_learning_language":"Moi"}`), claudeText("```json\n{\"hint_learning_language\":\"Moi\",\"hint_support_language\":\"Hi\"}\n```"))
	res, err := anthropicFor(rs).Generate(context.Background(), Request{
		Prompt: "hint", Model: "claude-haiku-5-5", Task: "convo_hint", ResponseSchema: hintSchema,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rs.calls() != 2 {
		t.Fatalf("one repair call expected, got %d", rs.calls())
	}
	msgs := rs.bodies[1]["messages"].([]any)
	if len(msgs) != 3 || msgs[1].(map[string]any)["role"] != "assistant" || !strings.Contains(msgs[2].(map[string]any)["content"].(string), "hint_support_language") {
		t.Fatalf("repair turn must carry the bad reply and the schema error: %v", msgs)
	}
	if !strings.HasPrefix(res.RawText, "{") || res.InputTokens != 200 {
		t.Fatalf("fence not stripped or usage not summed: %+v", res)
	}
}

func TestAnthropicSchemaStillInvalidAfterRepair(t *testing.T) {
	rs := newReplay(t, nil, claudeText(`{"x":1}`))
	_, err := anthropicFor(rs).Generate(context.Background(), Request{
		Prompt: "hint", Model: "claude-haiku-5-5", Task: "convo_hint", ResponseSchema: hintSchema,
	})
	if ClassOf(err) != ErrorClassInvalidOutput || rs.calls() != 2 {
		t.Fatalf("want invalid_output after exactly one repair, got %v (%d calls)", err, rs.calls())
	}
}

func TestAnthropicRefusalAndTruncation(t *testing.T) {
	for stop, class := range map[string]ErrorClass{"refusal": ErrorClassRefused, "max_tokens": ErrorClassTruncated} {
		rs := newReplay(t, nil, `{"content":[],"stop_reason":"`+stop+`","usage":{"input_tokens":5,"output_tokens":1}}`)
		_, err := anthropicFor(rs).Generate(context.Background(), Request{Prompt: "x", Model: "claude-haiku-5-5", Task: "t"})
		if ClassOf(err) != class {
			t.Fatalf("%s -> %v", stop, err)
		}
	}
}

func TestAnthropicRetriesTransientStatusThenSucceeds(t *testing.T) {
	noSleep(t)
	rs := newReplay(t, []int{529, 429, 200}, `{"error":"overloaded"}`, `{"error":"slow down"}`, claudeText("ok"))
	res, err := anthropicFor(rs).Generate(context.Background(), Request{Prompt: "x", Model: "claude-haiku-5-5", Task: "t"})
	if err != nil || res.RawText != "ok" || rs.calls() != 3 {
		t.Fatalf("err=%v res=%+v calls=%d", err, res, rs.calls())
	}
}

func TestDriversClassifyErrorsAlike(t *testing.T) {
	noSleep(t)
	cases := []struct {
		name   string
		status int
		class  ErrorClass
		calls  int
	}{
		{"bad request", 400, ErrorClassClientError, 1},
		{"unauthorized", 401, ErrorClassClientError, 1},
		{"server error retried out", 503, ErrorClassServerError, DefaultRetryAttempts},
		{"rate limit retried out", 429, ErrorClassClientError, DefaultRetryAttempts},
	}
	for _, tc := range cases {
		for name, build := range map[string]func(*replayServer) Provider{
			"anthropic": func(rs *replayServer) Provider { return anthropicFor(rs) },
			"openai":    func(rs *replayServer) Provider { return openaiFor(rs) },
		} {
			rs := newReplay(t, []int{tc.status}, `{"error":"x"}`)
			_, err := build(rs).Generate(context.Background(), Request{Prompt: "x", Model: "m", Task: "t"})
			if ClassOf(err) != tc.class || rs.calls() != tc.calls {
				t.Errorf("%s/%s: class=%q calls=%d", name, tc.name, ClassOf(err), rs.calls())
			}
		}
	}
}

func TestGeminiDefaultPathDoesNotRetry(t *testing.T) {
	noSleep(t)
	rs := newReplay(t, []int{503}, `{"error":"x"}`)
	p := NewGeminiJSONProvider("k", rs.Client())
	p.Endpoint = rs.URL
	if _, err := p.Generate(context.Background(), Request{Prompt: "x", Task: "t"}); ClassOf(err) != ErrorClassServerError || rs.calls() != 1 {
		t.Fatalf("gemini must make one try: %v (%d)", err, rs.calls())
	}
}

func TestAnthropicMissingKeyAndModel(t *testing.T) {
	if _, err := NewAnthropicProvider("", nil).Generate(context.Background(), Request{Prompt: "x"}); ClassOf(err) != ErrorClassClientError {
		t.Fatalf("no key: %v", err)
	}
	p := NewAnthropicProvider("k", nil)
	if _, err := p.Generate(context.Background(), Request{Prompt: "x"}); ClassOf(err) != ErrorClassClientError {
		t.Fatalf("no model: %v", err)
	}
}

func TestOpenAIRequestAndUsage(t *testing.T) {
	rs := newReplay(t, nil, openaiText("hello"))
	budget := 0
	res, err := openaiFor(rs).Generate(context.Background(), Request{
		SystemPrompt: "be brief", Prompt: "say hi", Model: "gpt-6-luna", Task: "t", Temperature: Temp(0.2), ThinkingBudget: &budget,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rs.paths[0] != "/v1/responses" || rs.headers[0].Get("Authorization") != "Bearer sk-oai-test" {
		t.Fatalf("path/headers: %v %v", rs.paths, rs.headers[0])
	}
	body := rs.bodies[0]
	if _, has := body["temperature"]; has {
		t.Fatal("a reasoning model must not receive a temperature")
	}
	if body["instructions"] != "be brief" || body["store"] != false || body["reasoning"].(map[string]any)["effort"] != "none" {
		t.Fatalf("payload: %v", body)
	}
	if res.RawText != "hello" || res.Provider != "openai:gpt-6-luna" || res.InputTokens != 90 || res.OutputTokens != 20 || res.ThinkingTokens != 30 {
		t.Fatalf("result: %+v", res)
	}
}

func TestOpenAISendsTemperatureToModelsThatTakeIt(t *testing.T) {
	rs := newReplay(t, nil, openaiText("hello"))
	if _, err := openaiFor(rs).Generate(context.Background(), Request{Prompt: "x", Model: "gpt-4o", Task: "t", Temperature: Temp(0.2)}); err != nil {
		t.Fatal(err)
	}
	if rs.bodies[0]["temperature"] != 0.2 {
		t.Fatalf("gpt-4o takes a temperature: %v", rs.bodies[0])
	}
}

func TestOpenAIDropsTemperatureTheProviderRefuses(t *testing.T) {
	rs := newReplay(t, []int{400, 200}, `{"error":{"message":"Unsupported parameter: 'temperature' is not supported with this model."}}`, openaiText("ok"))
	res, err := openaiFor(rs).Generate(context.Background(), Request{Prompt: "x", Model: "gpt-4o", Task: "t", Temperature: Temp(0.2)})
	if err != nil || res.RawText != "ok" || rs.calls() != 2 {
		t.Fatalf("err=%v calls=%d", err, rs.calls())
	}
	if _, has := rs.bodies[1]["temperature"]; has {
		t.Fatal("the retry must leave the temperature out")
	}
}

func TestOpenAISchemaIsStrictAndOptionalNullsPruned(t *testing.T) {
	rs := newReplay(t, nil, openaiText(`{"hint_learning_language":"Moi","hint_support_language":"Hi","hint_structure":null}`))
	res, err := openaiFor(rs).Generate(context.Background(), Request{
		Prompt: "hint", Model: "gpt-6-luna", Task: "convo_hint", ResponseSchema: hintSchema,
	})
	if err != nil {
		t.Fatal(err)
	}
	format := rs.bodies[0]["text"].(map[string]any)["format"].(map[string]any)
	schema := format["schema"].(map[string]any)
	if format["type"] != "json_schema" || format["strict"] != true || schema["additionalProperties"] != false {
		t.Fatalf("format: %v", format)
	}
	if len(schema["required"].([]any)) != 3 {
		t.Fatalf("strict mode needs every property required: %v", schema["required"])
	}
	structure := schema["properties"].(map[string]any)["hint_structure"].(map[string]any)["type"].([]any)
	if len(structure) != 2 || structure[1] != "null" {
		t.Fatalf("optional property must accept null: %v", structure)
	}
	if res.RawText != `{"hint_learning_language":"Moi","hint_support_language":"Hi"}` {
		t.Fatalf("null optional not pruned: %s", res.RawText)
	}
}

func TestOpenAISchemaRepairRetry(t *testing.T) {
	rs := newReplay(t, nil, openaiText(`{"hint_learning_language":5,"hint_support_language":"Hi"}`), openaiText(`{"hint_learning_language":"Moi","hint_support_language":"Hi"}`))
	res, err := openaiFor(rs).Generate(context.Background(), Request{Prompt: "hint", Model: "gpt-6-luna", Task: "t", ResponseSchema: hintSchema})
	if err != nil || rs.calls() != 2 {
		t.Fatalf("err=%v calls=%d", err, rs.calls())
	}
	input := rs.bodies[1]["input"].([]any)
	if len(input) != 3 || res.OutputTokens != 40 {
		t.Fatalf("input=%v res=%+v", input, res)
	}
}

func TestOpenAIJSONObjectModeAndRefusal(t *testing.T) {
	rs := newReplay(t, nil, openaiText(`{"a":1}`))
	if _, err := openaiFor(rs).Generate(context.Background(), Request{Prompt: "x", Model: "gpt-4o", Task: "t", ResponseMimeType: "application/json"}); err != nil {
		t.Fatal(err)
	}
	if rs.bodies[0]["text"].(map[string]any)["format"].(map[string]any)["type"] != "json_object" || !strings.Contains(rs.bodies[0]["instructions"].(string), "JSON") {
		t.Fatalf("json_object mode needs the JSON word in the input: %v", rs.bodies[0])
	}
	refusal := newReplay(t, nil, `{"status":"completed","output":[{"type":"message","content":[{"type":"refusal","refusal":"no"}]}],"usage":{}}`)
	if _, err := openaiFor(refusal).Generate(context.Background(), Request{Prompt: "x", Model: "gpt-4o", Task: "t"}); ClassOf(err) != ErrorClassRefused {
		t.Fatalf("refusal: %v", err)
	}
	cut := newReplay(t, nil, `{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[],"usage":{}}`)
	if _, err := openaiFor(cut).Generate(context.Background(), Request{Prompt: "x", Model: "gpt-4o", Task: "t"}); ClassOf(err) != ErrorClassTruncated {
		t.Fatalf("truncation: %v", err)
	}
}

func TestEffortSharedMapping(t *testing.T) {
	n := func(v int) *int { return &v }
	cases := []struct {
		budget       *int
		claude, open string
	}{
		{nil, "", ""}, {n(-1), "", ""}, {n(0), "low", "none"}, {n(1024), "low", "low"}, {n(1025), "medium", "medium"}, {n(24576), "medium", "medium"},
	}
	for _, c := range cases {
		if got := Effort(llmroute.ProviderAnthropic, c.budget); got != c.claude {
			t.Errorf("claude %v = %q want %q", c.budget, got, c.claude)
		}
		if got := Effort(llmroute.ProviderOpenAI, c.budget); got != c.open {
			t.Errorf("openai %v = %q want %q", c.budget, got, c.open)
		}
	}
}

func TestRouterDispatchesOnRoutedProvider(t *testing.T) {
	gem := newReplay(t, nil, `{"candidates":[{"content":{"parts":[{"text":"from gemini"}]}}]}`)
	cla := newReplay(t, nil, claudeText("from claude"))
	oai := newReplay(t, nil, openaiText("from openai"))
	g := NewGeminiJSONProvider("g", gem.Client())
	g.Endpoint = gem.URL
	r := &Router{Drivers: map[string]Provider{
		llmroute.ProviderGoogle: g, llmroute.ProviderAnthropic: anthropicFor(cla), llmroute.ProviderOpenAI: openaiFor(oai),
	}}
	for _, tc := range []struct{ provider, model, want string }{
		{llmroute.ProviderGoogle, "gemini-3.1-flash-lite", "from gemini"},
		{llmroute.ProviderAnthropic, "claude-haiku-5-5", "from claude"},
		{llmroute.ProviderOpenAI, "gpt-6-luna", "from openai"},
		{"", "claude-haiku-5-5", "from claude"},
		{"", "", "from gemini"},
	} {
		res, err := r.Generate(context.Background(), Request{Prompt: "x", Model: tc.model, Provider: tc.provider, Task: "t"})
		if err != nil || res.RawText != tc.want {
			t.Errorf("%+v: %v %+v", tc, err, res)
		}
	}
	missing := &Router{Drivers: map[string]Provider{}}
	if _, err := missing.Generate(context.Background(), Request{Prompt: "x", Model: "claude-haiku-5-5"}); ClassOf(err) != ErrorClassClientError {
		t.Fatalf("no driver: %v", err)
	}
}

func TestNewRouterBuildsDriversForKeys(t *testing.T) {
	r := NewRouter(Keys{Gemini: "g", Anthropic: "a"}, nil)
	if r.Drivers[llmroute.ProviderGoogle] == nil || r.Drivers[llmroute.ProviderAnthropic] == nil || r.Drivers[llmroute.ProviderOpenAI] != nil {
		t.Fatalf("drivers: %v", r.Drivers)
	}
	if id := r.ProviderID(Request{Model: "claude-haiku-5-5"}); id != "anthropic:claude-haiku-5-5" {
		t.Fatalf("id=%s", id)
	}
}

func TestWithRoutingSendsTheRoutedProviderToTheDriver(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/llm-models") {
			_, _ = w.Write([]byte(`{"items":[{"model":"claude-haiku-5-5","provider":"anthropic"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"family":"routed_family","model":"claude-haiku-5-5","thinking_budget":2000}]}`))
	}))
	defer srv.Close()
	t.Setenv(EnvAnthropicKey, "k")
	llmroute.Configure("svc", srv.URL, "")
	llmroute.AllowProviders([]string{llmroute.ProviderAnthropic}, "routed_family")
	cla := newReplay(t, nil, claudeText("routed"))
	r := &Router{Drivers: map[string]Provider{llmroute.ProviderAnthropic: anthropicFor(cla)}}
	res, err := WithRouting(r).Generate(context.Background(), Request{Prompt: "x", Model: "gemini-3.1-flash-lite", Family: "routed_family", Task: "t", Temperature: Temp(0)})
	if err != nil || res.RawText != "routed" {
		t.Fatalf("%v %+v", err, res)
	}
	if cla.bodies[0]["model"] != "claude-haiku-5-5" || cla.bodies[0]["output_config"].(map[string]any)["effort"] != "medium" {
		t.Fatalf("route not applied to the Claude request: %v", cla.bodies[0])
	}
}

func TestRouterSendsGeminiTheSameRequestAsTheBareDriver(t *testing.T) {
	req := Request{
		SystemPrompt: "sys", Prompt: "hint", Model: "gemini-3.1-flash-lite", Task: "convo_hint",
		ResponseSchema: hintSchema, Temperature: Temp(0.7),
	}
	budget := 0
	req.ThinkingBudget = &budget
	canned := `{"candidates":[{"content":{"parts":[{"text":"{}"}]}}]}`
	bare, viaRouter := newReplay(t, nil, canned), newReplay(t, nil, canned)
	direct := NewGeminiJSONProvider("k", bare.Client())
	direct.Endpoint = bare.URL
	routedGemini := NewGeminiJSONProvider("k", viaRouter.Client())
	routedGemini.Endpoint = viaRouter.URL
	router := &Router{Drivers: map[string]Provider{llmroute.ProviderGoogle: routedGemini}}
	if _, err := direct.Generate(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	req.Provider = llmroute.ProviderGoogle
	if _, err := router.Generate(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(bare.bodies[0])
	b, _ := json.Marshal(viaRouter.bodies[0])
	if !bytes.Equal(a, b) || bare.paths[0] != viaRouter.paths[0] || bare.headers[0].Get("x-goog-api-key") != viaRouter.headers[0].Get("x-goog-api-key") {
		t.Fatalf("gemini request changed:\n%s\n%s", a, b)
	}
	if _, has := bare.bodies[0]["generationConfig"].(map[string]any)["temperature"]; !has {
		t.Fatal("gemini must still receive its temperature")
	}
}
