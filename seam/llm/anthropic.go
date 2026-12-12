package llm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/team-kielo-app/kielo-shared/llmroute"
	"github.com/team-kielo-app/kielo-shared/observe/httputil"
)

const (
	anthropicPaidHostMatch = "api.anthropic.com"
	anthropicVersion       = "2023-06-01"
	// DefaultAnthropicMaxTokens matches the Python seam's cap.
	DefaultAnthropicMaxTokens = 16000
)

// AnthropicProvider calls the Messages API (POST /v1/messages) and returns the
// reply text. Mapping:
//
//	SystemPrompt     -> system
//	Prompt           -> one user message
//	ResponseSchema   -> output_config.format json_schema (normalized), then validated, one repair turn
//	ResponseMimeType -> a JSON-only line added to the system prompt
//	ThinkingBudget   -> output_config.effort (see Effort)
//	Temperature      -> not sent: current Claude models reject sampling parameters
type AnthropicProvider struct {
	APIKey       string
	HTTPClient   *http.Client
	Endpoint     string // override for tests; defaults to the Anthropic base URL
	DefaultModel string // applied when Request.Model is empty
	MaxTokens    int
	Retry        Retry
}

// NewAnthropicProvider builds a provider with production defaults. A nil client
// gets a 60s default; callers' contexts override it.
func NewAnthropicProvider(apiKey string, client *http.Client) *AnthropicProvider {
	if client == nil {
		client = httputil.NewClient(60 * time.Second)
	}
	return &AnthropicProvider{
		APIKey:     apiKey,
		HTTPClient: client,
		Endpoint:   "https://api.anthropic.com",
		MaxTokens:  DefaultAnthropicMaxTokens,
		Retry:      Retry{Attempts: DefaultRetryAttempts},
	}
}

// ProviderID round-trips into metric labels: `anthropic:<model>`.
func (p *AnthropicProvider) ProviderID(req Request) string {
	model := req.Model
	if model == "" {
		model = p.DefaultModel
	}
	return "anthropic:" + model
}

func (p *AnthropicProvider) Generate(ctx context.Context, req Request) (*Result, error) {
	if p.APIKey == "" {
		return nil, &Error{Class: ErrorClassClientError, Err: errors.New("anthropic API key not configured")}
	}
	if req.Prompt == "" {
		return nil, &Error{Class: ErrorClassClientError, Err: errors.New("empty prompt")}
	}
	if req.Model == "" {
		req.Model = p.DefaultModel
	}
	if req.Model == "" {
		return nil, &Error{Class: ErrorClassClientError, Err: errNoModel}
	}
	if p.Endpoint == "" || strings.Contains(p.Endpoint, anthropicPaidHostMatch) {
		if err := admitPaidCall(req.Task, p.ProviderID(req)); err != nil {
			return nil, err
		}
	}
	started := time.Now()
	text, usage, err := converse(ctx, req, llmroute.ProviderAnthropic, func(ctx context.Context, turns []turn, _ bool) (reply, error) {
		return p.call(ctx, req, turns)
	})
	if err != nil {
		return nil, err
	}
	return &Result{
		RawText:        text,
		Provider:       p.ProviderID(req),
		LatencyMs:      time.Since(started).Milliseconds(),
		InputTokens:    usage.in,
		OutputTokens:   usage.out,
		ThinkingTokens: usage.thinking,
	}, nil
}

func (p *AnthropicProvider) call(ctx context.Context, req Request, turns []turn) (reply, error) {
	body, err := json.Marshal(buildAnthropicPayload(req, turns, p.MaxTokens))
	if err != nil {
		return reply{}, &Error{Class: ErrorClassMarshal, Err: err}
	}
	endpoint := p.Endpoint
	if endpoint == "" {
		endpoint = "https://api.anthropic.com"
	}
	respBytes, err := postJSON(ctx, p.HTTPClient, postSpec{
		label:   "anthropic",
		url:     strings.TrimRight(endpoint, "/") + "/v1/messages",
		headers: map[string]string{"x-api-key": p.APIKey, "anthropic-version": anthropicVersion},
		body:    body,
		retry:   p.Retry,
	})
	if err != nil {
		return reply{}, err
	}
	return decodeAnthropicResponse(respBytes, req.Model)
}

func buildAnthropicPayload(req Request, turns []turn, maxTokens int) map[string]any {
	if req.MaxOutputTokens > 0 {
		maxTokens = req.MaxOutputTokens
	}
	if maxTokens <= 0 {
		maxTokens = DefaultAnthropicMaxTokens
	}
	messages := make([]map[string]any, len(turns))
	for i, t := range turns {
		messages[i] = map[string]any{"role": t.role, "content": t.content}
	}
	payload := map[string]any{"model": req.Model, "max_tokens": maxTokens, "messages": messages}
	system := req.SystemPrompt
	if req.ResponseSchema == nil && req.ResponseMimeType == "application/json" {
		system = withJSONInstruction(system)
	}
	if system != "" {
		payload["system"] = system
	}
	output := map[string]any{}
	if effort := Effort(llmroute.ProviderAnthropic, req.ThinkingBudget); effort != "" {
		output["effort"] = effort
	}
	if req.ResponseSchema != nil {
		output["format"] = map[string]any{"type": "json_schema", "schema": normalizeSchema(req.ResponseSchema, false)}
	}
	if len(output) > 0 {
		payload["output_config"] = output
	}
	return payload
}

func decodeAnthropicResponse(respBytes []byte, model string) (reply, error) {
	var decoded struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			Input         int64 `json:"input_tokens"`
			Output        int64 `json:"output_tokens"`
			CacheCreation int64 `json:"cache_creation_input_tokens"`
			CacheRead     int64 `json:"cache_read_input_tokens"`
			Details       struct {
				Thinking int64 `json:"thinking_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(respBytes, &decoded); err != nil {
		return reply{}, &Error{Class: ErrorClassDecode, Err: err}
	}
	// The API counts thinking inside output_tokens and reports it again in the
	// details; it is split out so each token is priced once.
	thinking := decoded.Usage.Details.Thinking
	out := reply{usage: tokenUsage{
		in:       decoded.Usage.Input + decoded.Usage.CacheCreation + decoded.Usage.CacheRead,
		out:      max(decoded.Usage.Output-thinking, 0),
		thinking: thinking,
	}}
	var sb strings.Builder
	for _, block := range decoded.Content {
		if block.Type == "text" {
			sb.WriteString(block.Text)
		}
	}
	out.text = sb.String()
	switch decoded.StopReason {
	case "refusal":
		return out, &Error{Class: ErrorClassRefused, Err: errors.New(model + " refused to answer")}
	case "max_tokens", "model_context_window_exceeded":
		return out, &Error{Class: ErrorClassTruncated, Err: errors.New(model + " stopped: " + decoded.StopReason)}
	}
	if out.text == "" {
		return out, &Error{Class: ErrorClassEmptyResponse, Err: errors.New("anthropic returned empty text")}
	}
	return out, nil
}
