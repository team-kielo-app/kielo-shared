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

const openaiPaidHostMatch = "api.openai.com"

// OpenAIProvider calls the Responses API (POST /v1/responses), the one the
// engine's OpenAIChat uses. Mapping:
//
//	SystemPrompt     -> instructions
//	Prompt           -> one user input item
//	ResponseSchema   -> text.format json_schema, strict (normalized), then validated, one repair turn
//	ResponseMimeType -> text.format json_object (and a JSON-only line, which that mode requires)
//	ThinkingBudget   -> reasoning.effort (see Effort)
//	Temperature      -> sent only to models that accept it
//
// Calls set store:false so learner content is not kept on OpenAI's side.
type OpenAIProvider struct {
	APIKey       string
	HTTPClient   *http.Client
	Endpoint     string // override for tests; defaults to the OpenAI base URL
	DefaultModel string // applied when Request.Model is empty
	Retry        Retry
}

// NewOpenAIProvider builds a provider with production defaults. A nil client
// gets a 60s default; callers' contexts override it.
func NewOpenAIProvider(apiKey string, client *http.Client) *OpenAIProvider {
	if client == nil {
		client = httputil.NewClient(60 * time.Second)
	}
	return &OpenAIProvider{
		APIKey:     apiKey,
		HTTPClient: client,
		Endpoint:   "https://api.openai.com",
		Retry:      Retry{Attempts: DefaultRetryAttempts},
	}
}

// ProviderID round-trips into metric labels: `openai:<model>`.
func (p *OpenAIProvider) ProviderID(req Request) string {
	model := req.Model
	if model == "" {
		model = p.DefaultModel
	}
	return "openai:" + model
}

func (p *OpenAIProvider) Generate(ctx context.Context, req Request) (*Result, error) {
	if p.APIKey == "" {
		return nil, &Error{Class: ErrorClassClientError, Err: errors.New("openai API key not configured")}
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
	if p.Endpoint == "" || strings.Contains(p.Endpoint, openaiPaidHostMatch) {
		if err := admitPaidCall(req.Task, p.ProviderID(req)); err != nil {
			return nil, err
		}
	}
	started := time.Now()
	text, usage, err := converse(ctx, req, llmroute.ProviderOpenAI, func(ctx context.Context, turns []turn, sendTemp bool) (reply, error) {
		return p.call(ctx, req, turns, sendTemp)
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

func (p *OpenAIProvider) call(ctx context.Context, req Request, turns []turn, sendTemp bool) (reply, error) {
	body, err := json.Marshal(buildOpenAIPayload(req, turns, sendTemp))
	if err != nil {
		return reply{}, &Error{Class: ErrorClassMarshal, Err: err}
	}
	endpoint := p.Endpoint
	if endpoint == "" {
		endpoint = "https://api.openai.com"
	}
	respBytes, err := postJSON(ctx, p.HTTPClient, postSpec{
		label:   "openai",
		url:     strings.TrimRight(endpoint, "/") + "/v1/responses",
		headers: map[string]string{"Authorization": "Bearer " + p.APIKey},
		body:    body,
		retry:   p.Retry,
	})
	if err != nil {
		return reply{}, err
	}
	return decodeOpenAIResponse(respBytes, req.Model)
}

func buildOpenAIPayload(req Request, turns []turn, sendTemp bool) map[string]any {
	input := make([]map[string]any, len(turns))
	for i, t := range turns {
		input[i] = map[string]any{"role": t.role, "content": t.content}
	}
	payload := map[string]any{"model": req.Model, "input": input, "store": false}
	instructions := req.SystemPrompt
	switch {
	case req.ResponseSchema != nil:
		payload["text"] = map[string]any{"format": map[string]any{
			"type": "json_schema", "name": "response", "strict": true, "schema": normalizeSchema(req.ResponseSchema, true),
		}}
	case req.ResponseMimeType == "application/json":
		payload["text"] = map[string]any{"format": map[string]any{"type": "json_object"}}
		instructions = withJSONInstruction(instructions)
	}
	if instructions != "" {
		payload["instructions"] = instructions
	}
	if req.MaxOutputTokens > 0 {
		payload["max_output_tokens"] = req.MaxOutputTokens
	}
	if effort := Effort(llmroute.ProviderOpenAI, req.ThinkingBudget); effort != "" {
		payload["reasoning"] = map[string]any{"effort": effort}
	}
	if sendTemp && req.Temperature != nil {
		payload["temperature"] = *req.Temperature
	}
	return payload
}

func decodeOpenAIResponse(respBytes []byte, model string) (reply, error) {
	var decoded struct {
		Status            string `json:"status"`
		IncompleteDetails struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
		Output []struct {
			Type    string `json:"type"`
			Content []struct {
				Type    string `json:"type"`
				Text    string `json:"text"`
				Refusal string `json:"refusal"`
			} `json:"content"`
		} `json:"output"`
		Usage struct {
			Input   int64 `json:"input_tokens"`
			Output  int64 `json:"output_tokens"`
			Details struct {
				Reasoning int64 `json:"reasoning_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(respBytes, &decoded); err != nil {
		return reply{}, &Error{Class: ErrorClassDecode, Err: err}
	}
	reasoning := decoded.Usage.Details.Reasoning
	out := reply{usage: tokenUsage{in: decoded.Usage.Input, out: max(decoded.Usage.Output-reasoning, 0), thinking: reasoning}}
	var sb strings.Builder
	refusal := ""
	for _, item := range decoded.Output {
		if item.Type != "message" {
			continue
		}
		for _, part := range item.Content {
			switch part.Type {
			case "output_text":
				sb.WriteString(part.Text)
			case "refusal":
				refusal = part.Refusal
			}
		}
	}
	out.text = sb.String()
	if refusal != "" && out.text == "" {
		return out, &Error{Class: ErrorClassRefused, Err: errors.New(model + " refused: " + refusal)}
	}
	if decoded.Status != "" && decoded.Status != "completed" {
		reason := decoded.IncompleteDetails.Reason
		if reason == "" {
			reason = decoded.Status
		}
		return out, &Error{Class: ErrorClassTruncated, Err: errors.New(model + " stopped: " + reason)}
	}
	if out.text == "" {
		return out, &Error{Class: ErrorClassEmptyResponse, Err: errors.New("openai returned empty text")}
	}
	return out, nil
}
