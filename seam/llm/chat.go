package llm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

// The Anthropic and OpenAI drivers share one call flow: send the prompt, and
// when the request has a ResponseSchema check the reply against it, with one
// repair turn when it fails.

type turn struct{ role, content string }

type tokenUsage struct{ in, out, thinking int64 }

func (u tokenUsage) add(o tokenUsage) tokenUsage {
	return tokenUsage{u.in + o.in, u.out + o.out, u.thinking + o.thinking}
}

type reply struct {
	text  string
	usage tokenUsage
}

// turnCaller makes one provider call for the conversation so far. sendTemp is
// false when the temperature must be left out.
type turnCaller func(ctx context.Context, turns []turn, sendTemp bool) (reply, error)

const jsonOnlyInstruction = "Reply with a single JSON object and nothing else: no code fence, no text before or after it."

// withJSONInstruction appends the JSON-only line to a system prompt, for the
// providers that have no JSON mode without a schema.
func withJSONInstruction(system string) string {
	if system == "" {
		return jsonOnlyInstruction
	}
	return system + "\n\n" + jsonOnlyInstruction
}

func repairPrompt(cause error) string {
	return fmt.Sprintf("Your reply did not match the required JSON schema (%v). Reply again with only the corrected JSON.", cause)
}

// converse runs the shared flow. sendTemp starts as whether the model takes a
// temperature; a 4xx that blames the temperature retries the call without it.
func converse(ctx context.Context, req Request, provider string, call turnCaller) (string, tokenUsage, error) {
	sendTemp := req.Temperature != nil && !rejectsTemperature(provider, req.Model)
	if req.Temperature != nil && !sendTemp {
		slog.DebugContext(ctx, "LLM temperature dropped: the model rejects sampling parameters",
			"provider", provider, "model", req.Model, "task", req.Task, "temperature", *req.Temperature)
	}
	turns := []turn{{role: "user", content: req.Prompt}}
	var total tokenUsage
	step := func() (reply, error) {
		out, err := call(ctx, turns, sendTemp)
		if err != nil && sendTemp && statusBodyMentions(err, "temperature") {
			sendTemp = false
			slog.DebugContext(ctx, "LLM temperature dropped: the provider refused it",
				"provider", provider, "model", req.Model, "task", req.Task)
			out, err = call(ctx, turns, false)
		}
		total = total.add(out.usage)
		return out, err
	}
	out, err := step()
	if err != nil {
		return "", total, err
	}
	if req.ResponseSchema == nil {
		return out.text, total, nil
	}
	checked, verr := checkSchemaReply(out.text, req.ResponseSchema)
	if verr == nil {
		return checked, total, nil
	}
	slog.WarnContext(ctx, "LLM reply broke the response schema; one repair attempt",
		"provider", provider, "model", req.Model, "task", req.Task, "err", verr)
	turns = append(turns, turn{role: "assistant", content: out.text}, turn{role: "user", content: repairPrompt(verr)})
	out, err = step()
	if err != nil {
		return "", total, err
	}
	checked, verr = checkSchemaReply(out.text, req.ResponseSchema)
	if verr != nil {
		return "", total, &Error{
			Class: ErrorClassInvalidOutput,
			Err:   fmt.Errorf("%s reply still breaks the schema after a repair: %w", provider, verr),
		}
	}
	return checked, total, nil
}

func hasAnyPrefix(model string, prefixes ...string) bool {
	name := strings.ToLower(strings.TrimSpace(model))
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// rejectsTemperature says whether the model answers a 400 to a temperature:
// every current Claude model, and OpenAI's reasoning families. Gemini takes it.
func rejectsTemperature(provider, model string) bool {
	switch provider {
	case "anthropic":
		return !hasAnyPrefix(model, "claude-3", "claude-2", "claude-instant")
	case "openai":
		return hasAnyPrefix(model, "gpt-5", "gpt-6", "o1", "o3", "o4")
	}
	return false
}

var errNoModel = errors.New("no model: the llm route or Request.Model supplies it")
