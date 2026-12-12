package llm

import "github.com/team-kielo-app/kielo-shared/llmroute"

// lowEffortMaxBudget is the largest Gemini thinking budget that still maps to
// low effort. Mirrors _LOW_EFFORT_MAX_BUDGET in the Python seam and the engine.
const lowEffortMaxBudget = 1024

// Effort maps a route's thinking budget (a Gemini token budget) to the effort
// level the provider takes. nil or a negative budget returns "" and leaves the
// model's own default; up to 1024 is "low", more is "medium". Budget 0 asks for
// no reasoning: OpenAI takes "none", current Claude models cannot turn thinking
// off so it is "low" there. It is the one copy of claude_effort / openai_effort.
// Gemini keeps the token budget and does not use this.
func Effort(provider string, budget *int) string {
	if budget == nil || *budget < 0 {
		return ""
	}
	switch {
	case *budget == 0 && provider == llmroute.ProviderOpenAI:
		return "none"
	case *budget <= lowEffortMaxBudget:
		return "low"
	default:
		return "medium"
	}
}
