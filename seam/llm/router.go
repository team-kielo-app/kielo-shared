package llm

import (
	"context"
	"net/http"
	"os"
	"strings"

	"github.com/team-kielo-app/kielo-shared/llmroute"
)

// Keys are the API keys a process can hand the drivers. An empty key leaves that
// provider without a driver (Google always has one: the compiled default of every
// service, which fails the call itself when its key is missing).
type Keys struct {
	Gemini    string
	Anthropic string
	OpenAI    string
}

// Environment variables the drivers' keys come from. llmroute declares a driver
// drivable (llmroute.RegisterDriver) when its variable is set.
const (
	EnvAnthropicKey = "ANTHROPIC_API_KEY"
	EnvOpenAIKey    = "OPENAI_API_KEY"
)

// driversRegistered runs when this package links in: a binary that carries the
// drivers tells llmroute so, and Configure declares the ones whose key is set.
var _ = registerDrivers()

func registerDrivers() bool {
	llmroute.RegisterDriver(llmroute.ProviderAnthropic, EnvAnthropicKey)
	llmroute.RegisterDriver(llmroute.ProviderOpenAI, EnvOpenAIKey)
	return true
}

// KeysFromEnv reads the Anthropic and OpenAI keys from the environment; the
// Gemini key stays the caller's, since each service names it its own way.
func KeysFromEnv(gemini string) Keys {
	return Keys{
		Gemini:    gemini,
		Anthropic: strings.TrimSpace(os.Getenv(EnvAnthropicKey)),
		OpenAI:    strings.TrimSpace(os.Getenv(EnvOpenAIKey)),
	}
}

// Router is the provider-neutral Provider: it sends each request to the driver of
// the provider the route resolved (Request.Provider, set by WithRouting), or the
// one the model name implies. Wrap it like any provider:
//
//	llm.WithRouting(llm.WithMetrics(llm.NewRouter(llm.KeysFromEnv(geminiKey), client)))
type Router struct {
	Drivers map[string]Provider
}

// NewRouter builds the drivers the keys allow, all on client (nil: each driver's default).
func NewRouter(keys Keys, client *http.Client) *Router {
	r := &Router{Drivers: map[string]Provider{llmroute.ProviderGoogle: NewGeminiJSONProvider(keys.Gemini, client)}}
	if keys.Anthropic != "" {
		r.Drivers[llmroute.ProviderAnthropic] = NewAnthropicProvider(keys.Anthropic, client)
	}
	if keys.OpenAI != "" {
		r.Drivers[llmroute.ProviderOpenAI] = NewOpenAIProvider(keys.OpenAI, client)
	}
	return r
}

func providerOf(req Request) string {
	if req.Provider != "" {
		return req.Provider
	}
	if p := llmroute.InferProvider(req.Model); p != "" {
		return p
	}
	return llmroute.ProviderGoogle
}

func (r *Router) driver(req Request) (drv Provider, name string) {
	name = providerOf(req)
	return r.Drivers[name], name
}

// ProviderID forwards to the serving driver so metrics split by provider and model.
func (r *Router) ProviderID(req Request) string {
	d, name := r.driver(req)
	if p, ok := d.(interface{ ProviderID(Request) string }); ok {
		return p.ProviderID(req)
	}
	return name + ":" + req.Model
}

func (r *Router) Generate(ctx context.Context, req Request) (*Result, error) {
	d, name := r.driver(req)
	if d == nil {
		return nil, &Error{Class: ErrorClassClientError, Err: errNoDriver(name)}
	}
	return d.Generate(ctx, req)
}

type errNoDriver string

func (e errNoDriver) Error() string {
	return "no driver for provider " + string(e) + ": its API key is not configured"
}
