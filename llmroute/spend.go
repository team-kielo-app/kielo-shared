package llmroute

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// ErrFamilyBudgetExceeded is returned when a family has spent its daily budget in this process.
var ErrFamilyBudgetExceeded = errors.New("llm family daily budget reached")

// price is USD per million tokens (input, output including thinking).
type price struct{ in, out float64 }

// prices is the compiled FALLBACK of kielo_shared.llm.pricing, used only when localization.llm_models (the one price
// list) is not loaded or does not price the model; every use after the registry loaded is logged once per model
// (LLM_PRICE_FALLBACK). An unlisted model books at the dearest listed rate, never $0.
var prices = map[string]price{
	"gemini-3.8-flash":      {0.75, 3.75},
	"gemini-3.5-flash":      {1.50, 9.00},
	"gemini-3.1-flash-lite": {0.25, 1.50},
	"gemini-3.5-flash-lite": {0.30, 2.50},
	"gemini-2.5-flash":      {0.30, 2.50},
	"gemini-2.5-flash-lite": {0.10, 0.40},
	"gemini-2.5-pro":        {1.25, 10.00},
	// Fallback only, for an unreachable llm_models: an unlisted OpenAI model must
	// not book at the dearest rate.
	"gpt-4o":        {2.50, 10.00},
	"gpt-4o-mini":   {0.15, 0.60},
	"gpt-6-luna":    {0.10, 0.50},
	"gpt-6.1-terra": {1.00, 5.00},
	"gpt-6.1-sol":   {2.00, 10.00},
	// platform.claude.com pricing, 2026-10-30, prompts up to 100K tokens.
	"claude-haiku-5-5": {0.10, 0.50},
}

var fallbackPrice = price{2.50, 10.00}

var fallbackLogged sync.Map

// priceFor is the registry's price when the process has one for model, else the compiled fallback (logged once per
// model once the registry is loaded: the price list and the code disagree about which models exist).
func priceFor(model string) price {
	defaultMu.RLock()
	c := defaultClient
	defaultMu.RUnlock()
	if c != nil {
		if in, out, ok := c.modelPrice(model); ok {
			return price{in, out}
		}
	}
	p, listed := prices[model]
	if !listed {
		p = fallbackPrice
	}
	if c != nil && c.registryLoaded() {
		if _, seen := fallbackLogged.LoadOrStore(model, true); !seen {
			source := "dearest"
			if listed {
				source = "compiled"
			}
			slog.Warn("LLM_PRICE_FALLBACK llm_models has no price for the model; the compiled price books the call",
				"model", model, "source", source, "usd_per_mtok_in", p.in, "usd_per_mtok_out", p.out)
		}
	}
	return p
}

// EstimateUSD prices one call from llm_models (the price list), falling back to the compiled table; thinking tokens
// bill as output.
func EstimateUSD(model string, in, out, thinking int64) float64 {
	p := priceFor(model)
	return (float64(in)*p.in + float64(out+thinking)*p.out) / 1e6
}

// Spend books per-family USD for the current UTC day in this process. The Go
// services share no counter store, so the per-family cap is per process, like
// the seam's hourly call cap.
type Spend struct {
	mu  sync.Mutex
	day time.Time
	usd map[string]float64
	now func() time.Time
}

// NewSpend returns an empty ledger.
func NewSpend() *Spend { return &Spend{usd: map[string]float64{}, now: time.Now} }

var defaultSpend = NewSpend()

func (s *Spend) roll() {
	day := s.now().UTC().Truncate(24 * time.Hour)
	if !day.Equal(s.day) {
		s.day, s.usd = day, map[string]float64{}
	}
}

// Admit refuses the call when family has already spent budget (0 = no cap).
func (s *Spend) Admit(family string, budget float64) error {
	if budget <= 0 || family == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roll()
	if spent := s.usd[family]; spent >= budget {
		return fmt.Errorf("%w: family=%s spent=$%.4f budget=$%.4f", ErrFamilyBudgetExceeded, family, spent, budget)
	}
	return nil
}

// Book adds usd to family's day total.
func (s *Spend) Book(family string, usd float64) {
	if family == "" || usd <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roll()
	s.usd[family] += usd
}

// Spent is family's booked USD today.
func (s *Spend) Spent(family string) float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roll()
	return s.usd[family]
}

// Admit checks the process-wide ledger against budget.
func Admit(family string, budget float64) error { return defaultSpend.Admit(family, budget) }

// Book books usd on the process-wide ledger.
func Book(family string, usd float64) { defaultSpend.Book(family, usd) }

// Spent is family's USD booked today on the process-wide ledger.
func Spent(family string) float64 { return defaultSpend.Spent(family) }

// ResetSpend clears the process-wide ledger (test hook).
func ResetSpend() { defaultSpend = NewSpend() }
