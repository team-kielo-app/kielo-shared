package llmroute

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	usagePath       = "/internal/api/v3/localization/llm-usage"
	reservoirSize   = 512
	defaultFlushGap = 5 * time.Minute
	flushTimeout    = 3 * time.Second
)

// Call outcomes (Sample.Outcome). Empty means OutcomeOK unless Error is set.
const (
	OutcomeOK            = "ok"
	OutcomeError         = "error"
	OutcomeRefused       = "refused"
	OutcomeInvalidOutput = "invalid_output"
)

// Sample is one finished model call.
type Sample struct {
	Family         string
	Model          string
	InputTokens    int64
	OutputTokens   int64
	ThinkingTokens int64
	USD            float64
	Latency        time.Duration
	// Error marks a failed call; it is the same as Outcome == OutcomeError.
	Error   bool
	Retries int64
	// Outcome is ok, error, refused or invalid_output. A call that failed or was
	// refused by the provider counts under errors; invalid_output is the caller's
	// quality verdict and is counted through RecordOutcome, not here.
	Outcome string
	// Fallback marks a call that ran the compiled default because the route's model
	// was refused (Route.Requested != ""); it counts under the model that ran.
	Fallback bool

	// The fields below only shape the LLM_USAGE log line; the rollup ignores them.

	// Task names the call site; empty means Family.
	Task string
	// Provider is the provider of Model (Route.Provider); empty means InferProvider(Model).
	Provider string
	// Requested is the model the route asked for (Route.Requested on a fallback);
	// empty means Model, the call ran what it asked for.
	Requested string
	// Variant is VariantRoute or VariantCandidate (Route.Variant); empty means VariantRoute.
	Variant string
	// InputSHA is PromptSHA(model, prompt) of the call's input; empty prints "-".
	InputSHA string
}

// PromptSHA is a 12-hex-character hash of the model and the prompt text. Two calls
// with the same value sent the same input, so repeat calls can be counted from the
// LLM_USAGE lines without storing the prompt. A separator that cannot occur in the
// text keeps ("ab", "c") and ("a", "bc") apart.
func PromptSHA(model string, parts ...string) string {
	h := sha256.New()
	h.Write([]byte(model))
	for _, p := range parts {
		h.Write([]byte{0x1f})
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// UsageLine renders the one-per-call LLM_USAGE line, the same text the Python
// llmroute writes:
//
//	LLM_USAGE task= service= family= provider= model= requested= variant= in= out= thinking= usd= latency_ms= outcome= fallback= in_sha=
//
// The field order is a contract. The "LLM_USAGE task=" prefix feeds the llm_calls
// log metric, whose label extractors read task= and model=, and "in= out=
// thinking= usd=" stay contiguous for the tools that tally spend from log text.
// Values never contain spaces ("-" when empty) and usd is fixed-point, never 1e-05.
func UsageLine(service string, s Sample) string {
	outcome := s.Outcome
	switch outcome {
	case OutcomeOK, OutcomeError, OutcomeRefused, OutcomeInvalidOutput:
	default:
		outcome = OutcomeOK
	}
	if s.Error && outcome == OutcomeOK {
		outcome = OutcomeError
	}
	task, provider, requested, variant := s.Task, s.Provider, s.Requested, s.Variant
	if task == "" {
		task = s.Family
	}
	if provider == "" {
		provider = InferProvider(s.Model)
	}
	if requested == "" {
		requested = s.Model
	}
	if variant == "" {
		variant = VariantRoute
	}
	fallback := 0
	if s.Fallback {
		fallback = 1
	}
	return fmt.Sprintf(
		"LLM_USAGE task=%s service=%s family=%s provider=%s model=%s requested=%s variant=%s "+
			"in=%d out=%d thinking=%d usd=%.6f latency_ms=%d outcome=%s fallback=%d in_sha=%s",
		logValue(task), logValue(service), logValue(s.Family), logValue(provider), logValue(s.Model), logValue(requested),
		logValue(variant), s.InputTokens, s.OutputTokens, s.ThinkingTokens, s.USD, s.Latency.Milliseconds(), outcome, fallback,
		logValue(s.InputSHA),
	)
}

func logValue(v string) string {
	if v = strings.Join(strings.Fields(v), "_"); v != "" {
		return v
	}
	return "-"
}

type usageKey struct {
	hour                   time.Time
	service, family, model string
}

type usageAgg struct {
	calls, in, out, thinking, errors, retries int64
	accepted, rejected, fallbacks             int64
	usd                                       float64
	lat                                       []int
	seen                                      int64
}

// UsageRow is the wire shape of one rollup row (matches localization.llm_usage_hourly).
type UsageRow struct {
	Hour           time.Time `json:"hour"`
	Service        string    `json:"service"`
	Family         string    `json:"family"`
	Model          string    `json:"model"`
	Calls          int64     `json:"calls"`
	InputTokens    int64     `json:"input_tokens"`
	OutputTokens   int64     `json:"output_tokens"`
	ThinkingTokens int64     `json:"thinking_tokens"`
	USD            float64   `json:"usd"`
	Errors         int64     `json:"errors"`
	Retries        int64     `json:"retries"`
	Accepted       int64     `json:"accepted"`
	Rejected       int64     `json:"rejected"`
	Fallbacks      int64     `json:"fallbacks"`
	LatencyMsP50   *int      `json:"latency_ms_p50"`
	LatencyMsP95   *int      `json:"latency_ms_p95"`
}

// Recorder aggregates samples in-process per (hour, service, family, model) and
// flushes them to kielo-localization. It never blocks or fails a model call.
type Recorder struct {
	service string
	on      bool
	url     string
	apiKey  string
	http    *http.Client
	now     func() time.Time

	mu   sync.Mutex
	aggs map[usageKey]*usageAgg
	rng  uint64
}

// NewRecorder builds a recorder posting to baseURL. Empty baseURL makes Record a no-op.
func NewRecorder(service, baseURL, internalAPIKey string) *Recorder {
	return &Recorder{
		service: service,
		on:      strings.TrimSpace(baseURL) != "",
		url:     strings.TrimSuffix(strings.TrimSpace(baseURL), "/") + usagePath,
		apiKey:  internalAPIKey,
		http:    &http.Client{Timeout: flushTimeout},
		now:     time.Now,
		aggs:    map[usageKey]*usageAgg{},
		rng:     88172645463325252,
	}
}

func (r *Recorder) enabled() bool { return r != nil && r.on }

// Record adds one call. Latency percentiles come from a bounded reservoir.
func (r *Recorder) Record(s Sample) {
	if !r.enabled() || s.Family == "" {
		return
	}
	k := usageKey{hour: r.now().UTC().Truncate(time.Hour), service: r.service, family: s.Family, model: s.Model}
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.agg(k)
	a.calls++
	a.in += s.InputTokens
	a.out += s.OutputTokens
	a.thinking += s.ThinkingTokens
	a.usd += s.USD
	a.retries += s.Retries
	if s.Error || s.Outcome == OutcomeError || s.Outcome == OutcomeRefused {
		a.errors++
	}
	if s.Fallback {
		a.fallbacks++
	}
	ms := int(s.Latency.Milliseconds())
	a.seen++
	if len(a.lat) < reservoirSize {
		a.lat = append(a.lat, ms)
	} else if j := r.next() % uint64(a.seen); j < reservoirSize {
		a.lat[j] = ms
	}
}

// agg returns the bucket for k; the caller holds r.mu.
func (r *Recorder) agg(k usageKey) *usageAgg {
	a := r.aggs[k]
	if a == nil {
		a = &usageAgg{}
		r.aggs[k] = a
	}
	return a
}

// RecordOutcome counts n outputs of model for family that a caller's own check
// accepted or rejected (a scene draft that passed its gates, a publish decision).
func (r *Recorder) RecordOutcome(family, model string, accepted bool, n int64) {
	if !r.enabled() || family == "" || model == "" || n <= 0 {
		return
	}
	k := usageKey{hour: r.now().UTC().Truncate(time.Hour), service: r.service, family: family, model: model}
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.agg(k)
	if accepted {
		a.accepted += n
	} else {
		a.rejected += n
	}
}

func (r *Recorder) next() uint64 {
	r.rng ^= r.rng << 13
	r.rng ^= r.rng >> 7
	r.rng ^= r.rng << 17
	return r.rng
}

func percentile(sorted []int, p float64) int {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(p*float64(len(sorted))+0.5) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// Drain returns and clears the accumulated rows.
func (r *Recorder) Drain() []UsageRow {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	aggs := r.aggs
	r.aggs = map[usageKey]*usageAgg{}
	r.mu.Unlock()
	rows := make([]UsageRow, 0, len(aggs))
	for k, a := range aggs {
		row := UsageRow{
			Hour: k.hour, Service: k.service, Family: k.family, Model: k.model, Calls: a.calls,
			InputTokens: a.in, OutputTokens: a.out, ThinkingTokens: a.thinking, USD: a.usd,
			Errors: a.errors, Retries: a.retries, Accepted: a.accepted, Rejected: a.rejected, Fallbacks: a.fallbacks,
		}
		// An outcome-only bucket has no call to time; nil leaves the stored percentiles alone.
		if len(a.lat) > 0 {
			sort.Ints(a.lat)
			p50, p95 := percentile(a.lat, 0.50), percentile(a.lat, 0.95)
			row.LatencyMsP50, row.LatencyMsP95 = &p50, &p95
		}
		rows = append(rows, row)
	}
	return rows
}

// Flush posts the accumulated rows. On failure the rows are put back for the next flush.
func (r *Recorder) Flush(ctx context.Context) error {
	rows := r.Drain()
	if len(rows) == 0 {
		return nil
	}
	if err := r.post(ctx, rows); err != nil {
		r.restore(rows)
		return err
	}
	return nil
}

func (r *Recorder) post(ctx context.Context, rows []UsageRow) error {
	body, err := json.Marshal(map[string]any{"rows": rows})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if r.apiKey != "" {
		req.Header.Set("X-Internal-API-Key", r.apiKey)
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= http.StatusMultipleChoices {
		return &statusError{code: resp.StatusCode}
	}
	return nil
}

type statusError struct{ code int }

func (e *statusError) Error() string { return "llm-usage: status " + http.StatusText(e.code) }

// restore merges rows that failed to post back into the live buckets (counters only).
func (r *Recorder) restore(rows []UsageRow) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, u := range rows {
		a := r.agg(usageKey{hour: u.Hour, service: u.Service, family: u.Family, model: u.Model})
		a.calls += u.Calls
		a.in += u.InputTokens
		a.out += u.OutputTokens
		a.thinking += u.ThinkingTokens
		a.usd += u.USD
		a.errors += u.Errors
		a.retries += u.Retries
		a.accepted += u.Accepted
		a.rejected += u.Rejected
		a.fallbacks += u.Fallbacks
	}
}

// Run flushes every gap (default 5 min) until ctx ends, then once more.
func (r *Recorder) Run(ctx context.Context, gap time.Duration) {
	if !r.enabled() {
		return
	}
	if gap <= 0 {
		gap = defaultFlushGap
	}
	t := time.NewTicker(gap)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), flushTimeout)
			_ = r.Flush(fctx)
			cancel()
			return
		case <-t.C:
			// A tick racing shutdown flushes with a canceled ctx; the final flush above covers it.
			// The message must not start with "LLM_USAGE ": that prefix is the per-call usage line.
			if err := r.Flush(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("llmroute: usage flush failed", "err", err)
			}
		}
	}
}

var (
	recorderMu sync.RWMutex
	recorder   *Recorder
)

// StartUsage installs the process-wide recorder for the Configure'd service and
// starts its flush loop; it stops when ctx ends.
func StartUsage(ctx context.Context, baseURL, internalAPIKey string, gap time.Duration) {
	rec := NewRecorder(Service(), baseURL, internalAPIKey)
	recorderMu.Lock()
	recorder = rec
	recorderMu.Unlock()
	go rec.Run(ctx, gap)
}

// Record logs the call's one LLM_USAGE line (see UsageLine), with or without a
// store, and adds it to the process-wide recorder (a no-op until StartUsage).
func Record(s Sample) {
	slog.Info(UsageLine(Service(), s))
	recorderMu.RLock()
	rec := recorder
	recorderMu.RUnlock()
	rec.Record(s)
}

// FlushUsage posts the pending usage rollup now and waits for the answer, bounded
// by ctx (and the recorder's own 3 s client timeout). Call it from the shutdown
// path after the last model call: StartUsage's final flush runs on a goroutine
// that nothing waits for, so a process that exits right after canceling its
// context can lose the last interval. A failed post keeps the rows for the next
// flush and returns the error. A no-op until StartUsage.
func FlushUsage(ctx context.Context) error {
	recorderMu.RLock()
	rec := recorder
	recorderMu.RUnlock()
	return rec.Flush(ctx)
}

// RecordOutcome counts n accepted or rejected outputs on the process-wide
// recorder (no-op until StartUsage).
func RecordOutcome(family, model string, accepted bool, n int64) {
	recorderMu.RLock()
	rec := recorder
	recorderMu.RUnlock()
	rec.RecordOutcome(family, model, accepted, n)
}
