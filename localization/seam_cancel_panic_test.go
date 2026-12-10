package localization

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type gatedPanicProvider struct {
	calls        atomic.Int32
	shouldPanic  atomic.Bool
	started      chan struct{}
	release      chan struct{}
	providerName string
}

func (p *gatedPanicProvider) ProviderID() string { return p.providerName }

func (p *gatedPanicProvider) TranslateBatch(ctx context.Context, items []TranslationItem, opts TranslateOptions) ([]TranslationResult, error) {
	p.calls.Add(1)
	if p.started != nil {
		select {
		case <-p.started:
		default:
			close(p.started)
		}
	}
	if p.release != nil {
		select {
		case <-p.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if p.shouldPanic.Load() {
		panic("provider exploded")
	}
	out := make([]TranslationResult, len(items))
	for i, it := range items {
		out[i] = TranslationResult{Text: opts.TargetLocale + ":" + it.Text, Provider: p.providerName}
	}
	return out, nil
}

func TestSeam_TranslateBatchReleasesKeysOnProviderPanic(t *testing.T) {
	prov := &gatedPanicProvider{providerName: "panic-prov"}
	prov.shouldPanic.Store(true)
	reg := NewRegistry()
	require.NoError(t, reg.Register(prov.ProviderID(), prov))
	require.NoError(t, reg.Route("en", "vi", prov.ProviderID()))
	seam := NewSeam(reg, NoopCache{}, MapOverrideStore{}, NewCountingMetrics(), SeamConfig{})
	ref := SourceRef{Namespace: "ns", SourceID: "p1", SourceVersion: "v1", SourceText: "Hello"}

	didPanic := false
	func() {
		defer func() {
			if recover() != nil {
				didPanic = true
			}
		}()
		_ = seam.TranslateBatch(context.Background(), []SourceRef{ref}, "vi")
	}()
	if !didPanic {
		t.Fatal("expected TranslateBatch to panic")
	}

	// Next call must NOT hang on leaked batchInFlight key.
	prov.shouldPanic.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := seam.TranslateBatch(ctx, []SourceRef{ref}, "vi")
	if len(got) != 1 || got[0] != "vi:Hello" {
		t.Fatalf("got %v, want [vi:Hello]", got)
	}
}

func TestSeam_ResolveDetachesLeaderCancelAndRespectsWaiterDeadline(t *testing.T) {
	prov := &gatedPanicProvider{
		providerName: "gated-prov",
		started:      make(chan struct{}),
		release:      make(chan struct{}),
	}
	reg := NewRegistry()
	require.NoError(t, reg.Register(prov.ProviderID(), prov))
	require.NoError(t, reg.Route("en", "vi", prov.ProviderID()))
	seam := NewSeam(reg, NoopCache{}, MapOverrideStore{}, NewCountingMetrics(), SeamConfig{})
	ref := SourceRef{Namespace: "ns", SourceID: "sf1", SourceVersion: "v1", SourceText: "Coffee"}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan string, 1)
	go func() {
		leaderDone <- seam.Translate(leaderCtx, ref, "vi")
	}()
	<-prov.started

	waiterDone := make(chan string, 1)
	go func() {
		waiterDone <- seam.Translate(context.Background(), ref, "vi")
	}()

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer shortCancel()
	shortGot := seam.Translate(shortCtx, ref, "vi")
	if shortGot != "Coffee" {
		t.Fatalf("short-deadline waiter got %q, want fallback Coffee", shortGot)
	}

	// Cancel leader; waiter must still receive the translated result when provider finishes!
	cancelLeader()
	if got := <-leaderDone; got != "Coffee" {
		t.Fatalf("canceled leader got %q, want fallback Coffee", got)
	}
	close(prov.release)
	if got := <-waiterDone; got != "vi:Coffee" {
		t.Fatalf("waiter got %q after leader cancel, want vi:Coffee", got)
	}
	if prov.calls.Load() != 1 {
		t.Fatalf("provider calls = %d, want 1", prov.calls.Load())
	}
}
