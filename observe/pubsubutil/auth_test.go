package pubsubutil

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"google.golang.org/api/idtoken"
)

func TestCheckPushIdentity(t *testing.T) {
	ok := map[string]any{"email": "Push@p.iam.gserviceaccount.com", "email_verified": true}
	cases := []struct {
		name    string
		claims  map[string]any
		allowed string
		wantErr bool
	}{
		{"unset keeps audience-only", map[string]any{}, "", false},
		{"listed account", ok, "x@p.iam.gserviceaccount.com, push@p.iam.gserviceaccount.com", false},
		{"stranger account", map[string]any{"email": "evil@other.iam.gserviceaccount.com", "email_verified": true}, "push@p.iam.gserviceaccount.com", true},
		{"unverified email", map[string]any{"email": "push@p.iam.gserviceaccount.com", "email_verified": false}, "push@p.iam.gserviceaccount.com", true},
		{"no email claim", map[string]any{"email_verified": true}, "push@p.iam.gserviceaccount.com", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkPushIdentity(tc.claims, tc.allowed); (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestGetPubSubValidator_ReusesSingletonUnderConcurrency(t *testing.T) {
	defaultValidatorMu.Lock()
	origValidator := defaultValidator
	origFactory := newValidatorFunc
	defaultValidator = nil
	defaultValidatorMu.Unlock()
	t.Cleanup(func() {
		defaultValidatorMu.Lock()
		defaultValidator = origValidator
		newValidatorFunc = origFactory
		defaultValidatorMu.Unlock()
	})

	var created atomic.Int32
	newValidatorFunc = func() (*idtoken.Validator, error) {
		created.Add(1)
		return idtoken.NewValidator(context.Background())
	}

	const goroutines = 50
	var wg sync.WaitGroup
	validators := make([]*idtoken.Validator, goroutines)
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func(idx int) {
			defer wg.Done()
			v, err := getPubSubValidator()
			if err != nil {
				t.Errorf("getPubSubValidator: %v", err)
				return
			}
			validators[idx] = v
		}(i)
	}
	wg.Wait()

	if got := created.Load(); got != 1 {
		t.Fatalf("validator created %d times, want 1", got)
	}
	for i := 1; i < goroutines; i++ {
		if validators[i] != validators[0] {
			t.Fatalf("goroutine %d got different validator pointer", i)
		}
	}
}

func TestVerifyPubSubJWT_EmptyAudienceFailsClosedBeforeValidator(t *testing.T) {
	defaultValidatorMu.Lock()
	origValidator := defaultValidator
	origFactory := newValidatorFunc
	defaultValidator = nil
	newValidatorFunc = func() (*idtoken.Validator, error) {
		t.Fatal("Google ID token validator must not be invoked when audience is empty")
		return nil, nil
	}
	defaultValidatorMu.Unlock()
	t.Cleanup(func() {
		defaultValidatorMu.Lock()
		defaultValidator = origValidator
		newValidatorFunc = origFactory
		defaultValidatorMu.Unlock()
	})

	for _, audience := range []string{"", "   ", "\t\n"} {
		claims, err := VerifyPubSubJWT(context.Background(), "tok", audience)
		if err == nil {
			t.Fatalf("audience=%q: expected error, got nil (claims=%v)", audience, claims)
		}
		if claims != nil {
			t.Fatalf("audience=%q: expected nil claims, got %v", audience, claims)
		}
		if !strings.Contains(err.Error(), "audience is required") {
			t.Fatalf("audience=%q: unexpected error %q", audience, err.Error())
		}
	}
}
