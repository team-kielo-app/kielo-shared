package pubsubutil

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/team-kielo-app/kielo-shared/observe"
	"google.golang.org/api/idtoken"
	"google.golang.org/api/option"
)

var (
	defaultValidatorMu sync.Mutex
	defaultValidator   *idtoken.Validator
	newValidatorFunc   = func() (*idtoken.Validator, error) {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.MaxIdleConns = 16
		tr.MaxIdleConnsPerHost = 8
		tr.IdleConnTimeout = 90 * time.Second
		return idtoken.NewValidator(
			context.Background(),
			option.WithHTTPClient(&http.Client{
				Timeout:   10 * time.Second,
				Transport: observe.TracingTransport(tr),
			}),
		)
	}
)

func getPubSubValidator() (*idtoken.Validator, error) {
	defaultValidatorMu.Lock()
	defer defaultValidatorMu.Unlock()
	if defaultValidator != nil {
		return defaultValidator, nil
	}
	v, err := newValidatorFunc()
	if err != nil {
		return nil, err
	}
	defaultValidator = v
	return v, nil
}

// VerifyPubSubJWT validates a Google-issued ID token (the kind Pub/Sub
// push subscriptions sign their requests with) for the supplied
// audience. Returns the validated claims map.
//
// Uses a process-wide singleton *idtoken.Validator so Google's JWKS cert
// cache and shared HTTP connection pool are reused across push deliveries.
// The per-request ctx bounds the Validate call itself.
func VerifyPubSubJWT(ctx context.Context, tokenString, audience string) (map[string]any, error) {
	audience = strings.TrimSpace(audience)
	if audience == "" {
		return nil, fmt.Errorf("pubsub push audience is required")
	}

	validator, err := getPubSubValidator()
	if err != nil {
		return nil, fmt.Errorf("failed to create ID token validator: %w", err)
	}

	payload, err := validator.Validate(ctx, tokenString, audience)
	if err != nil {
		return nil, fmt.Errorf("failed to validate Google JWT: %w", err)
	}

	if err := checkPushIdentity(payload.Claims, os.Getenv(PushServiceAccountsEnv)); err != nil {
		return nil, err
	}

	return payload.Claims, nil
}

// PushServiceAccountsEnv lists the service-account emails allowed to push to
// this service (comma-separated). Google signs an ID token for any caller
// that holds a service account, so signature plus audience alone admits a
// stranger who mints a token for this service's URL. When set, the token's
// verified email must be one of these. Unset keeps the audience-only check.
const PushServiceAccountsEnv = "PUBSUB_PUSH_SERVICE_ACCOUNTS"

func checkPushIdentity(claims map[string]any, allowedCSV string) error {
	var allowed []string
	for _, e := range strings.Split(allowedCSV, ",") {
		if e = strings.TrimSpace(e); e != "" {
			allowed = append(allowed, e)
		}
	}
	if len(allowed) == 0 {
		return nil
	}
	email, _ := claims["email"].(string)
	if verified, _ := claims["email_verified"].(bool); !verified || email == "" {
		return fmt.Errorf("push token has no verified service account email")
	}
	for _, a := range allowed {
		if strings.EqualFold(a, email) {
			return nil
		}
	}
	return fmt.Errorf("push token service account %q is not allowed", email)
}
