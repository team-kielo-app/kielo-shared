package llm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Retry is the transient-failure policy every driver shares: a 429, a 5xx
// (Anthropic's 529 overloaded included) or a connection error is retried with
// exponential backoff, honoring Retry-After. A timeout, a canceled context
// and every other 4xx are deterministic and never retried.
type Retry struct {
	// Attempts is the total number of tries; 0 or 1 means no retry.
	Attempts int
	// Base is the first backoff; each retry doubles it. Zero uses 500ms.
	Base time.Duration
}

const (
	defaultRetryBase = 500 * time.Millisecond
	maxRetryWait     = 8 * time.Second
	// DefaultRetryAttempts is what the Anthropic and OpenAI drivers use. The
	// Gemini driver keeps one try so the request path it served before this
	// policy existed behaves the same.
	DefaultRetryAttempts = 3
)

var retrySleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type postSpec struct {
	label   string
	url     string
	headers map[string]string
	body    []byte
	retry   Retry
}

// statusClass is the error class of a non-200 provider status, shared by every driver.
func statusClass(status int) ErrorClass {
	if status >= http.StatusInternalServerError {
		return ErrorClassServerError
	}
	return ErrorClassClientError
}

func retryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || status >= http.StatusInternalServerError
}

func retryAfter(h http.Header, attempt int, base time.Duration) time.Duration {
	if base <= 0 {
		base = defaultRetryBase
	}
	wait := base << attempt
	if secs, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After"))); err == nil && secs >= 0 {
		wait = time.Duration(secs) * time.Second
	}
	return min(wait, maxRetryWait)
}

// postJSON POSTs spec.body and returns the 200 response body. Every failure is a
// *Error with the class the seam's dashboards expect.
func postJSON(ctx context.Context, client *http.Client, spec postSpec) ([]byte, error) {
	attempts := max(spec.retry.Attempts, 1)
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		body, wait, retry, err := postOnce(ctx, client, spec, attempt)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if !retry || attempt == attempts-1 {
			break
		}
		if sleepErr := retrySleep(ctx, wait); sleepErr != nil {
			return nil, &Error{Class: classifyTransportError(ctx, sleepErr), Err: sleepErr}
		}
	}
	return nil, lastErr
}

func postOnce(
	ctx context.Context, client *http.Client, spec postSpec, attempt int,
) (body []byte, wait time.Duration, retry bool, err error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, spec.url, bytes.NewReader(spec.body))
	if err != nil {
		return nil, 0, false, &Error{Class: ErrorClassMarshal, Err: err}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	// Keys travel in headers: net/http puts the request URL in every transport
	// error, and callers log those errors.
	for k, v := range spec.headers {
		httpReq.Header.Set(k, v)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		class := classifyTransportError(ctx, err)
		return nil, retryAfter(http.Header{}, attempt, spec.retry.Base), class == ErrorClassConnection && ctx.Err() == nil,
			&Error{Class: class, Err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, retryAfter(resp.Header, attempt, spec.retry.Base), retryableStatus(resp.StatusCode), &Error{
			Class: statusClass(resp.StatusCode),
			Err:   fmt.Errorf("%s status=%d body=%s", spec.label, resp.StatusCode, string(respBody)),
		}
	}
	respBody, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		return nil, 0, false, &Error{Class: ErrorClassReadBody, Err: readErr}
	}
	return respBody, 0, false, nil
}

// statusBodyMentions reports whether err is a 4xx whose body names word, the way
// a provider says "this model does not take temperature".
func statusBodyMentions(err error, word string) bool {
	var seamErr *Error
	if !errors.As(err, &seamErr) || seamErr.Class != ErrorClassClientError {
		return false
	}
	return strings.Contains(strings.ToLower(seamErr.Err.Error()), word)
}
