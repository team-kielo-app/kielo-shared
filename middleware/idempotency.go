// idempotency.go: dedupe POST/PATCH/DELETE retries by Idempotency-Key.
//
// Mobile apps on flaky connections love to retry mutations: scenario
// start, achievement grant, subscription cancel. Without an idempotency
// key, a transport-layer retry of a 200-OK that the client missed
// produces a duplicate side effect (two scenarios, two grants, two
// subscription mutations). RFC draft-ietf-httpapi-idempotency-key
// pins a single header — `Idempotency-Key: <client-chosen string>` —
// and tells the server to remember the response for one TTL window
// and replay it on retry.
//
// Storage: a Redis instance keyed by
//   "idem:<route_signature>:<auth_subject>:<key>"
// where route_signature = METHOD + path-template (so /me/items/{a}/{b}
// shares one slot regardless of a/b values), auth_subject = the JWT
// user id (or X-API-Key fingerprint for service-to-service), and key
// is the client-supplied header value. Per-subject namespacing prevents
// one client's key from leaking another's response.
//
// Concurrency: SetNX with a "lock" sentinel handles the read-then-write
// race. The first request wins, runs the handler, then writes the real
// captured response over the lock. Concurrent retries see the lock and
// short-circuit to a 409 IDEMPOTENT_REQUEST_IN_FLIGHT — clients then
// poll or retry after a backoff, at which point the captured response
// is ready.
//
// Skip rules:
//   - GET / HEAD / OPTIONS: always pass through (already idempotent).
//   - Missing Idempotency-Key header: pass through (opt-in by client).
//   - Errors during the upstream handler are NOT cached — clients
//     should be able to retry past a transient failure with the same
//     key and get a fresh attempt.
//
// Apply per-route or per-group; safe to mount on the entire /api/v3
// surface since the missing-header case is a no-op.

package middleware

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
)

const idempotencyLockPrefix = "lock:"

var releaseIdempotencyLockScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

var storeIdempotentResponseScript = redis.NewScript(`
local cur = redis.call("GET", KEYS[1])
if (not cur) or cur == ARGV[1] then
	redis.call("SET", KEYS[1], ARGV[2], "PX", ARGV[3])
	return 1
end
return 0
`)

// idempotencyRedisTimeout bounds every Redis call the middleware makes. Redis
// is one VM; when it is down or hung a mutation must carry on unguarded in
// well under a second instead of waiting on the client's own timeouts.
const idempotencyRedisTimeout = 300 * time.Millisecond

// IdempotencyOptions configures the middleware. Zero values are valid:
// ResponseTTL defaults to 24h, LockTTL to 30s, KeyMaxLen to 255.
type IdempotencyOptions struct {
	// Redis is the storage backend. Required — pass nil to disable.
	Redis *redis.Client
	// ResponseTTL is how long a captured response stays replayable.
	// Mobile clients typically retry within seconds-to-minutes; 24h
	// gives a comfortable margin for app-suspend / wake-up cycles.
	ResponseTTL time.Duration
	// LockTTL bounds how long a concurrent retry waits before the
	// in-flight lock auto-expires. Should be longer than the slowest
	// expected handler runtime; default 30s is generous for any
	// non-LLM handler.
	LockTTL time.Duration
	// KeyMaxLen rejects pathologically large keys (defense against a
	// client choosing a megabyte string and blowing out Redis memory).
	KeyMaxLen int
	// Subject extracts the auth subject (user id, API-key fingerprint)
	// from the request context — used to namespace keys per caller so
	// a malicious client can't poison another client's idempotency
	// slot. When nil, defaults to extracting user identity from Echo
	// context ("user" *Claims or "userID" uuid.UUID/string). When empty,
	// caching is bypassed unless AllowAnonymous is explicitly true.
	Subject func(c echo.Context) string
	// AllowAnonymous explicitly opts into sharing an "anonymous" bucket
	// when Subject returns empty. Default false (fail closed: bypass
	// cache to prevent cross-user response leaks).
	AllowAnonymous bool
}

// idempotencyResult is the captured shape stored in Redis between the
// initial request and any replay. Keep small and JSON-serializable.
type idempotencyResult struct {
	Status int               `json:"status"`
	Body   []byte            `json:"body"`
	Header map[string]string `json:"header,omitempty"`
}

// captureResponseWriter buffers the handler's writes so we can serialize
// the full response after the chain returns. Mirrors the pattern in
// SingletonEnvelopeWrapper.
type captureResponseWriter struct {
	http.ResponseWriter
	status      int
	buf         bytes.Buffer
	wrote       bool
	passThrough bool
	hijacked    bool
}

func (w *captureResponseWriter) WriteHeader(code int) {
	if w.passThrough {
		w.ResponseWriter.WriteHeader(code)
		w.wrote = true
		w.status = code
		return
	}
	if w.wrote {
		return
	}
	w.status = code
	w.wrote = true
}

func (w *captureResponseWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	if w.passThrough {
		return w.ResponseWriter.Write(b)
	}
	return w.buf.Write(b)
}

// Hijack implements http.Hijacker so reverse-proxy WebSocket upgrades
// can take over the underlying TCP connection through this wrapper.
// The embedded http.ResponseWriter only promotes interface methods
// (Header / Write / WriteHeader); Hijack lives on the concrete type
// behind the interface and isn't promoted, so we have to forward it
// explicitly. Idempotency caching is meaningless for an upgraded
// connection — the response body is empty and the protocol switch
// can't be replayed — so the safe behavior on upgrade is to
// short-circuit caching and hand control to the underlying writer.
func (w *captureResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("kielo-shared/middleware: underlying ResponseWriter is not an http.Hijacker")
	}
	w.hijacked = true
	w.passThrough = true
	return hj.Hijack()
}

// Flush implements http.Flusher so SSE / streaming handlers behave
// correctly when this middleware is in the chain. Body buffering is
// abandoned on first flush — caching a partial stream would replay a
// truncated response on retry, which is worse than skipping the cache.
func (w *captureResponseWriter) Flush() {
	w.enablePassThrough()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap exposes the underlying ResponseWriter so http.NewResponseController
// in callers can find any interface (Pusher, ReadDeadlineSetter, …) we
// haven't explicitly proxied.
func (w *captureResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *captureResponseWriter) enablePassThrough() {
	if w.passThrough {
		return
	}
	w.passThrough = true
	if w.wrote {
		w.ResponseWriter.WriteHeader(w.status)
	}
	if w.buf.Len() > 0 {
		_, _ = w.ResponseWriter.Write(w.buf.Bytes())
		w.buf.Reset()
	}
}

// resolvedIdempotencyOptions holds Idempotency middleware options after
// zero-value defaults have been resolved. Internal helper type — splits
// the validated config out of the public IdempotencyOptions struct so
// the per-request handler can be a small flat function.
type resolvedIdempotencyOptions struct {
	rdb            *redis.Client
	responseTTL    time.Duration
	lockTTL        time.Duration
	keyMaxLen      int
	subjectFn      func(c echo.Context) string
	allowAnonymous bool
}

func defaultIdempotencySubject(c echo.Context) string {
	switch u := c.Get("user").(type) {
	case *Claims:
		if u != nil && u.UserID != uuid.Nil {
			return "user:" + u.UserID.String()
		}
	case Claims:
		if u.UserID != uuid.Nil {
			return "user:" + u.UserID.String()
		}
	}
	switch id := c.Get("userID").(type) {
	case uuid.UUID:
		if id != uuid.Nil {
			return "user:" + id.String()
		}
	case *uuid.UUID:
		if id != nil && *id != uuid.Nil {
			return "user:" + id.String()
		}
	case string:
		if s := strings.TrimSpace(id); s != "" {
			return "user:" + s
		}
	}
	return ""
}

// Idempotency returns Echo middleware enforcing the Idempotency-Key
// contract above. Safe to mount on a group containing GETs (they pass
// through unchanged).
func Idempotency(opts IdempotencyOptions) echo.MiddlewareFunc {
	if opts.Redis == nil {
		// No-op middleware. Lets callers wire it unconditionally and
		// flip Redis on later without code changes.
		return func(next echo.HandlerFunc) echo.HandlerFunc { return next }
	}

	resolved := resolvedIdempotencyOptions{
		rdb:            opts.Redis,
		responseTTL:    opts.ResponseTTL,
		lockTTL:        opts.LockTTL,
		keyMaxLen:      opts.KeyMaxLen,
		subjectFn:      opts.Subject,
		allowAnonymous: opts.AllowAnonymous,
	}
	if resolved.responseTTL <= 0 {
		resolved.responseTTL = 24 * time.Hour
	}
	if resolved.lockTTL <= 0 {
		resolved.lockTTL = 30 * time.Second
	}
	if resolved.keyMaxLen <= 0 {
		resolved.keyMaxLen = 255
	}
	if resolved.subjectFn == nil {
		resolved.subjectFn = defaultIdempotencySubject
	}

	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			return handleIdempotentRequest(c, next, resolved)
		}
	}
}

func handleIdempotentRequest(c echo.Context, next echo.HandlerFunc, o resolvedIdempotencyOptions) error {
	method := c.Request().Method
	// GET/HEAD/OPTIONS are already idempotent by HTTP spec.
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return next(c)
	}

	rawKey := strings.TrimSpace(c.Request().Header.Get("Idempotency-Key"))
	if rawKey == "" {
		return next(c)
	}
	if len(rawKey) > o.keyMaxLen {
		return echo.NewHTTPError(
			http.StatusBadRequest,
			fmt.Sprintf("Idempotency-Key exceeds %d chars", o.keyMaxLen),
		)
	}

	subject := strings.TrimSpace(o.subjectFn(c))
	if subject == "" {
		if !o.allowAnonymous {
			return next(c)
		}
		subject = "anonymous"
	}

	// Route signature uses Echo's path template (not the concrete URL)
	// so two requests to /me/items/A and /me/items/B with the same key
	// share one slot — that's the correct semantic since the key is
	// supposed to identify a logical operation, not a specific URL.
	routeSig := method + " " + c.Path()
	redisKey := buildIdempotencyKey(routeSig, subject, rawKey)
	lockToken := idempotencyLockPrefix + uuid.NewString()

	ctx, cancel := context.WithTimeout(c.Request().Context(), idempotencyRedisTimeout)
	ok, err := o.rdb.SetNX(ctx, redisKey, lockToken, o.lockTTL).Result()
	cancel()
	if err != nil {
		// Redis unavailable — fail open rather than blocking real
		// traffic on infra issues.
		return next(c)
	}
	if ok {
		return runAndCache(c, next, o.rdb, redisKey, lockToken, o.responseTTL)
	}

	// Somebody else got there first.
	replayCtx, replayCancel := context.WithTimeout(c.Request().Context(), idempotencyRedisTimeout)
	defer replayCancel()
	return replayCachedIdempotentResponse(replayCtx, c, next, o, redisKey, lockToken)
}

func isIdempotencyLockValue(raw []byte) bool {
	s := string(raw)
	return s == "lock" || strings.HasPrefix(s, idempotencyLockPrefix)
}

func replayCachedIdempotentResponse(
	ctx context.Context,
	c echo.Context,
	next echo.HandlerFunc,
	o resolvedIdempotencyOptions,
	redisKey string,
	lockToken string,
) error {
	cached, err := o.rdb.Get(ctx, redisKey).Bytes()
	if err == redis.Nil || len(cached) == 0 {
		// Lock expired or was deleted between SetNX and Get: attempt one
		// re-acquire before falling through so concurrent retries still dedup.
		retryCtx, retryCancel := context.WithTimeout(c.Request().Context(), idempotencyRedisTimeout)
		reacquired, setErr := o.rdb.SetNX(retryCtx, redisKey, lockToken, o.lockTTL).Result()
		retryCancel()
		if setErr != nil {
			return next(c)
		}
		if reacquired {
			return runAndCache(c, next, o.rdb, redisKey, lockToken, o.responseTTL)
		}
		getCtx, getCancel := context.WithTimeout(c.Request().Context(), idempotencyRedisTimeout)
		cached, err = o.rdb.Get(getCtx, redisKey).Bytes()
		getCancel()
		if err != nil || len(cached) == 0 {
			return next(c)
		}
	} else if err != nil {
		// Redis unavailable — fail open rather than blocking real
		// traffic on infra issues.
		return next(c)
	}
	if isIdempotencyLockValue(cached) {
		// Original request still running.
		return c.JSON(http.StatusConflict, map[string]any{
			"error": map[string]string{
				"code":    "IDEMPOTENT_REQUEST_IN_FLIGHT",
				"message": "Original request with this Idempotency-Key is still in flight. Retry after a brief delay.",
			},
		})
	}

	var stored idempotencyResult
	if json.Unmarshal(cached, &stored) != nil {
		return next(c)
	}
	for k, v := range stored.Header {
		c.Response().Header().Set(k, v)
	}
	c.Response().Header().Set("Idempotent-Replayed", "true")
	return c.Blob(stored.Status, "application/json", stored.Body)
}

// runAndCache wraps the handler with a capture writer, runs it, and
// stores the captured response in Redis if the handler returned 2xx.
// 4xx/5xx are NOT cached — clients can retry past transient failures
// with the same key and get fresh attempts.
func runAndCache(
	c echo.Context,
	next echo.HandlerFunc,
	rdb *redis.Client,
	redisKey string,
	lockToken string,
	ttl time.Duration,
) error {
	originalWriter := c.Response().Writer
	capture := &captureResponseWriter{ResponseWriter: originalWriter}
	c.Response().Writer = capture
	cached := false
	flushed := false

	defer func() {
		c.Response().Writer = originalWriter
		if r := recover(); r != nil {
			if !capture.passThrough && !capture.hijacked && !flushed {
				c.Response().Committed = false
				c.Response().Size = 0
			}
			releaseIdempotencyLock(rdb, redisKey, lockToken)
			panic(r)
		}
		if !cached {
			releaseIdempotencyLock(rdb, redisKey, lockToken)
		}
	}()

	err := next(c)

	if capture.passThrough || capture.hijacked {
		return err
	}
	if err != nil && !capture.wrote {
		// Let Echo's HTTPErrorHandler emit the real status and body
		// instead of committing a synthetic 200 OK on the wire first.
		return err
	}

	status := capture.status
	if status == 0 {
		status = http.StatusOK
	}
	bodyBytes := capture.buf.Bytes()

	// Mirror the captured response back to the real writer so the
	// client gets the response from this run.
	flushed = true
	originalWriter.WriteHeader(status)
	if len(bodyBytes) > 0 {
		_, _ = originalWriter.Write(bodyBytes)
	}

	// Only cache 2xx — 4xx/5xx might be transient.
	if err == nil && status >= 200 && status < 300 {
		cached = storeIdempotentResponse(rdb, redisKey, lockToken, status, bodyBytes, capture.Header(), ttl)
	}

	return err
}

func releaseIdempotencyLock(rdb *redis.Client, redisKey, lockToken string) {
	ctx, cancel := context.WithTimeout(context.Background(), idempotencyRedisTimeout)
	defer cancel()
	_ = releaseIdempotencyLockScript.Run(ctx, rdb, []string{redisKey}, lockToken).Err()
}

func storeIdempotentResponse(
	rdb *redis.Client,
	redisKey string,
	lockToken string,
	status int,
	bodyBytes []byte,
	header http.Header,
	ttl time.Duration,
) bool {
	stored := idempotencyResult{
		Status: status,
		Body:   bodyBytes,
	}
	// Capture only the headers safe to replay; intentionally
	// skip Set-Cookie, Authorization echoes, Date.
	for _, h := range []string{"Content-Type", "Content-Encoding", "Cache-Control"} {
		if v := header.Get(h); v != "" {
			if stored.Header == nil {
				stored.Header = map[string]string{}
			}
			stored.Header[h] = v
		}
	}
	data, mErr := json.Marshal(stored)
	if mErr != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), idempotencyRedisTimeout)
	defer cancel()
	ttlMS := ttl.Milliseconds()
	if ttlMS <= 0 {
		ttlMS = (24 * time.Hour).Milliseconds()
	}
	res, err := storeIdempotentResponseScript.Run(ctx, rdb, []string{redisKey}, lockToken, data, ttlMS).Int()
	return err == nil && res == 1
}

func buildIdempotencyKey(routeSig, subject, rawKey string) string {
	// Hash the (subject, key) pair to keep Redis keys bounded length
	// regardless of caller-chosen string. Route signature stays in
	// plaintext so it's grep-able during incidents.
	h := sha256.Sum256([]byte(subject + ":" + rawKey))
	return "idem:" + routeSig + ":" + hex.EncodeToString(h[:])
}
