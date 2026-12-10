package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	echomw "github.com/labstack/echo/v4/middleware"
	"github.com/redis/go-redis/v9"
)

// These tests require a reachable Redis. Honors REDIS_HOST (used by the
// monorepo test-runner where redis lives at `redis:6379`) and falls back
// to localhost for plain local dev. Skips cleanly when no redis is up.

func newTestRedis(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("REDIS_HOST")
	if addr == "" {
		addr = "127.0.0.1:6379"
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr, DB: 15})
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Skipf("redis not reachable at %s; skipping (%v)", addr, err)
	}
	if err := rdb.FlushDB(ctx).Err(); err != nil {
		t.Skipf("redis flushdb failed (%v); skipping", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		_ = rdb.FlushDB(ctx).Err()
		_ = rdb.Close()
	})
	return rdb
}

func TestIdempotency_PassesThroughGet(t *testing.T) {
	rdb := newTestRedis(t)
	mw := Idempotency(IdempotencyOptions{Redis: rdb})

	var calls int32
	handler := mw(func(c echo.Context) error {
		atomic.AddInt32(&calls, 1)
		return c.String(http.StatusOK, "ok")
	})

	e := echo.New()
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/me/profile", nil)
		req.Header.Set("Idempotency-Key", "should-be-ignored-on-GET")
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetPath("/me/profile")
		if err := handler(c); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Errorf("GET should always pass through; calls=%d, want 3", got)
	}
}

func TestIdempotency_PassesThroughWithoutHeader(t *testing.T) {
	rdb := newTestRedis(t)
	mw := Idempotency(IdempotencyOptions{Redis: rdb})

	var calls int32
	handler := mw(func(c echo.Context) error {
		atomic.AddInt32(&calls, 1)
		return c.JSON(http.StatusOK, map[string]string{"ok": "1"})
	})

	e := echo.New()
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/me/scenarios", bytes.NewReader([]byte("{}")))
		// No Idempotency-Key header — opt-in by client.
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetPath("/me/scenarios")
		if err := handler(c); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Errorf("missing key should not dedup; calls=%d, want 3", got)
	}
}

func TestIdempotency_SecondPostReplaysCached(t *testing.T) {
	rdb := newTestRedis(t)
	mw := Idempotency(IdempotencyOptions{
		Redis: rdb,
		Subject: func(c echo.Context) string {
			return "user-123"
		},
	})

	var calls int32
	handler := mw(func(c echo.Context) error {
		atomic.AddInt32(&calls, 1)
		return c.JSON(http.StatusCreated, map[string]string{"id": "scenario-A"})
	})

	e := echo.New()
	doRequest := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/me/scenarios", bytes.NewReader([]byte("{}")))
		req.Header.Set("Idempotency-Key", "client-key-7")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetPath("/me/scenarios")
		if err := handler(c); err != nil {
			t.Fatalf("handler error: %v", err)
		}
		return rec
	}

	first := doRequest()
	if first.Code != http.StatusCreated {
		t.Fatalf("first response code = %d, want 201", first.Code)
	}
	second := doRequest()
	if second.Code != http.StatusCreated {
		t.Fatalf("second response code = %d, want 201", second.Code)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Errorf("handler should run exactly once; calls=%d", got)
	}
	if !strings.Contains(second.Body.String(), "scenario-A") {
		t.Errorf("replay should return cached body; got %q", second.Body.String())
	}
	if second.Header().Get("Idempotent-Replayed") != "true" {
		t.Errorf("replay should set Idempotent-Replayed header; got %q",
			second.Header().Get("Idempotent-Replayed"))
	}
}

func TestIdempotency_ErrorResponseNotCached(t *testing.T) {
	rdb := newTestRedis(t)
	mw := Idempotency(IdempotencyOptions{
		Redis:   rdb,
		Subject: func(c echo.Context) string { return "user-err" },
	})

	var calls int32
	handler := mw(func(c echo.Context) error {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "transient")
		}
		return c.JSON(http.StatusCreated, map[string]string{"id": "scenario-B"})
	})

	e := echo.New()
	doRequest := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/me/scenarios", bytes.NewReader([]byte("{}")))
		req.Header.Set("Idempotency-Key", "client-key-9")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetPath("/me/scenarios")
		_ = handler(c)
		return rec
	}

	_ = doRequest() // 503
	second := doRequest()
	if second.Code != http.StatusCreated {
		t.Errorf("retry past failure should re-run handler; got status %d", second.Code)
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Errorf("handler should be invoked twice (failure + retry); calls=%d", got)
	}
}

func TestIdempotency_FlushSwitchesToPassThroughAndSkipsCache(t *testing.T) {
	rdb := newTestRedis(t)
	mw := Idempotency(IdempotencyOptions{
		Redis:   rdb,
		Subject: func(c echo.Context) string { return "user-stream" },
	})

	var calls int32
	handler := mw(func(c echo.Context) error {
		atomic.AddInt32(&calls, 1)
		c.Response().WriteHeader(http.StatusOK)
		if _, err := c.Response().Write([]byte("a")); err != nil {
			return err
		}
		c.Response().Flush()
		_, err := c.Response().Write([]byte("b"))
		return err
	})

	e := echo.New()
	doRequest := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/stream", bytes.NewReader([]byte("{}")))
		req.Header.Set("Idempotency-Key", "stream-key")
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetPath("/stream")
		if err := handler(c); err != nil {
			t.Fatalf("handler error: %v", err)
		}
		return rec
	}

	first := doRequest()
	second := doRequest()
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf(
			"flushed responses must not be cached; calls=%d, want 2; first=%d/%q second=%d/%q replay=%q",
			got, first.Code, first.Body.String(), second.Code, second.Body.String(), second.Header().Get("Idempotent-Replayed"),
		)
	}
	if first.Body.String() != "ab" || second.Body.String() != "ab" {
		t.Fatalf("flushed response body mismatch: first=%q second=%q", first.Body.String(), second.Body.String())
	}
	if second.Header().Get("Idempotent-Replayed") != "" {
		t.Fatalf("flushed response should not be replayed, got header %q", second.Header().Get("Idempotent-Replayed"))
	}
}

func TestIdempotency_DifferentSubjectsDontShare(t *testing.T) {
	rdb := newTestRedis(t)

	currentSubject := "user-A"
	mw := Idempotency(IdempotencyOptions{
		Redis: rdb,
		Subject: func(c echo.Context) string {
			return currentSubject
		},
	})

	var calls int32
	handler := mw(func(c echo.Context) error {
		atomic.AddInt32(&calls, 1)
		return c.JSON(http.StatusCreated, map[string]string{"id": "x"})
	})

	e := echo.New()
	doRequest := func() {
		req := httptest.NewRequest(http.MethodPost, "/me/scenarios", bytes.NewReader([]byte("{}")))
		req.Header.Set("Idempotency-Key", "shared-key")
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetPath("/me/scenarios")
		_ = handler(c)
	}

	currentSubject = "user-A"
	doRequest()
	currentSubject = "user-B"
	doRequest()
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Errorf("different subjects should not share idempotency slot; calls=%d", got)
	}
}

func TestIdempotency_OversizedKeyRejected(t *testing.T) {
	rdb := newTestRedis(t)
	mw := Idempotency(IdempotencyOptions{Redis: rdb, KeyMaxLen: 32})

	handler := mw(func(c echo.Context) error {
		return c.NoContent(http.StatusCreated)
	})

	e := echo.New()
	req := httptest.NewRequest(http.MethodPost, "/me/scenarios", bytes.NewReader([]byte("{}")))
	req.Header.Set("Idempotency-Key", strings.Repeat("x", 100))
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetPath("/me/scenarios")
	err := handler(c)
	if err == nil {
		t.Fatal("expected error for oversized key")
	}
	if he, ok := err.(*echo.HTTPError); !ok || he.Code != http.StatusBadRequest {
		t.Errorf("expected 400 HTTPError, got %v", err)
	}
}

func TestIdempotency_NilRedisIsNoOp(t *testing.T) {
	// Lets services wire the middleware unconditionally and flip Redis
	// on later without code changes. Verify it doesn't blow up.
	mw := Idempotency(IdempotencyOptions{Redis: nil})

	var calls int32
	handler := mw(func(c echo.Context) error {
		atomic.AddInt32(&calls, 1)
		return c.NoContent(http.StatusCreated)
	})

	e := echo.New()
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/me/scenarios", nil)
		req.Header.Set("Idempotency-Key", "any-key")
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetPath("/me/scenarios")
		_ = handler(c)
	}
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Errorf("nil Redis should be no-op; calls=%d, want 3", got)
	}
}

func TestIdempotency_HTTPErrorReturnsRealStatusAndReleasesLock(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		wantCode   string
		errMessage string
	}{
		{name: "400 bad request", status: http.StatusBadRequest, wantCode: "BAD_REQUEST", errMessage: "bad payload"},
		{name: "404 not found", status: http.StatusNotFound, wantCode: "NOT_FOUND", errMessage: "missing item"},
		{name: "503 unavailable", status: http.StatusServiceUnavailable, wantCode: "SERVICE_UNAVAILABLE", errMessage: "transient"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mr := miniredis.RunT(t)
			rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = rdb.Close() })

			var calls int32
			e := echo.New()
			e.HTTPErrorHandler = CanonicalEchoErrorHandler
			e.Use(echomw.Recover())
			e.Use(LegacyErrorEnvelopeRewriter())
			e.Use(Idempotency(IdempotencyOptions{
				Redis:   rdb,
				Subject: func(c echo.Context) string { return "user-err-test" },
			}))
			e.POST("/me/scenarios", func(c echo.Context) error {
				if atomic.AddInt32(&calls, 1) == 1 {
					return echo.NewHTTPError(tc.status, tc.errMessage)
				}
				return c.JSON(http.StatusCreated, map[string]string{"id": "ok"})
			})

			req1 := httptest.NewRequest(http.MethodPost, "/me/scenarios", strings.NewReader("{}"))
			req1.Header.Set("Idempotency-Key", "err-key-1")
			req1.Header.Set("Content-Type", "application/json")
			rec1 := httptest.NewRecorder()
			e.ServeHTTP(rec1, req1)

			if rec1.Code != tc.status {
				t.Fatalf("first response status = %d, want %d; body=%s", rec1.Code, tc.status, rec1.Body.String())
			}
			var env ErrorEnvelope
			if err := json.Unmarshal(rec1.Body.Bytes(), &env); err != nil {
				t.Fatalf("expected canonical JSON envelope, decode failed: %v; body=%q", err, rec1.Body.String())
			}
			if env.Error.Code != tc.wantCode {
				t.Errorf("error.code = %q, want %q", env.Error.Code, tc.wantCode)
			}
			if keys := mr.Keys(); len(keys) != 0 {
				t.Fatalf("expected redis lock to be deleted after HTTPError, remaining keys=%v", keys)
			}

			req2 := httptest.NewRequest(http.MethodPost, "/me/scenarios", strings.NewReader("{}"))
			req2.Header.Set("Idempotency-Key", "err-key-1")
			req2.Header.Set("Content-Type", "application/json")
			rec2 := httptest.NewRecorder()
			e.ServeHTTP(rec2, req2)

			if rec2.Code != http.StatusCreated {
				t.Fatalf("retry status = %d, want 201; body=%s", rec2.Code, rec2.Body.String())
			}
			if got := atomic.LoadInt32(&calls); got != 2 {
				t.Errorf("handler calls = %d, want 2", got)
			}
		})
	}
}

func TestIdempotency_PanicThroughRecoverAndRewriterReturns500AndReleasesLock(t *testing.T) {
	handlers := map[string]func(calls *int32) echo.HandlerFunc{
		"before writing": func(calls *int32) echo.HandlerFunc {
			return func(c echo.Context) error {
				if atomic.AddInt32(calls, 1) == 1 {
					panic("boom before write")
				}
				return c.JSON(http.StatusCreated, map[string]string{"id": "recovered"})
			}
		},
		"after writing": func(calls *int32) echo.HandlerFunc {
			return func(c echo.Context) error {
				if atomic.AddInt32(calls, 1) == 1 {
					_ = c.JSON(http.StatusOK, map[string]string{"partial": "data"})
					panic("boom after write")
				}
				return c.JSON(http.StatusCreated, map[string]string{"id": "recovered"})
			}
		},
	}

	for name, buildHandler := range handlers {
		t.Run(name, func(t *testing.T) {
			mr := miniredis.RunT(t)
			rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = rdb.Close() })

			var calls int32
			e := echo.New()
			e.HTTPErrorHandler = CanonicalEchoErrorHandler
			e.Use(echomw.Recover())
			e.Use(LegacyErrorEnvelopeRewriter())
			e.Use(Idempotency(IdempotencyOptions{
				Redis:   rdb,
				Subject: func(c echo.Context) string { return "user-err-test" },
			}))
			e.POST("/me/scenarios", buildHandler(&calls))

			req1 := httptest.NewRequest(http.MethodPost, "/me/scenarios", strings.NewReader("{}"))
			req1.Header.Set("Idempotency-Key", "panic-key-1")
			req1.Header.Set("Content-Type", "application/json")
			rec1 := httptest.NewRecorder()
			e.ServeHTTP(rec1, req1)

			if rec1.Code != http.StatusInternalServerError {
				t.Fatalf("panic status = %d, want 500; body=%q", rec1.Code, rec1.Body.String())
			}
			var env ErrorEnvelope
			if err := json.Unmarshal(rec1.Body.Bytes(), &env); err != nil {
				t.Fatalf("expected canonical JSON 500 body, decode failed: %v; body=%q", err, rec1.Body.String())
			}
			if env.Error.Code != "INTERNAL_ERROR" {
				t.Errorf("error.code = %q, want INTERNAL_ERROR", env.Error.Code)
			}
			if keys := mr.Keys(); len(keys) != 0 {
				t.Fatalf("expected redis lock to be released on panic, remaining keys=%v", keys)
			}

			req2 := httptest.NewRequest(http.MethodPost, "/me/scenarios", strings.NewReader("{}"))
			req2.Header.Set("Idempotency-Key", "panic-key-1")
			req2.Header.Set("Content-Type", "application/json")
			rec2 := httptest.NewRecorder()
			e.ServeHTTP(rec2, req2)

			if rec2.Code != http.StatusCreated {
				t.Fatalf("retry after panic status = %d, want 201 (not 409 lock leak); body=%q", rec2.Code, rec2.Body.String())
			}
			if got := atomic.LoadInt32(&calls); got != 2 {
				t.Errorf("handler calls = %d, want 2", got)
			}
		})
	}
}

// quiet linter — the `time` import is used by the responseTTL/lockTTL
// types; if those go away the import would too.
var _ = time.Second

func TestIdempotency_DefaultSubjectExtractsUserAndUserIDAndFailsClosedWhenEmpty(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	mw := Idempotency(IdempotencyOptions{Redis: rdb})
	var calls int32
	handler := mw(func(c echo.Context) error {
		n := atomic.AddInt32(&calls, 1)
		return c.JSON(http.StatusCreated, map[string]int32{"call": n})
	})

	e := echo.New()
	send := func(setCtx func(echo.Context)) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/me/action", strings.NewReader("{}"))
		req.Header.Set("Idempotency-Key", "same-key")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetPath("/me/action")
		if setCtx != nil {
			setCtx(c)
		}
		if err := handler(c); err != nil {
			t.Fatalf("handler: %v", err)
		}
		return rec
	}

	userA := uuid.New()
	userB := uuid.New()

	// Unauthenticated / empty subject must fail closed (bypass cache) and never share an anonymous slot.
	anon1 := send(nil)
	anon2 := send(nil)
	if anon1.Header().Get("Idempotent-Replayed") != "" || anon2.Header().Get("Idempotent-Replayed") != "" {
		t.Fatalf("empty subject must bypass cache rather than share anonymous slot")
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("empty subject calls = %d, want 2", got)
	}

	// "userID" (uuid.UUID) isolates userA from userB and replays for userA.
	rA1 := send(func(c echo.Context) { c.Set("userID", userA) })
	rA2 := send(func(c echo.Context) { c.Set("userID", userA) })
	rB1 := send(func(c echo.Context) { c.Set("userID", userB) })
	if rA2.Header().Get("Idempotent-Replayed") != "true" || rA2.Body.String() != rA1.Body.String() {
		t.Fatalf("expected userA replay, got header=%q body=%q want=%q",
			rA2.Header().Get("Idempotent-Replayed"), rA2.Body.String(), rA1.Body.String())
	}
	if rB1.Header().Get("Idempotent-Replayed") != "" || rB1.Body.String() == rA1.Body.String() {
		t.Fatalf("userB leaked userA cached response: %q", rB1.Body.String())
	}

	// "user" (*Claims) resolves to the same user subject as "userID".
	rAClaims := send(func(c echo.Context) { c.Set("user", &Claims{UserID: userA}) })
	if rAClaims.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("expected *Claims subject to match userA slot")
	}
}

func TestIdempotency_ExpiredLockDoesNotDeleteRequest2CachedResponse(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	userA := uuid.New()
	mw := Idempotency(IdempotencyOptions{
		Redis:   rdb,
		LockTTL: 200 * time.Millisecond,
	})

	req1Started := make(chan struct{})
	releaseReq1 := make(chan struct{})
	var calls int32

	handler := mw(func(c echo.Context) error {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			close(req1Started)
			<-releaseReq1
			// Slow Request 1 eventually fails after lock expired.
			return echo.NewHTTPError(http.StatusInternalServerError, "slow fail")
		}
		return c.JSON(http.StatusCreated, map[string]string{"owner": "req2"})
	})

	e := echo.New()
	makeCtx := func() (echo.Context, *httptest.ResponseRecorder) {
		req := httptest.NewRequest(http.MethodPost, "/me/scenarios", strings.NewReader("{}"))
		req.Header.Set("Idempotency-Key", "race-key")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetPath("/me/scenarios")
		c.Set("userID", userA)
		return c, rec
	}

	done1 := make(chan error, 1)
	go func() {
		c1, _ := makeCtx()
		done1 <- handler(c1)
	}()
	<-req1Started

	// Expire Request 1's lock in miniredis so Request 2 acquires and succeeds.
	mr.FastForward(500 * time.Millisecond)

	c2, rec2 := makeCtx()
	if err := handler(c2); err != nil {
		t.Fatalf("req2 error: %v", err)
	}
	if rec2.Code != http.StatusCreated {
		t.Fatalf("req2 status = %d, want 201", rec2.Code)
	}

	// Let slow Request 1 fail and run its lock cleanup — it must NOT delete req2's cached 201.
	close(releaseReq1)
	if err := <-done1; err != nil {
		t.Logf("req1 handler returned %v after release", err)
	}

	c3, rec3 := makeCtx()
	if err := handler(c3); err != nil {
		t.Fatalf("req3 error: %v", err)
	}
	if rec3.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("req3 should replay req2's cached 201; got replay=%q calls=%d",
			rec3.Header().Get("Idempotent-Replayed"), atomic.LoadInt32(&calls))
	}
	if !strings.Contains(rec3.Body.String(), "req2") {
		t.Fatalf("req3 body = %q, want req2", rec3.Body.String())
	}
}

func TestIdempotency_SetNXGetNilRaceReacquiresLock(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	e := echo.New()
	req := httptest.NewRequest(http.MethodPost, "/me/scenarios", strings.NewReader("{}"))
	req.Header.Set("Idempotency-Key", "nil-race")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetPath("/me/scenarios")

	o := resolvedIdempotencyOptions{
		rdb:         rdb,
		responseTTL: time.Hour,
		lockTTL:     time.Minute,
		keyMaxLen:   255,
		subjectFn:   func(echo.Context) string { return "user:1" },
	}
	redisKey := buildIdempotencyKey("POST /me/scenarios", "user:1", "nil-race")
	// Key missing in Redis (simulating lock deleted between SetNX and Get).
	err := replayCachedIdempotentResponse(
		context.Background(),
		c,
		func(c echo.Context) error {
			return c.JSON(http.StatusCreated, map[string]string{"reacquired": "yes"})
		},
		o,
		redisKey,
		idempotencyLockPrefix+"nonce-2",
	)
	if err != nil {
		t.Fatalf("replay err: %v", err)
	}
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", rec.Code)
	}
	// Because it re-acquired the lock, the 201 response MUST now be cached in Redis!
	val, getErr := rdb.Get(context.Background(), redisKey).Bytes()
	if getErr != nil {
		t.Fatalf("expected re-acquired response to be cached, err=%v", getErr)
	}
	var cached idempotencyResult
	if err := json.Unmarshal(val, &cached); err != nil {
		t.Fatalf("unmarshal cached response: %v", err)
	}
	if cached.Status != http.StatusCreated || !strings.Contains(string(cached.Body), "reacquired") {
		t.Fatalf("unexpected cached response: status=%d body=%q", cached.Status, string(cached.Body))
	}
}
