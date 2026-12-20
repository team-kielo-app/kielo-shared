package middleware

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/labstack/echo/v4"
	echomiddleware "github.com/labstack/echo/v4/middleware"
)

func TestDefaultCORSConfig_BaselineCannotBeShrunk(t *testing.T) {
	cfg := DefaultCORSConfig([]string{"https://example.com"}, CORSOptions{})

	for _, h := range DefaultCORSAllowHeaders {
		if !slices.Contains(cfg.AllowHeaders, h) {
			t.Errorf("baseline header %q missing from AllowHeaders", h)
		}
	}
	for _, h := range DefaultCORSExposeHeaders {
		if !slices.Contains(cfg.ExposeHeaders, h) {
			t.Errorf("baseline expose header %q missing from ExposeHeaders", h)
		}
	}
	for _, m := range DefaultCORSAllowMethods {
		if !slices.Contains(cfg.AllowMethods, m) {
			t.Errorf("baseline method %q missing from AllowMethods", m)
		}
	}
	if !cfg.AllowCredentials {
		t.Error("AllowCredentials default should be true")
	}
	if cfg.MaxAge != 300 {
		t.Errorf("MaxAge default = %d, want 300", cfg.MaxAge)
	}
}

func TestDefaultCORSConfig_ExtraHeadersAppended(t *testing.T) {
	cfg := DefaultCORSConfig([]string{"https://example.com"}, CORSOptions{
		ExtraAllowHeaders:  []string{"X-Upload-Token"},
		ExtraExposeHeaders: []string{"X-Job-Id"},
	})

	if !slices.Contains(cfg.AllowHeaders, "X-Upload-Token") {
		t.Error("extra allow header not appended")
	}
	if !slices.Contains(cfg.ExposeHeaders, "X-Job-Id") {
		t.Error("extra expose header not appended")
	}
	// Baseline still present
	if !slices.Contains(cfg.AllowHeaders, "X-Kielo-Learning-Language") {
		t.Error("baseline header dropped after extending")
	}
}

func TestDefaultCORSConfig_ExposesRetryAfterAndDeduplicatesExtras(t *testing.T) {
	cfg := DefaultCORSConfig([]string{"https://example.com"}, CORSOptions{
		ExtraAllowHeaders:  []string{"authorization", "X-Custom"},
		ExtraExposeHeaders: []string{"Retry-After", "retry-after", "X-Job-Id"},
	})
	if !slices.Contains(cfg.ExposeHeaders, "Retry-After") {
		t.Error("Retry-After missing from ExposeHeaders")
	}
	retryCount := 0
	for _, h := range cfg.ExposeHeaders {
		if h == "Retry-After" || h == "retry-after" {
			retryCount++
		}
	}
	if retryCount != 1 {
		t.Errorf("Retry-After appeared %d times in ExposeHeaders (%v), want 1", retryCount, cfg.ExposeHeaders)
	}
	authCount := 0
	for _, h := range cfg.AllowHeaders {
		if h == "Authorization" || h == "authorization" {
			authCount++
		}
	}
	if authCount != 1 {
		t.Errorf("Authorization appeared %d times in AllowHeaders (%v), want 1", authCount, cfg.AllowHeaders)
	}
}

func TestDefaultCORSConfig_MethodOverride(t *testing.T) {
	cfg := DefaultCORSConfig([]string{"https://example.com"}, CORSOptions{
		Methods: []string{echo.GET, echo.POST, echo.OPTIONS},
	})
	if slices.Contains(cfg.AllowMethods, echo.PATCH) {
		t.Error("Methods override should drop PATCH when not supplied")
	}
	if !slices.Contains(cfg.AllowMethods, echo.POST) {
		t.Error("Methods override must keep supplied verbs")
	}
}

func TestDefaultCORSConfig_AllowCredentialsExplicitFalse(t *testing.T) {
	f := false
	cfg := DefaultCORSConfig([]string{"https://example.com"}, CORSOptions{
		AllowCredentials: &f,
	})
	if cfg.AllowCredentials {
		t.Error("AllowCredentials should be false when explicitly set")
	}
}

func TestDefaultCORSConfig_NegativeMaxAgeMeansZero(t *testing.T) {
	cfg := DefaultCORSConfig([]string{"https://example.com"}, CORSOptions{MaxAge: -1})
	if cfg.MaxAge != 0 {
		t.Errorf("negative MaxAge should clamp to 0, got %d", cfg.MaxAge)
	}
}

func TestDefaultCORSConfig_CanonicalHeadersPresent(t *testing.T) {
	// These are the headers the ADR-006 wire contract names explicitly.
	// If any of them disappears from the baseline the contract is
	// broken and every service silently loses preflight support for them.
	must := []string{
		"Authorization",
		"Content-Type",
		"X-Internal-API-Key",
		"X-Kielo-Learning-Language",
		"X-Learning-Language",
		"X-Client-Trace-Id",
		"X-Request-Id",
		"Traceparent",
		"X-Device-Token",
		"X-Timezone-Offset-Minutes",
		"Accept-Language",
		"Idempotency-Key",
		"Last-Event-ID",
		"X-Kielo-Background-Poll",
	}
	cfg := DefaultCORSConfig([]string{"https://example.com"}, CORSOptions{})
	for _, h := range must {
		if !slices.Contains(cfg.AllowHeaders, h) {
			t.Errorf("ADR-006 mandates header %q be in CORS baseline", h)
		}
	}
}

func TestDefaultCORSConfig_RejectsNullOriginWhenEmpty(t *testing.T) {
	for _, origins := range [][]string{nil, {}, {"null"}, {"NULL"}} {
		cfg := DefaultCORSConfig(origins, CORSOptions{})
		if cfg.AllowOriginFunc == nil {
			t.Fatalf("origins=%v: expected deny-all AllowOriginFunc", origins)
		}
		e := echo.New()
		e.Use(echomiddleware.CORSWithConfig(cfg))
		e.GET("/ping", func(c echo.Context) error { return c.String(http.StatusOK, "ok") })

		for _, origin := range []string{"null", "https://evil.example"} {
			req := httptest.NewRequest(http.MethodGet, "/ping", nil)
			req.Header.Set("Origin", origin)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
				t.Errorf("origins=%v with Origin=%q got ACAO=%q, want empty", origins, origin, got)
			}
		}
	}
}
