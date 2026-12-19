package httputil

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"

	"github.com/team-kielo-app/kielo-shared/observe"
)

func TestTheAccessLineCarriesTheTraceOfTheRequest(t *testing.T) {
	var out bytes.Buffer
	cfg := middleware.DefaultLoggerConfig
	cfg.Output = &out
	e := echo.New()
	e.Use(RequestTracing(), AccessLogWithConfig(cfg))
	e.GET("/x", func(c echo.Context) error { return c.NoContent(http.StatusNoContent) })

	tc := observe.New()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set(observe.HeaderTraceparent, tc.Traceparent())
	e.ServeHTTP(httptest.NewRecorder(), req)

	var line map[string]any
	if err := json.Unmarshal(out.Bytes(), &line); err != nil {
		t.Fatalf("not one JSON line: %q (%v)", out.String(), err)
	}
	if line["trace_id"] != tc.TraceID || line["status"] != float64(http.StatusNoContent) || line["uri"] != "/x" {
		t.Fatalf("got %v, want trace_id %s beside Echo's fields", line, tc.TraceID)
	}
}

func TestAccessLog_SkipsHealthyProbesAndLogsDegradedAndAPIRoutes(t *testing.T) {
	newEcho := func(cfg middleware.LoggerConfig) *echo.Echo {
		e := echo.New()
		e.Use(RequestTracing(), AccessLogWithConfig(cfg))
		e.GET("/health", func(c echo.Context) error {
			if c.QueryParam("degraded") == "1" {
				return c.NoContent(http.StatusServiceUnavailable)
			}
			return c.NoContent(http.StatusOK)
		})
		e.GET("/healthz", func(c echo.Context) error { return c.NoContent(http.StatusOK) })
		e.GET("/readyz", func(c echo.Context) error {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "db down")
		})
		e.GET("/metrics", func(c echo.Context) error { return c.NoContent(http.StatusOK) })
		e.GET("/api/v3/foo", func(c echo.Context) error { return c.NoContent(http.StatusOK) })
		return e
	}

	for name, makeCfg := range map[string]func(*bytes.Buffer) middleware.LoggerConfig{
		"DefaultLoggerConfig": func(out *bytes.Buffer) middleware.LoggerConfig {
			cfg := middleware.DefaultLoggerConfig
			cfg.Output = out
			return cfg
		},
		"NilSkipperConfig": func(out *bytes.Buffer) middleware.LoggerConfig {
			return middleware.LoggerConfig{Output: out}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			e := newEcho(makeCfg(&out))

			for _, path := range []string{"/health", "/healthz", "/metrics"} {
				out.Reset()
				rec := httptest.NewRecorder()
				e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				if rec.Code != http.StatusOK {
					t.Fatalf("%s status = %d, want 200", path, rec.Code)
				}
				if out.Len() != 0 {
					t.Fatalf("%s 200 emitted access log line %q, want 0 lines", path, out.String())
				}
			}

			out.Reset()
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health?degraded=1", nil))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("/health?degraded=1 status = %d, want 503", rec.Code)
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if out.Len() == 0 || len(lines) != 1 {
				t.Fatalf("/health 503 log lines = %d (%q), want 1", len(lines), out.String())
			}
			var degradedLine map[string]any
			if err := json.Unmarshal([]byte(lines[0]), &degradedLine); err != nil {
				t.Fatalf("invalid JSON on /health 503: %v (%q)", err, lines[0])
			}
			if degradedLine["status"] != float64(http.StatusServiceUnavailable) {
				t.Fatalf("/health 503 logged status = %v, want 503", degradedLine["status"])
			}

			out.Reset()
			rec = httptest.NewRecorder()
			e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("/readyz status = %d, want 503", rec.Code)
			}
			if strings.Count(out.String(), "\n") != 1 {
				t.Fatalf("/readyz 503 HTTPError emitted %q, want 1 line", out.String())
			}

			out.Reset()
			rec = httptest.NewRecorder()
			e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v3/foo", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("/api/v3/foo status = %d, want 200", rec.Code)
			}
			if strings.Count(out.String(), "\n") != 1 {
				t.Fatalf("/api/v3/foo 200 emitted %q, want 1 line", out.String())
			}
		})
	}

	t.Run("CustomSkipperOverridesDefaultProbeSkip", func(t *testing.T) {
		var out bytes.Buffer
		cfg := middleware.DefaultLoggerConfig
		cfg.Output = &out
		cfg.Skipper = func(echo.Context) bool { return false }
		e := newEcho(cfg)

		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("/health status = %d, want 200", rec.Code)
		}
		if strings.Count(out.String(), "\n") != 1 {
			t.Fatalf("custom Skipper=false should still log /health 200, got %q", out.String())
		}
	})
}

func TestAccessLog_CustomFormatWithoutIDPatternStaysValidJSON(t *testing.T) {
	var out bytes.Buffer
	cfg := middleware.DefaultLoggerConfig
	cfg.Output = &out
	cfg.Format = `{"status":${status},"uri":"${uri}"}`
	e := echo.New()
	e.Use(RequestTracing(), AccessLogWithConfig(cfg))
	e.GET("/x", func(c echo.Context) error { return c.NoContent(http.StatusNoContent) })

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set(observe.HeaderTraceparent, observe.New().Traceparent())
	e.ServeHTTP(httptest.NewRecorder(), req)

	var line map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &line); err != nil {
		t.Fatalf("not one JSON line: %q (%v)", out.String(), err)
	}
	if line["uri"] != "/x" {
		t.Fatalf("got %v", line)
	}
}
