package httputil

import (
	"bytes"
	"errors"
	"net/http"
	"reflect"
	"strings"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"

	"github.com/team-kielo-app/kielo-shared/observe"
)

var errSkipAccessLog = errors.New("skip access log")

func isDefaultSkipper(s middleware.Skipper) bool {
	if s == nil {
		return true
	}
	return reflect.ValueOf(s).Pointer() == reflect.ValueOf(middleware.DefaultSkipper).Pointer()
}

func isProbePath(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	switch r.URL.Path {
	case "/health", "/healthz", "/readyz", "/metrics":
		return true
	default:
		return false
	}
}

// AccessLog is Echo's access log (middleware.Logger, the same JSON line) with the request's trace_id after its id:
// the default line carried only X-Request-Id, so a trace id found no access line in any service. Register it after
// [RequestTracing]. By default, healthy (< 400) responses to /health, /healthz, /readyz, and /metrics are skipped
// while degraded (>= 400) probe responses still log.
func AccessLog() echo.MiddlewareFunc {
	return AccessLogWithConfig(middleware.DefaultLoggerConfig)
}

// AccessLogWithConfig is [AccessLog] over the caller's logger config (a Skipper, another Output).
// When cfg.Skipper is unset (nil or middleware.DefaultSkipper), healthy (< 400) responses to
// /health, /healthz, /readyz, and /metrics are skipped post-handler so degraded (>= 400) responses still log.
func AccessLogWithConfig(cfg middleware.LoggerConfig) echo.MiddlewareFunc {
	skipHealthyProbes := isDefaultSkipper(cfg.Skipper)
	if cfg.Format == "" {
		cfg.Format = middleware.DefaultLoggerConfig.Format
	}
	hasTraceTag := strings.Contains(cfg.Format, "${custom}")
	if !hasTraceTag {
		updated := strings.Replace(cfg.Format, `"id":"${id}",`, `"id":"${id}","trace_id":"${custom}",`, 1)
		if updated != cfg.Format {
			cfg.Format = updated
			hasTraceTag = true
		} else if skipHealthyProbes {
			cfg.Format += "${custom}"
		}
	}
	cfg.CustomTagFunc = func(c echo.Context, buf *bytes.Buffer) (int, error) {
		if skipHealthyProbes && isProbePath(c.Request()) && c.Response().Status < http.StatusBadRequest {
			return 0, errSkipAccessLog
		}
		if !hasTraceTag {
			return 0, nil
		}
		tc, _ := observe.FromContext(c.Request().Context())
		return buf.WriteString(tc.TraceID)
	}
	loggerMW := middleware.LoggerWithConfig(cfg)
	if !skipHealthyProbes {
		return loggerMW
	}
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		logged := loggerMW(next)
		return func(c echo.Context) error {
			err := logged(c)
			if errors.Is(err, errSkipAccessLog) {
				return nil
			}
			return err
		}
	}
}
