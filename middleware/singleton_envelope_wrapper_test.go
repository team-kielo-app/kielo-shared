package middleware

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	echomw "github.com/labstack/echo/v4/middleware"

	"github.com/team-kielo-app/kielo-shared/envelope"
)

// TestSingletonEnvelopeWrapper pins the wrap-vs-pass-through decision
// for every body shape the v3 surface emits.
func TestSingletonEnvelopeWrapper(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		wantBody string
	}{
		{
			name:     "object passthrough is wrapped",
			status:   200,
			body:     `{"id":"abc","name":"x"}`,
			wantBody: `{"data":{"id":"abc","name":"x"}}`,
		},
		{
			name:     "already-canonical Singleton passes through",
			status:   200,
			body:     `{"data":{"id":"abc"}}`,
			wantBody: `{"data":{"id":"abc"}}`,
		},
		{
			name:     "already-canonical CursorPage passes through",
			status:   200,
			body:     `{"items":[{"id":"abc"}],"next_page_key":""}`,
			wantBody: `{"items":[{"id":"abc"}],"next_page_key":""}`,
		},
		{
			name:     "canonical error passes through",
			status:   200,
			body:     `{"error":{"code":"X","message":"y"}}`,
			wantBody: `{"error":{"code":"X","message":"y"}}`,
		},
		{
			name:     "bare array gets wrapped",
			status:   200,
			body:     `[{"id":"abc"}]`,
			wantBody: `{"data":[{"id":"abc"}]}`,
		},
		{
			name:     "primitive number wrapped",
			status:   200,
			body:     `42`,
			wantBody: `{"data":42}`,
		},
		{
			name:     "4xx passes through (handled by error rewriter)",
			status:   400,
			body:     `{"error":"bad"}`,
			wantBody: `{"error":"bad"}`,
		},
		{
			name:     "5xx passes through",
			status:   500,
			body:     `{"foo":"bar"}`,
			wantBody: `{"foo":"bar"}`,
		},
		{
			name:     "204 No Content passes through",
			status:   204,
			body:     ``,
			wantBody: ``,
		},
		{
			name:     "malformed JSON passes through",
			status:   200,
			body:     `{not valid}`,
			wantBody: `{not valid}`,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := echo.New()
			e.Use(SingletonEnvelopeWrapper())
			e.GET("/test", func(ctx echo.Context) error {
				if c.body != "" {
					ctx.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
				}
				return ctx.Blob(c.status, echo.MIMEApplicationJSON, []byte(c.body))
			})

			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)

			got := strings.TrimSpace(rec.Body.String())
			want := strings.TrimSpace(c.wantBody)
			if got != want {
				t.Errorf("body mismatch:\n  got:  %s\n  want: %s", got, want)
			}
			if rec.Code != c.status && c.status != 204 {
				t.Errorf("status mismatch: got=%d want=%d", rec.Code, c.status)
			}
		})
	}
}

// TestSingletonEnvelopeWrapper_NonJSONPassthrough — non-JSON Content-Type
// (e.g. text/event-stream for SSE, application/octet-stream for binary
// audio) MUST pass through untouched. Otherwise the wrapper would corrupt
// streaming bodies.
func TestSingletonEnvelopeWrapper_NonJSONPassthrough(t *testing.T) {
	e := echo.New()
	e.Use(SingletonEnvelopeWrapper())
	e.GET("/sse", func(ctx echo.Context) error {
		return ctx.Blob(200, "text/event-stream", []byte("event: ping\ndata: {}\n\n"))
	})

	req := httptest.NewRequest(http.MethodGet, "/sse", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	if rec.Body.String() != "event: ping\ndata: {}\n\n" {
		t.Errorf("non-JSON body was modified: %q", rec.Body.String())
	}
}

func TestSingletonEnvelopeWrapper_PanicReachesRecoverAs500(t *testing.T) {
	for name, handler := range map[string]echo.HandlerFunc{
		"before writing": func(c echo.Context) error { panic("boom") },
		"after writing": func(c echo.Context) error {
			_ = c.JSON(http.StatusOK, map[string]string{"id": "x"})
			panic("boom")
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := echo.New()
			e.Use(echomw.Recover())
			e.Use(SingletonEnvelopeWrapper())
			e.GET("/x", handler)
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500", rec.Code)
			}
			if rec.Body.Len() == 0 {
				t.Fatal("empty body: the error envelope never reached the client")
			}
		})
	}
}

func legacyMaybeWrapAsSingleton(body []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, false
	}
	if trimmed[0] != '{' {
		out, err := json.Marshal(map[string]json.RawMessage{"data": json.RawMessage(trimmed)})
		if err != nil {
			return nil, false
		}
		return out, true
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil {
		return nil, false
	}
	if envelope.HasCanonicalKey(maps.Keys(top)) {
		return nil, false
	}
	out, err := json.Marshal(map[string]json.RawMessage{"data": json.RawMessage(trimmed)})
	if err != nil {
		return nil, false
	}
	return out, true
}

func TestMaybeWrapAsSingleton_ExactWireParityWithLegacy(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		fastPath  bool
		wantWraps bool
	}{
		{"data singleton", `{"data":{"id":"abc"}}`, true, false},
		{"data with whitespace", "  \n\t { \n \"data\" : { \"id\": 1 } } \n ", true, false},
		{"data unicode escape", `{"\u0064ata":{"id":1}}`, true, false},
		{"items cursor page", `{"items":[{"id":"1"}],"next_page_key":"k"}`, true, false},
		{"items not first key", `{"next_page_key":"k","items":[{"id":"1"}]}`, false, false},
		{"error envelope", `{"error":{"code":"X","message":"y"}}`, true, false},
		{"error not first key", `{"meta":1,"error":{"code":"X"}}`, false, false},
		{"non-canonical object", `{"id":"abc","name":"x"}`, false, true},
		{"similar prefix key dataset", `{"dataset":[1,2]}`, false, true},
		{"similar prefix key errors", `{"errors":[]}`, false, true},
		{"similar prefix key item", `{"item":1}`, false, true},
		{"empty object", `{}`, false, true},
		{"bare array", `[{"id":"abc"}]`, false, true},
		{"empty array", `[]`, false, true},
		{"primitive int", `42`, false, true},
		{"primitive string", `"hello"`, false, true},
		{"primitive bool", `true`, false, true},
		{"primitive null", `null`, false, true},
		{"empty body", ``, false, false},
		{"whitespace only", "   \n\t ", false, false},
		{"malformed object", `{not valid}`, false, false},
		{"malformed canonical truncated", `{"data":`, false, false},
		{"malformed canonical missing colon", `{"data"}`, false, false},
		{"malformed canonical broken value", `{"data": broken}`, true, false},
		{"malformed canonical trailing text", `{"data": 1} trailing`, false, false},
		{"malformed concatenated objects", `{"data": 1}{"other": 2}`, true, false},
		{"open brace only", `{`, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			trimmed := bytes.TrimSpace([]byte(tc.body))
			if gotFast := hasCanonicalFirstKey(trimmed); gotFast != tc.fastPath {
				t.Errorf("hasCanonicalFirstKey(%q) = %v, want %v", tc.body, gotFast, tc.fastPath)
			}

			gotBytes, gotOK := maybeWrapAsSingleton([]byte(tc.body))
			wantBytes, wantOK := legacyMaybeWrapAsSingleton([]byte(tc.body))
			if gotOK != wantOK || gotOK != tc.wantWraps {
				t.Fatalf("ok mismatch for %q: got=%v legacy=%v want=%v", tc.body, gotOK, wantOK, tc.wantWraps)
			}
			if !bytes.Equal(gotBytes, wantBytes) {
				t.Fatalf("bytes mismatch for %q:\n  got:  %s\n  want: %s", tc.body, gotBytes, wantBytes)
			}
		})
	}
}

func TestSingletonEnvelopeWrapper_PreEnvelopedHeaderStrippedAndBypassed(t *testing.T) {
	t.Run("2xx with X-Kielo-Enveloped 1 skips wrapping and strips header", func(t *testing.T) {
		e := echo.New()
		e.Use(SingletonEnvelopeWrapper())
		e.GET("/fast", func(c echo.Context) error {
			c.Response().Header().Set(HeaderPreEnveloped, "1")
			return c.Blob(http.StatusOK, echo.MIMEApplicationJSON, []byte(`{"data":{"id":"fast"}}`))
		})

		req := httptest.NewRequest(http.MethodGet, "/fast", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get(HeaderPreEnveloped); got != "" {
			t.Fatalf("%s leaked to client: %q", HeaderPreEnveloped, got)
		}
		if rec.Body.String() != `{"data":{"id":"fast"}}` {
			t.Fatalf("body = %q, want canonical body untouched", rec.Body.String())
		}
	})

	t.Run("non-1 header value is still stripped and body is inspected normally", func(t *testing.T) {
		e := echo.New()
		e.Use(SingletonEnvelopeWrapper())
		e.GET("/normal", func(c echo.Context) error {
			c.Response().Header().Set(HeaderPreEnveloped, "0")
			return c.Blob(http.StatusOK, echo.MIMEApplicationJSON, []byte(`{"id":"raw"}`))
		})

		req := httptest.NewRequest(http.MethodGet, "/normal", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)

		if got := rec.Header().Get(HeaderPreEnveloped); got != "" {
			t.Fatalf("%s leaked to client: %q", HeaderPreEnveloped, got)
		}
		if rec.Body.String() != `{"data":{"id":"raw"}}` {
			t.Fatalf("body = %q, want wrapped body", rec.Body.String())
		}
	})

	t.Run("non-2xx response strips X-Kielo-Enveloped header", func(t *testing.T) {
		e := echo.New()
		e.Use(SingletonEnvelopeWrapper())
		e.GET("/err", func(c echo.Context) error {
			c.Response().Header().Set(HeaderPreEnveloped, "1")
			return c.Blob(http.StatusBadRequest, echo.MIMEApplicationJSON, []byte(`{"error":{"code":"BAD"}}`))
		})

		req := httptest.NewRequest(http.MethodGet, "/err", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)

		if got := rec.Header().Get(HeaderPreEnveloped); got != "" {
			t.Fatalf("%s leaked on 4xx: %q", HeaderPreEnveloped, got)
		}
	})
}

func make155KBEnvelopedPayload() []byte {
	var b bytes.Buffer
	b.Grow(160 * 1024)
	b.WriteString(`{"data":{"track_id":"trk_01","levels":[`)
	item := `{"id":"lsn_0001","title":"Everyday greetings and introductions","status":"available","xp":25,"tags":["a1","spoken"]}`
	for i := 0; b.Len() < 155*1024; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(item)
	}
	b.WriteString(`]}}`)
	return b.Bytes()
}

func BenchmarkMaybeWrapAsSingleton_155KB(b *testing.B) {
	payload := make155KBEnvelopedPayload()

	b.Run("fast_path_first_key_scan", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(payload)))
		for i := 0; i < b.N; i++ {
			if _, wrapped := maybeWrapAsSingleton(payload); wrapped {
				b.Fatal("expected canonical payload to pass through")
			}
		}
	})

	b.Run("legacy_full_unmarshal", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(payload)))
		for i := 0; i < b.N; i++ {
			if _, wrapped := legacyMaybeWrapAsSingleton(payload); wrapped {
				b.Fatal("expected canonical payload to pass through")
			}
		}
	})

	b.Run("middleware_with_pre_enveloped_header", func(b *testing.B) {
		e := echo.New()
		e.Use(SingletonEnvelopeWrapper())
		e.GET("/roadmap", func(c echo.Context) error {
			c.Response().Header().Set(HeaderPreEnveloped, "1")
			return c.Blob(http.StatusOK, echo.MIMEApplicationJSON, payload)
		})
		req := httptest.NewRequest(http.MethodGet, "/roadmap", nil)
		b.ReportAllocs()
		b.SetBytes(int64(len(payload)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("status = %d", rec.Code)
			}
		}
	})
}
