// singleton_envelope_wrapper.go: response middleware that wraps a 2xx JSON
// body in `{"data": ...}` if it's not already in canonical Singleton[T] /
// CursorPage[T] / canonical-error shape.
//
// Background (ADR-004 §4): the canonical single-object envelope is
// Singleton[T] = `{"data": <object>}`. After 5 rounds of v3 migration,
// roughly 40 mobile-bff endpoints still pass v1-shaped bodies through
// to the client unchanged — conversations transcripts, subscription
// info, KieloTV catalogs, search hits, etc. Each is a small refactor on
// the handler side, but per-handler migration would touch dozens of
// files for the same one-line change.
//
// This middleware closes the gap immediately: it intercepts JSON
// response bodies on 2xx paths and wraps them in `{"data": <body>}`
// when the body looks like an unwrapped object. Handlers that already
// emit the canonical shape (Singleton via `pagination.NewSingleton`,
// CursorPage via `pagination.CursorPage{}`, or any object that already
// has `data`/`items` at top level) pass through unchanged.
//
// Why a body-rewriting middleware vs. per-handler migration:
//   - One opt-in per route (registered as middleware on the v3 group or
//     specific handlers). No per-handler diff.
//   - Handlers that get refactored later to emit Singleton[T] natively
//     don't break — the wrapper detects the canonical shape and skips.
//   - Streaming handlers (SSE, binary audio) skip the wrap because they
//     write through Flush before the body completes; the captureWriter
//     here gracefully degrades to pass-through on first Flush.
//   - 4xx/5xx are skipped — those are owned by the canonical error
//     envelope rewriter (LegacyErrorEnvelopeRewriter).
//
// Constraints:
//   - Body must be valid JSON. Non-JSON content types pass through.
//   - Body must be a JSON object (not a primitive or array). Raw arrays
//     get wrapped as `{"data": [...]}` — valid Singleton, but suggests
//     the handler should switch to CursorPage[T].
//   - 204 No Content passes through (no body to wrap).
//   - Already-canonical bodies (top-level `data`, `items`, or `error`)
//     pass through unchanged.

package middleware

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"

	"github.com/team-kielo-app/kielo-shared/envelope"
)

var _ = envelope.RegisterWrapper(SingletonEnvelopeWrapper())

// HeaderPreEnveloped is an internal response header that upstream services may
// set to "1" when a JSON response body is already serialized in canonical
// envelope shape. SingletonEnvelopeWrapper strips this header before flushing
// to the client and bypasses JSON inspection on 2xx JSON responses.
const HeaderPreEnveloped = "X-Kielo-Enveloped"

// UseSingletonEnvelope mounts SingletonEnvelopeWrapper on g and records the
// group so openapi.Wrapper documents its routes' bare responses as the
// Singleton envelope they become on the wire. Prefer it to
// g.Use(SingletonEnvelopeWrapper()), which the spec generator cannot see.
// For a group created from an enveloped parent, wrap it in envelope.Inherit.
func UseSingletonEnvelope(g *echo.Group) {
	g.Use(SingletonEnvelopeWrapper())
	envelope.Mark(g)
}

// SingletonEnvelopeWrapper returns Echo middleware that wraps 2xx JSON
// bodies in `{"data": ...}` when not already in canonical envelope shape.
//
// See package doc for the rationale and contract.
//
// noinline keeps the returned closure a single code symbol, which is how
// envelope.IsMarked recognizes it in a group's middleware chain.
//
//go:noinline
func SingletonEnvelopeWrapper() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			rec := newSingletonCaptureWriter(c.Response().Writer)
			c.Response().Writer = rec
			// A panic skips both restores below, so Echo's Recover would write its 500
			// into the capture buffer and the client would get an empty 200. Put the real
			// writer back first; unless bytes already went out, drop the buffered body and
			// uncommit so the 500 can still be written.
			defer func() {
				c.Response().Writer = rec.original
				if r := recover(); r != nil {
					if !rec.streamed {
						rec.header.Del(HeaderPreEnveloped)
						c.Response().Committed = false
						c.Response().Size = 0
					}
					panic(r)
				}
			}()

			handlerErr := next(c)
			preEnveloped := strings.TrimSpace(rec.header.Get(HeaderPreEnveloped)) == "1"
			rec.header.Del(HeaderPreEnveloped)
			if handlerErr != nil {
				// Bubble up to Echo's HTTPErrorHandler — error path
				// goes through the canonical error envelope rewriter.
				c.Response().Writer = rec.original
				rec.flush()
				return handlerErr
			}

			status := rec.status
			// Only consider 2xx with a JSON body. 1xx/3xx/4xx/5xx pass
			// through (errors are handled by LegacyErrorEnvelopeRewriter).
			if status < 200 || status >= 300 {
				rec.flush()
				return nil
			}
			// 204 has no body to wrap.
			if status == http.StatusNoContent || rec.buf.Len() == 0 {
				rec.flush()
				return nil
			}
			ct := rec.header.Get(echo.HeaderContentType)
			if !strings.HasPrefix(strings.ToLower(ct), echo.MIMEApplicationJSON) {
				rec.flush()
				return nil
			}
			// First flush already happened (streaming) — body is gone.
			if rec.streamed {
				rec.flush()
				return nil
			}
			if preEnveloped {
				rec.flush()
				return nil
			}

			body := rec.buf.Bytes()
			wrapped, ok := maybeWrapAsSingleton(body)
			if !ok {
				rec.flush()
				return nil
			}

			// Replace buffer with wrapped body, clear stale Content-Length
			// (never set to "" which violates RFC 9113 on HTTP/2), and flush.
			rec.buf.Reset()
			rec.buf.Write(wrapped)
			rec.header.Del(echo.HeaderContentLength)
			rec.flush()
			return nil
		}
	}
}

// maybeWrapAsSingleton inspects the body and returns the wrapped body
// (along with ok=true) only when wrapping is appropriate. Returns
// ok=false for already-canonical or non-object bodies — the caller passes
// through.
func maybeWrapAsSingleton(body []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, false
	}
	switch trimmed[0] {
	case '{':
		// Object — check for canonical top-level keys.
	case '[':
		// Bare array — wrap as {"data": [...]}. v3 lists should use
		// CursorPage[T]; this is a transitional shim.
		out, err := json.Marshal(map[string]json.RawMessage{
			"data": json.RawMessage(trimmed),
		})
		if err != nil {
			return nil, false
		}
		return out, true
	default:
		// Primitive (string, number, bool, null) — wrap as Singleton.
		out, err := json.Marshal(map[string]json.RawMessage{
			"data": json.RawMessage(trimmed),
		})
		if err != nil {
			return nil, false
		}
		return out, true
	}

	// Fast path: peek only the opening `{` and first top-level key so large
	// already-enveloped payloads avoid a full-buffer json.Unmarshal. Whether
	// the remainder is valid or malformed JSON, an object whose first key is
	// canonical ("data", "items", "error") always passes through unchanged.
	if hasCanonicalFirstKey(trimmed) {
		return nil, false
	}

	// Object case fallback: full parse for multi-key canonical detection and
	// malformed-JSON handling.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil {
		// Malformed JSON — pass through (let the client see whatever
		// the handler wrote; we don't want to make a bad situation worse).
		return nil, false
	}

	// Already canonical: Singleton[T] (`data`), CursorPage[T] (`items`),
	// or canonical error envelope (`error`). Pass through.
	if envelope.HasCanonicalKey(maps.Keys(top)) {
		return nil, false
	}

	// Wrap the object as {"data": <object>}.
	out, err := json.Marshal(map[string]json.RawMessage{
		"data": json.RawMessage(trimmed),
	})
	if err != nil {
		return nil, false
	}
	return out, true
}

func hasCanonicalFirstKey(trimmed []byte) bool {
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return false
	}
	tok, err = dec.Token()
	if err != nil {
		return false
	}
	key, ok := tok.(string)
	if !ok || !envelope.IsCanonicalKey(key) {
		return false
	}
	offset := dec.InputOffset()
	if offset < 0 || int(offset) >= len(trimmed) {
		return false
	}
	rest := bytes.TrimLeft(trimmed[offset:], " \t\r\n")
	return len(rest) > 0 && rest[0] == ':'
}

// singletonCaptureWriter — captures writes until flush() so we can inspect
// and optionally wrap the body before the client sees it. Mirrors the
// pattern in error_envelope_rewriter.go::captureWriter; can't reuse that
// type directly because it's unexported.
type singletonCaptureWriter struct {
	original    http.ResponseWriter
	header      http.Header
	buf         bytes.Buffer
	status      int
	wroteHeader bool
	flushed     bool
	streamed    bool
}

func newSingletonCaptureWriter(w http.ResponseWriter) *singletonCaptureWriter {
	return &singletonCaptureWriter{
		original: w,
		header:   w.Header(),
		status:   http.StatusOK,
	}
}

func (cw *singletonCaptureWriter) Header() http.Header { return cw.header }

func (cw *singletonCaptureWriter) WriteHeader(status int) {
	if cw.wroteHeader {
		return
	}
	cw.wroteHeader = true
	cw.status = status
}

func (cw *singletonCaptureWriter) Write(p []byte) (int, error) {
	if cw.streamed {
		return cw.original.Write(p)
	}
	return cw.buf.Write(p)
}

// flush replays the captured response. Idempotent.
func (cw *singletonCaptureWriter) flush() {
	if cw.flushed {
		return
	}
	cw.flushed = true
	cw.header.Del(HeaderPreEnveloped)
	if cw.wroteHeader {
		cw.original.WriteHeader(cw.status)
	}
	if cw.buf.Len() > 0 {
		_, _ = cw.original.Write(cw.buf.Bytes())
	}
}

// Flush implements http.Flusher. SSE / streaming handlers call Flush
// after each event; on first call we flush the buffered data and switch
// to pass-through so subsequent writes don't get wrapped (a streaming
// body is by construction not a single JSON object).
func (cw *singletonCaptureWriter) Flush() {
	if !cw.streamed {
		cw.flush()
		cw.streamed = true
	}
	if f, ok := cw.original.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack implements http.Hijacker so reverse-proxy WebSocket upgrades
// (httputil.ReverseProxy → 101 Switching Protocols) can take over the
// underlying TCP connection. Same fix shape as captureWriter in
// error_envelope_rewriter.go — a body-rewriting middleware has no
// business intercepting upgraded connections, so we flush any buffered
// bytes (none expected on a fresh request) and forward to the
// underlying writer's Hijack.
func (cw *singletonCaptureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := cw.original.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("kielo-shared/middleware: underlying ResponseWriter is not an http.Hijacker")
	}
	cw.flush()
	cw.streamed = true
	return hj.Hijack()
}

// Unwrap exposes the underlying ResponseWriter so http.NewResponseController
// in callers can find any interface (Pusher, ReadDeadlineSetter, …) we
// haven't explicitly proxied.
func (cw *singletonCaptureWriter) Unwrap() http.ResponseWriter { return cw.original }
