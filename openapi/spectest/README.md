# spectest

Ratcheted spec-coverage checks for any Go service that registers routes through `openapi.Wrapper`.
Findings are compared with a per-service baseline file: a new finding fails, and so does a baseline
entry that no longer applies, so debt only shrinks.

## Adopt (one test)

```go
func TestSpecCoverage(t *testing.T) {
    e, reg := newApp(t) // the echo instance with every route registered, and its *openapi.Registry
    spectest.Run(t, e, reg, "testdata/spectest-baseline.json", spectest.Options{})
}
```

First run: `go test -run TestSpecCoverage ./pkg -spectest.update` (or `SPECTEST_UPDATE=1`) writes the baseline.
Routes registered inline on `e` (not through the wrapper) show up as `route-not-in-spec`.

`Options.Allow` adds path prefixes or exact `"METHOD /path"` keys exempt from parity (health, metrics, docs
and `/openapi` are exempt by default). `Options.SpecPathPrefix` is for specs emitted without their group prefix.

## Checks

| check | kind | meaning |
| --- | --- | --- |
| `parity` | `route-not-in-spec`, `spec-op-without-route` | echo routes and spec operations disagree |
| `typed-response` | `untyped-success` | a 2xx declares content with no schema (204/205/no-content are fine) |
| `envelope` | `bare-would-be-wrapped`, `bare-but-canonical-key-optional`, `anyof-without-optional-canonical-key`, `explicit-singleton-over-canonical-key`, `self-enveloped-not-singleton` | declared body disagrees with what `SingletonEnvelopeWrapper` does; only ops on an enveloped group are checked; a route marked `Route.SelfEnveloped` (handler writes `{"data":...}` itself) must declare an explicit Singleton and is exempt from `explicit-singleton-over-canonical-key` |
| `error-responses` | `no-error-response` | no 4xx, 5xx or default declared |
| `nulls-on-wire` | `null-on-wire` | the zero value of a response type, encoded through `jsonx`, has a null where the schema is non-null (nil `[]byte`, `json.RawMessage`, a marshaler that writes null) |

`explicit-singleton-over-canonical-key` is legitimate when the handler wraps itself in `pagination.Singleton[T]`
over a `T` that already has an always-present `data`/`items`/`error` key. Baseline it and fill in `reason`
(the test fails while the reason is empty).

`nulls-on-wire` assumes the service installs `jsonx.Serializer` (nil slices are `[]`, nil maps `{}`); see
`jsonx/doc.go`. Fix a hit with a pointer, `omitempty`, or `kielo:"nullable"` when null is the honest answer.
Baseline only what cannot be fixed; the baseline is shrink-only (`-spectest.update` is refused under CI).

## Baseline format

```json
{
  "version": 1,
  "entries": [
    {"check": "typed-response", "op": "GET /api/v3/x", "kind": "untyped-success"},
    {"check": "envelope", "op": "GET /api/v3/y", "kind": "explicit-singleton-over-canonical-key",
     "reason": "handler returns Singleton[Page] itself"}
  ]
}
```

Entries are sorted by check, op, kind. `-spectest.update` rewrites the file from current findings and keeps
existing reasons.

## Composing

`Findings(e, reg, opts)` returns all findings; `ParseSpec`, `CheckParity`, `CheckTypedResponses`,
`CheckEnvelope`, `CheckErrorResponses` and `AssertBaseline` are exported for services with a non-Registry spec.
