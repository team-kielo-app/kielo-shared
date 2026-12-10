package observe

import "net/http"

// TracingTransport wraps base so every outbound request carries a child span
// of the context's trace. It lives here, below observe/httputil, so packages
// httputil depends on can build traced clients without an import cycle.
// httputil.TracingTransport is the public entry point for services.
//
// If base is nil, [http.DefaultTransport] is used.
func TracingTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &tracingTransport{base: base}
}

type tracingTransport struct {
	base http.RoundTripper
}

func (t *tracingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tc, ok := FromContext(req.Context())
	if !ok {
		tc = New()
	}

	child := ChildSpan(tc)

	req = req.Clone(req.Context())
	InjectHeaders(req.Header, child)

	return t.base.RoundTrip(req)
}
