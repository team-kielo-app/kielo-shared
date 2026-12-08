package spectest

import (
	"testing"

	"github.com/labstack/echo/v4"

	"github.com/team-kielo-app/kielo-shared/openapi"
)

// Options tunes Run. The zero value is right for most services.
type Options struct {
	// Allow adds path prefixes (or exact "METHOD /path" keys) to DefaultAllow
	// that are exempt from route/spec parity.
	Allow []string
	// SpecPathPrefix is prepended to spec paths emitted without their group
	// prefix before parity compares them with echo routes.
	SpecPathPrefix string
}

// Findings runs all five checks and returns the combined, sorted result.
func Findings(e *echo.Echo, reg *openapi.Registry, o Options) ([]Finding, error) {
	raw, err := reg.MarshalJSON()
	if err != nil {
		return nil, err
	}
	s, err := ParseSpec(raw)
	if err != nil {
		return nil, err
	}
	allow := append(append([]string{}, DefaultAllow...), o.Allow...)
	var all []Finding
	all = append(all, CheckParity(e, s, allow, o.SpecPathPrefix)...)
	all = append(all, CheckTypedResponses(s)...)
	all = append(all, CheckEnvelopeSelf(s, reg.IsEnveloped, reg.IsSelfEnveloped)...)
	all = append(all, CheckErrorResponses(s)...)
	all = append(all, CheckNulls(reg)...)
	return sortFindings(all), nil
}

// Run is the one-call adoption: run every check for the service's echo
// instance and registry and ratchet the result against baselinePath.
func Run(t testing.TB, e *echo.Echo, reg *openapi.Registry, baselinePath string, o Options) {
	t.Helper()
	findings, err := Findings(e, reg, o)
	if err != nil {
		t.Fatal(err)
	}
	AssertBaseline(t, baselinePath, findings)
}
