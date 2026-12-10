// Package middleware: shared CORS helper.
//
// CORSAllowedOrigins centralizes the allow-list logic each Echo-based
// service used to copy verbatim. Reads CORS_ALLOWED_ORIGINS
// (comma-separated) with a service-supplied fallback. Returns a
// non-empty list so Echo's CORS middleware never silently degrades to
// "allow any origin" — the footgun this helper exists to close.
//
// Production must override the fallback via env. Local dev usually
// inherits the fallback; CI/staging set CORS_ALLOWED_ORIGINS via env.
package middleware

import (
	"log"
	"os"
	"strings"
)

// CORSAllowedOrigins parses CORS_ALLOWED_ORIGINS env or, when unset,
// the supplied fallback. Both are comma-separated origin lists.
// Whitespace is trimmed; empty entries and literal "null" origins are
// dropped (allowing Origin: null with AllowCredentials: true lets
// sandboxed iframes/redirects perform credentialed cross-origin reads).
//
// If the resulting list is empty, the function logs a warning and
// returns nil; DefaultCORSConfig translates an empty list into an
// explicit deny-all AllowOriginFunc so Echo never degrades to "*".
func CORSAllowedOrigins(fallback string) []string {
	raw := os.Getenv("CORS_ALLOWED_ORIGINS")
	if strings.TrimSpace(raw) == "" {
		raw = fallback
	}
	var out []string
	for p := range strings.SplitSeq(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" && !strings.EqualFold(p, "null") {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		log.Printf("WARN: CORS allow-list is empty; all cross-origin browser requests will be rejected")
		return nil
	}
	return out
}
