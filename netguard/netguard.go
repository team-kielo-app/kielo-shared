package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxRedirects = 5

var ErrBlocked = errors.New("netguard: destination not allowed")

var extraBlocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

func IsDisallowedIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range extraBlocked {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func isBlockedHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "metadata.google.internal" ||
		h == "metadata" || strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".local")
}

// isAmbiguousNumericHost detects non-canonical IPv4 literal notations accepted
// by some resolvers (single integer 2130706433, hex 0x7f000001, octal
// 0177.0.0.1, shorthand 127.1). Canonical dotted-quad IPv4 is parsed by
// netip.ParseAddr and validated via IsDisallowedIP.
func isAmbiguousNumericHost(host string) bool {
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || strings.Contains(trimmed, ":") {
		return false
	}
	labels := strings.Split(trimmed, ".")
	if len(labels) > 4 {
		return false
	}
	for _, lbl := range labels {
		if lbl == "" {
			return false
		}
		if _, err := strconv.ParseUint(lbl, 0, 64); err != nil {
			return false
		}
	}
	// Every label parsed as a base-0 integer (decimal/octal/hex): only allow
	// if it is already a canonical IPv4 address (no leading zeros / hex / <4 labels).
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return false
	}
	return true
}

func ValidateURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid url")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("url scheme must be http or https")
	}
	if u.User != nil {
		return nil, fmt.Errorf("url credentials not allowed")
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("url missing host")
	}
	if strings.Contains(host, "%") {
		return nil, fmt.Errorf("host zone identifier not allowed")
	}
	if isBlockedHostname(host) {
		return nil, fmt.Errorf("host not allowed")
	}
	if isAmbiguousNumericHost(host) {
		return nil, fmt.Errorf("non-canonical numeric host not allowed")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || IsDisallowedIP(addr.AsSlice()) {
			return nil, fmt.Errorf("host resolves to a disallowed address")
		}
	} else if ip := net.ParseIP(host); ip != nil && IsDisallowedIP(ip) {
		return nil, fmt.Errorf("host resolves to a disallowed address")
	}
	return u, nil
}

type ipResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type contextDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

func dialContextWithResolver(dialer contextDialer, resolver ipResolver) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if strings.Contains(host, "%") || isBlockedHostname(host) || isAmbiguousNumericHost(host) {
			return nil, fmt.Errorf("%w: %s", ErrBlocked, host)
		}
		ips, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: no addresses for %s", ErrBlocked, host)
		}
		for _, ip := range ips {
			if ip.Zone != "" || IsDisallowedIP(ip.IP) {
				return nil, fmt.Errorf("%w: %s", ErrBlocked, ip.IP)
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
			if ctx.Err() != nil {
				return nil, lastErr
			}
		}
		return nil, lastErr
	}
}

func DialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return dialContextWithResolver(dialer, net.DefaultResolver)
}

func NewClient(timeout time.Duration, wrap func(http.RoundTripper) http.RoundTripper) *http.Client {
	hdrTimeout := 30 * time.Second
	if timeout > 0 && timeout < hdrTimeout {
		hdrTimeout = timeout
	}
	var rt http.RoundTripper = &http.Transport{
		DialContext:           DialContext(&net.Dialer{Timeout: 10 * time.Second}),
		Proxy:                 nil,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: hdrTimeout,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
	}
	if wrap != nil {
		rt = wrap(rt)
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: rt,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("too many redirects")
			}
			_, err := ValidateURL(r.URL.String())
			return err
		},
	}
}
