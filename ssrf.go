// Package ssrfproxy provides zero-dependency SSRF-hardened outbound HTTP
// networking (DNS-rebinding-safe Dialer and Transport, redirect hop
// re-validation, IPv4/IPv6/mapped/tunneling address blocking), a hardened HTTP
// reverse proxy handler with header scrubbing, response byte caps, and
// <meta http-equiv="refresh"> sanitization, plus an origin-allowlist CORS
// middleware.
package ssrfproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	// ErrUpstreamBlocked is returned when an upstream URL, host, port, resolved IP,
	// or redirect target violates the SSRF policy.
	ErrUpstreamBlocked = errors.New("ssrfproxy: upstream blocked by SSRF policy")

	// ErrTooManyRedirects is returned when an upstream redirect chain exceeds MaxRedirects.
	ErrTooManyRedirects = errors.New("ssrfproxy: stopped after maximum redirects")

	// ErrResponseTooLarge is returned when an upstream response exceeds MaxResponseBytes.
	ErrResponseTooLarge = errors.New("ssrfproxy: upstream response exceeded max response bytes")

	// ErrUnsupportedEncoding is returned when an upstream response uses a Content-Encoding
	// that the proxy cannot decode safely.
	ErrUnsupportedEncoding = errors.New("ssrfproxy: unsupported upstream content-encoding")
)

const (
	// DefaultMaxRedirects is the default maximum number of redirect hops permitted.
	DefaultMaxRedirects = 10
	// DefaultDialTimeout is the default TCP dial timeout.
	DefaultDialTimeout = 10 * time.Second
	// DefaultTLSHandshakeTimeout is the default TLS handshake timeout.
	DefaultTLSHandshakeTimeout = 10 * time.Second
	// DefaultResponseHeaderTimeout is the default timeout waiting for upstream headers.
	DefaultResponseHeaderTimeout = 30 * time.Second
	// DefaultIdleConnTimeout is the default idle keep-alive connection timeout.
	DefaultIdleConnTimeout = 90 * time.Second
)

// Resolver abstracts DNS IP lookups so callers and tests can inject deterministic resolvers.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Policy governs outbound URL validation, DNS pinning, IP blocking, and redirect checks.
type Policy struct {
	// AllowPrivateNetworks permits loopback, RFC1918, ULA, CGNAT, link-local,
	// metadata, reserved IPs, and local hostnames. Defaults to false (strict SSRF protection).
	AllowPrivateNetworks bool

	// AllowInsecureHTTP permits plain http:// upstreams and redirects.
	// Defaults to false (https:// only unless AllowInsecureHTTP or AllowPrivateNetworks is true).
	AllowInsecureHTTP bool

	// AllowedPorts optionally restricts outbound destination ports to an explicit allowlist
	// (e.g. []int{80, 443}). When empty, any valid port 1..65535 not in DeniedPorts is allowed.
	AllowedPorts []int

	// DeniedPorts explicitly rejects specific destination ports (checked before AllowedPorts).
	DeniedPorts []int

	// AllowedHosts optionally restricts outbound hosts to an explicit allowlist
	// (exact hostname or "*.example.com" suffix match). Empty permits any non-blocked public host.
	AllowedHosts []string

	// DeniedHosts explicitly blocks matching hosts (exact or "*.evil.com").
	// Evaluated before AllowedHosts so deny rules always win.
	DeniedHosts []string

	// ExtraBlockedCIDRs adds custom IP prefixes to block in addition to the built-in SSRF matrix.
	ExtraBlockedCIDRs []netip.Prefix

	// MaxRedirects caps redirect hops in NewCheckRedirect (defaults to DefaultMaxRedirects = 10).
	MaxRedirects int

	// DisableRedirects blocks all HTTP redirects when true.
	DisableRedirects bool

	// Resolver overrides DNS resolution in SafeDialContext (defaults to net.DefaultResolver).
	Resolver Resolver

	// BaseDialer optionally supplies dialer tuning (Timeout, KeepAlive, LocalAddr, etc.).
	// A shallow copy is created and wrapped with a socket-level Control guard.
	BaseDialer *net.Dialer

	// DialFunc optionally overrides the low-level dial call after DNS resolution & IP validation
	// (useful for deterministic unit tests without opening real network sockets).
	DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

	// SensitiveRedirectHeaders lists headers stripped on cross-origin redirects.
	// Defaults to DefaultSensitiveRedirectHeaders when empty.
	SensitiveRedirectHeaders []string

	// Transport timeouts (zero values use sensible defaults).
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	IdleConnTimeout       time.Duration
}

// DefaultSensitiveRedirectHeaders are stripped when following cross-origin redirects.
var DefaultSensitiveRedirectHeaders = []string{
	"Authorization",
	"Proxy-Authorization",
	"Cookie",
	"X-CSRF-Token",
	"X-XSRF-Token",
	"X-API-Key",
}

// blockedCIDRs enumerates non-public, reserved, documentation, benchmarking,
// CGNAT, metadata, ULA, link-local, and IPv4-embedding IPv6 tunneling ranges.
var blockedCIDRs = mustParsePrefixes(
	// IPv4 special-purpose ranges
	"0.0.0.0/8",       // RFC 1122 "this network" / unspecified
	"10.0.0.0/8",      // RFC 1918 private
	"100.64.0.0/10",   // RFC 6598 CGNAT / shared address space
	"127.0.0.0/8",     // RFC 1122 loopback
	"169.254.0.0/16",  // RFC 3927 link-local & cloud IMDS (169.254.169.254)
	"172.16.0.0/12",   // RFC 1918 private
	"192.0.0.0/24",    // RFC 6890 IETF protocol assignments
	"192.0.2.0/24",    // RFC 5737 TEST-NET-1 documentation
	"192.88.99.0/24",  // RFC 7526 deprecated 6to4 relay anycast
	"192.168.0.0/16",  // RFC 1918 private
	"198.18.0.0/15",   // RFC 2544 benchmarking
	"198.51.100.0/24", // RFC 5737 TEST-NET-2 documentation
	"203.0.113.0/24",  // RFC 5737 TEST-NET-3 documentation
	"224.0.0.0/4",     // RFC 5771 multicast
	"240.0.0.0/4",     // RFC 1112 reserved & 255.255.255.255 broadcast

	// IPv6 special-purpose, ULA, metadata, & IPv4-embedding tunneling traps
	"::/96",           // Unspecified (::), loopback (::1), & deprecated IPv4-compatible IPv6 (::a.b.c.d)
	"::ffff:0:0:0/96", // RFC 2765 IPv4-translated (SIIT)
	"64:ff9b::/96",    // RFC 6052 NAT64 well-known prefix (embeds IPv4)
	"64:ff9b:1::/48",  // RFC 8215 NAT64 local-use prefix (embeds IPv4)
	"100::/64",        // RFC 6666 discard-only prefix
	"2001::/32",       // RFC 4380 Teredo tunneling (embeds obfuscated IPv4)
	"2001:2::/48",     // RFC 5180 IPv6 benchmarking
	"2001:10::/28",    // RFC 4843 ORCHID
	"2001:20::/28",    // RFC 7343 ORCHIDv2
	"2001:db8::/32",   // RFC 3849 IPv6 documentation
	"2002::/16",       // RFC 3056 / RFC 7526 6to4 tunneling (embeds IPv4 in bits 16..47)
	"3fff::/20",       // RFC 9637 IPv6 documentation
	"5f00::/16",       // RFC 9602 SRv6 SIDs
	"fc00::/7",        // RFC 4193 Unique Local Addresses (includes AWS IPv6 IMDS fd00:ec2::254)
	"fe80::/10",       // RFC 4291 link-local unicast
	"fec0::/10",       // RFC 3879 deprecated site-local
	"ff00::/8",        // RFC 4291 multicast
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// IsBlockedIP reports whether addr falls into loopback, RFC1918 private, CGNAT,
// link-local/cloud metadata, ULA, unspecified, multicast, documentation,
// benchmark, reserved, IPv4-mapped IPv6, IPv4-compatible IPv6, NAT64, 6to4, or
// Teredo address space. IPv6 zone-qualified addresses are also blocked.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	if addr.Zone() != "" {
		return true
	}
	// Unmap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1, ::ffff:10.0.0.1, ::ffff:169.254.169.254)
	// into its underlying IPv4 address before evaluation.
	addr = addr.Unmap()

	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}

	for _, p := range blockedCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsBlockedIPForPolicy checks addr against both IsBlockedIP and Policy.ExtraBlockedCIDRs.
func (p Policy) IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	if !p.AllowPrivateNetworks && IsBlockedIP(addr) {
		return true
	}
	unmapped := addr.Unmap()
	for _, prefix := range p.ExtraBlockedCIDRs {
		if prefix.Contains(addr) || prefix.Contains(unmapped) {
			return true
		}
	}
	return false
}

// IsBlockedHostname reports whether host targets localhost, mDNS/internal zones,
// or cloud metadata service hostnames.
func IsBlockedHostname(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return true
	}
	if h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".localdomain") ||
		strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".home.arpa") ||
		h == "metadata" ||
		h == "metadata.goog" ||
		strings.HasSuffix(h, ".metadata.goog") ||
		h == "instance-data" {
		return true
	}
	return false
}

func normalizeHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

func hostMatchesPatterns(host string, patterns []string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, raw := range patterns {
		pat := normalizeHost(raw)
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".example.com"
			if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
				return true
			}
		} else if h == pat {
			return true
		}
	}
	return false
}

// HostAllowed reports whether host satisfies Policy.DeniedHosts and Policy.AllowedHosts.
// DeniedHosts takes precedence over AllowedHosts.
func (p Policy) HostAllowed(host string) bool {
	if len(p.DeniedHosts) > 0 && hostMatchesPatterns(host, p.DeniedHosts) {
		return false
	}
	if len(p.AllowedHosts) == 0 {
		return true
	}
	return hostMatchesPatterns(host, p.AllowedHosts)
}

// PortAllowed reports whether port is valid (1..65535) and satisfies DeniedPorts / AllowedPorts.
func (p Policy) PortAllowed(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	for _, denied := range p.DeniedPorts {
		if denied == port {
			return false
		}
	}
	if len(p.AllowedPorts) == 0 {
		return true
	}
	for _, allowed := range p.AllowedPorts {
		if allowed == port {
			return true
		}
	}
	return false
}

func parsePort(rawPort, scheme string) (int, error) {
	if rawPort == "" {
		switch strings.ToLower(scheme) {
		case "https":
			return 443, nil
		case "http":
			return 80, nil
		default:
			return 0, fmt.Errorf("%w: missing port", ErrUpstreamBlocked)
		}
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("%w: invalid port %q", ErrUpstreamBlocked, rawPort)
	}
	return port, nil
}

// ValidateURL validates scheme, absence of embedded credentials, host, port,
// allow/deny lists, blocked local/metadata hostnames, and IP literal checks.
func (p Policy) ValidateURL(u *url.URL) error {
	if u == nil {
		return fmt.Errorf("%w: nil URL", ErrUpstreamBlocked)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "https":
		// permitted
	case "http":
		if !p.AllowInsecureHTTP && !p.AllowPrivateNetworks {
			return fmt.Errorf("%w: insecure http scheme disallowed", ErrUpstreamBlocked)
		}
	default:
		return fmt.Errorf("%w: unsupported scheme %q", ErrUpstreamBlocked, scheme)
	}

	if u.User != nil {
		return fmt.Errorf("%w: embedded URL credentials disallowed", ErrUpstreamBlocked)
	}

	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("%w: empty host", ErrUpstreamBlocked)
	}

	port, err := parsePort(u.Port(), scheme)
	if err != nil {
		return err
	}
	if !p.PortAllowed(port) {
		return fmt.Errorf("%w: port %d disallowed", ErrUpstreamBlocked, port)
	}

	if !p.HostAllowed(host) {
		return fmt.Errorf("%w: host %q disallowed", ErrUpstreamBlocked, host)
	}

	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if p.IsBlockedIP(addr) {
			return fmt.Errorf("%w: blocked IP address", ErrUpstreamBlocked)
		}
	} else if !p.AllowPrivateNetworks && IsBlockedHostname(host) {
		return fmt.Errorf("%w: blocked hostname", ErrUpstreamBlocked)
	}

	return nil
}

// ValidateRawURL parses raw and validates it against Policy.
func (p Policy) ValidateRawURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty URL", ErrUpstreamBlocked)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid URL", ErrUpstreamBlocked)
	}
	if err := p.ValidateURL(u); err != nil {
		return nil, err
	}
	return u, nil
}

// NewSafeDialer returns a *net.Dialer with a socket-level Control hook that
// validates the resolved IP address and port right before connect().
// For full DNS-rebinding elimination, pair with SafeDialContext or NewSafeTransport.
func NewSafeDialer(policy Policy) *net.Dialer {
	var d net.Dialer
	if policy.BaseDialer != nil {
		d = *policy.BaseDialer
	} else {
		timeout := policy.DialTimeout
		if timeout <= 0 {
			timeout = DefaultDialTimeout
		}
		d = net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}
	}

	prevControl := d.Control
	d.Control = func(network, address string, c syscall.RawConn) error {
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("%w: invalid socket address", ErrUpstreamBlocked)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || !policy.PortAllowed(port) {
			return fmt.Errorf("%w: port disallowed", ErrUpstreamBlocked)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%w: non-IP socket address", ErrUpstreamBlocked)
		}
		if policy.IsBlockedIP(addr) {
			return fmt.Errorf("%w: blocked socket IP address", ErrUpstreamBlocked)
		}
		if prevControl != nil {
			return prevControl(network, address, c)
		}
		return nil
	}
	return &d
}

// SafeDialContext returns a DialContext function that eliminates DNS rebinding:
// it resolves the target hostname ONCE via Policy.Resolver (or net.DefaultResolver),
// validates EVERY resolved IP address against the SSRF policy, and dials the
// validated IP address directly (never re-resolving the hostname).
func SafeDialContext(policy Policy) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := NewSafeDialer(policy)
	dialFn := dialer.DialContext
	if policy.DialFunc != nil {
		dialFn = policy.DialFunc
	}
	resolver := policy.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid address", ErrUpstreamBlocked)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || !policy.PortAllowed(port) {
			return nil, fmt.Errorf("%w: port disallowed", ErrUpstreamBlocked)
		}
		if !policy.HostAllowed(host) {
			return nil, fmt.Errorf("%w: host disallowed", ErrUpstreamBlocked)
		}

		// Direct IP literal: validate and dial immediately without DNS lookup.
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if policy.IsBlockedIP(ip) {
				return nil, fmt.Errorf("%w: blocked IP address", ErrUpstreamBlocked)
			}
			return dialFn(ctx, network, net.JoinHostPort(ip.Unmap().String(), portStr))
		}

		if !policy.AllowPrivateNetworks && IsBlockedHostname(host) {
			return nil, fmt.Errorf("%w: blocked hostname", ErrUpstreamBlocked)
		}

		if policy.AllowPrivateNetworks && len(policy.ExtraBlockedCIDRs) == 0 && policy.Resolver == nil {
			return dialFn(ctx, network, addr)
		}

		// Pin DNS: resolve once, verify EVERY IP returned, then dial the verified IP directly.
		ips, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: no IP addresses resolved", ErrUpstreamBlocked)
		}
		for _, ip := range ips {
			if policy.IsBlockedIP(ip) {
				return nil, fmt.Errorf("%w: hostname resolved to blocked IP", ErrUpstreamBlocked)
			}
		}

		var lastErr error
		for _, ip := range ips {
			conn, dialErr := dialFn(ctx, network, net.JoinHostPort(ip.Unmap().String(), portStr))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// NewSafeTransport constructs an *http.Transport wired with SafeDialContext,
// direct dialing (no environment proxy bypass), TLS 1.2+ enforcement, and
// bounded timeouts.
func NewSafeTransport(policy Policy) *http.Transport {
	tlsTimeout := policy.TLSHandshakeTimeout
	if tlsTimeout <= 0 {
		tlsTimeout = DefaultTLSHandshakeTimeout
	}
	headerTimeout := policy.ResponseHeaderTimeout
	if headerTimeout <= 0 {
		headerTimeout = DefaultResponseHeaderTimeout
	}
	idleTimeout := policy.IdleConnTimeout
	if idleTimeout <= 0 {
		idleTimeout = DefaultIdleConnTimeout
	}

	return &http.Transport{
		Proxy:                 nil, // Never allow HTTP_PROXY env vars to bypass SSRF dial checks.
		DialContext:           SafeDialContext(policy),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		MaxConnsPerHost:       100,
		IdleConnTimeout:       idleTimeout,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: headerTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
}

// NewCheckRedirect builds an http.Client.CheckRedirect callback that re-validates
// every redirect hop against Policy, blocks HTTPS -> HTTP downgrades, enforces
// MaxRedirects, and strips sensitive headers on cross-origin redirects.
func NewCheckRedirect(policy Policy) func(req *http.Request, via []*http.Request) error {
	maxHops := policy.MaxRedirects
	if maxHops <= 0 {
		maxHops = DefaultMaxRedirects
	}
	sensitiveHeaders := policy.SensitiveRedirectHeaders
	if len(sensitiveHeaders) == 0 {
		sensitiveHeaders = DefaultSensitiveRedirectHeaders
	}

	return func(req *http.Request, via []*http.Request) error {
		if policy.DisableRedirects {
			return fmt.Errorf("%w: redirects disabled", ErrUpstreamBlocked)
		}
		if len(via) > maxHops {
			return fmt.Errorf("%w (%d)", ErrTooManyRedirects, maxHops)
		}
		if err := policy.ValidateURL(req.URL); err != nil {
			return err
		}
		if len(via) > 0 {
			prev := via[len(via)-1]
			if strings.EqualFold(prev.URL.Scheme, "https") &&
				strings.EqualFold(req.URL.Scheme, "http") &&
				!policy.AllowInsecureHTTP && !policy.AllowPrivateNetworks {
				return fmt.Errorf("%w: HTTPS to HTTP redirect downgrade blocked", ErrUpstreamBlocked)
			}
			if !sameOrigin(prev.URL, req.URL) {
				for _, h := range sensitiveHeaders {
					req.Header.Del(h)
				}
			}
		}
		return nil
	}
}

// NewSafeHTTPClient returns an *http.Client backed by NewSafeTransport (when
// transport is nil) and NewCheckRedirect(policy).
func NewSafeHTTPClient(policy Policy, transport http.RoundTripper) *http.Client {
	if transport == nil {
		transport = NewSafeTransport(policy)
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: NewCheckRedirect(policy),
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}
