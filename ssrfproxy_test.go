package ssrfproxy_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kitze/laravel-go-ssrf-proxy"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type mockResolver struct {
	fn func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func (m mockResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return m.fn(ctx, network, host)
}

func TestSSRFIPMatrix(t *testing.T) {
	t.Parallel()

	blocked := []struct {
		name string
		ip   string
	}{
		// Loopback
		{"ipv4_loopback_start", "127.0.0.1"},
		{"ipv4_loopback_mid", "127.42.0.1"},
		{"ipv4_loopback_end", "127.255.255.254"},
		{"ipv6_loopback", "::1"},

		// RFC1918 private
		{"rfc1918_10", "10.0.0.1"},
		{"rfc1918_10_end", "10.255.255.254"},
		{"rfc1918_172_start", "172.16.0.1"},
		{"rfc1918_172_end", "172.31.255.254"},
		{"rfc1918_192", "192.168.1.1"},

		// CGNAT (RFC 6598) & Alibaba metadata
		{"cgnat_start", "100.64.0.1"},
		{"cgnat_imds", "100.100.100.200"},
		{"cgnat_end", "100.127.255.254"},

		// Link-local & cloud metadata
		{"imds_aws_gcp_azure", "169.254.169.254"},
		{"imds_ecs", "169.254.170.2"},
		{"link_local_v4", "169.254.0.1"},
		{"link_local_v6", "fe80::1"},
		{"link_local_v6_zone", "fe80::1%eth0"},
		{"deprecated_site_local", "fec0::1"},
		{"imds_aws_ipv6", "fd00:ec2::254"},

		// ULA
		{"ula_fc00", "fc00::1"},
		{"ula_fd", "fd12:3456:789a::1"},

		// Unspecified & "this network"
		{"unspecified_v4", "0.0.0.0"},
		{"this_network_v4", "0.1.2.3"},
		{"unspecified_v6", "::"},

		// Multicast
		{"multicast_v4", "224.0.0.1"},
		{"multicast_ssdp", "239.255.255.250"},
		{"multicast_v6", "ff02::1"},
		{"multicast_v6_global", "ff0e::1"},

		// Documentation, benchmarking, reserved, broadcast
		{"ietf_protocol", "192.0.0.1"},
		{"test_net_1", "192.0.2.1"},
		{"6to4_relay_anycast", "192.88.99.1"},
		{"benchmark_v4", "198.18.0.1"},
		{"test_net_2", "198.51.100.1"},
		{"test_net_3", "203.0.113.1"},
		{"reserved_class_e", "240.0.0.1"},
		{"broadcast", "255.255.255.255"},
		{"discard_v6", "100::1"},
		{"benchmark_v6", "2001:2::1"},
		{"orchid_v1", "2001:10::1"},
		{"orchid_v2", "2001:20::1"},
		{"doc_v6", "2001:db8::1"},
		{"doc_v6_rfc9637", "3fff::1"},
		{"srv6_sids", "5f00::1"},

		// IPv4-mapped IPv6 traps
		{"v4mapped_loopback", "::ffff:127.0.0.1"},
		{"v4mapped_rfc1918_10", "::ffff:10.0.0.1"},
		{"v4mapped_rfc1918_172", "::ffff:172.16.0.1"},
		{"v4mapped_rfc1918_192", "::ffff:192.168.1.1"},
		{"v4mapped_imds", "::ffff:169.254.169.254"},
		{"v4mapped_cgnat", "::ffff:100.64.0.1"},
		{"v4mapped_unspecified", "::ffff:0.0.0.0"},

		// IPv4-compatible IPv6 traps (::/96)
		{"v4compat_loopback", "::127.0.0.1"},
		{"v4compat_rfc1918", "::10.0.0.1"},
		{"v4compat_imds", "::169.254.169.254"},

		// IPv4-translated SIIT (::ffff:0:0/96)
		{"v4translated_loopback", "::ffff:0:127.0.0.1"},

		// 6to4 tunneling traps (2002::/16)
		{"6to4_loopback", "2002:7f00:0001::1"},
		{"6to4_imds", "2002:a9fe:a9fe::1"},
		{"6to4_rfc1918", "2002:0a00:0001::1"},

		// Teredo tunneling traps (2001::/32)
		{"teredo_trap", "2001:0000:4136:e378:8000:63bf:3fff:fdd2"},
		{"teredo_base", "2001::1"},

		// NAT64 traps (64:ff9b::/96 & 64:ff9b:1::/48)
		{"nat64_loopback", "64:ff9b::127.0.0.1"},
		{"nat64_imds", "64:ff9b::169.254.169.254"},
		{"nat64_local_rfc1918", "64:ff9b:1::10.0.0.1"},
	}

	for _, tc := range blocked {
		addr := netip.MustParseAddr(tc.ip)
		if !ssrfproxy.IsBlockedIP(addr) {
			t.Errorf("%s (%s) MUST be blocked", tc.name, tc.ip)
		}
	}

	// Invalid zero netip.Addr must also be blocked.
	if !ssrfproxy.IsBlockedIP(netip.Addr{}) {
		t.Errorf("invalid netip.Addr MUST be blocked")
	}

	publicIPs := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"140.82.121.4",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
		"::ffff:93.184.216.34",
	}
	for _, raw := range publicIPs {
		addr := netip.MustParseAddr(raw)
		if ssrfproxy.IsBlockedIP(addr) {
			t.Errorf("public IP %s must NOT be blocked", raw)
		}
	}

	// Custom ExtraBlockedCIDRs
	policy := ssrfproxy.Policy{
		ExtraBlockedCIDRs: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")},
	}
	if !policy.IsBlockedIP(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("expected ExtraBlockedCIDRs to block 93.184.216.34")
	}
	if !policy.IsBlockedIP(netip.MustParseAddr("::ffff:93.184.216.34")) {
		t.Fatal("expected ExtraBlockedCIDRs to block mapped ::ffff:93.184.216.34")
	}
}

func TestURLSchemePortAndHostPolicy(t *testing.T) {
	t.Parallel()

	strict := ssrfproxy.Policy{}
	blockedURLs := []string{
		"",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"ftp://example.com/file",
		"javascript:alert(1)",
		"data:text/html,<h1>hi</h1>",
		"http://example.com/insecure",
		"https://user:pass@example.com/api",
		"https://localhost/admin",
		"https://sub.localhost/admin",
		"https://printer.local/",
		"https://router.home.arpa/",
		"https://service.internal/secret",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://metadata.goog/computeMetadata/v1/",
		"https://instance-data/latest/",
		"https://127.0.0.1/admin",
		"https://169.254.169.254/latest/meta-data/",
		"https://[::1]/admin",
		"https://[fd00:ec2::254]/latest/meta-data/",
		"https://[::ffff:169.254.169.254]/latest/meta-data/",
		"https://[2002:7f00:0001::1]/admin",
		"https://10.0.0.1/internal",
	}
	for _, raw := range blockedURLs {
		if _, err := strict.ValidateRawURL(raw); !errors.Is(err, ssrfproxy.ErrUpstreamBlocked) {
			t.Errorf("ValidateRawURL(%q) = %v, want ErrUpstreamBlocked", raw, err)
		}
	}

	// Host allowlist + denylist (deny takes precedence) + port allow/deny
	scoped := ssrfproxy.Policy{
		AllowedHosts: []string{"api.example.com", "*.cdn.example.com"},
		DeniedHosts:  []string{"internal.cdn.example.com"},
		AllowedPorts: []int{443, 8443},
		DeniedPorts:  []int{8443}, // deny beats allow
	}
	if _, err := scoped.ValidateRawURL("https://api.example.com/v1"); err != nil {
		t.Fatalf("expected api.example.com:443 allowed: %v", err)
	}
	if _, err := scoped.ValidateRawURL("https://assets.cdn.example.com/app.js"); err != nil {
		t.Fatalf("expected *.cdn.example.com allowed: %v", err)
	}
	if _, err := scoped.ValidateRawURL("https://internal.cdn.example.com/secret"); !errors.Is(err, ssrfproxy.ErrUpstreamBlocked) {
		t.Fatalf("expected DeniedHosts to override AllowedHosts, got %v", err)
	}
	if _, err := scoped.ValidateRawURL("https://api.example.com:8443/v1"); !errors.Is(err, ssrfproxy.ErrUpstreamBlocked) {
		t.Fatalf("expected DeniedPorts to override AllowedPorts, got %v", err)
	}
	if _, err := scoped.ValidateRawURL("https://api.example.com:9000/v1"); !errors.Is(err, ssrfproxy.ErrUpstreamBlocked) {
		t.Fatalf("expected unlisted port 9000 blocked, got %v", err)
	}
	if _, err := scoped.ValidateRawURL("https://evil.example/v1"); !errors.Is(err, ssrfproxy.ErrUpstreamBlocked) {
		t.Fatalf("expected unlisted host blocked, got %v", err)
	}
}

func TestDNSRebindingPinningAndControlGuard(t *testing.T) {
	t.Parallel()

	// Simulate a DNS rebinding attack: 1st lookup returns public IP 93.184.216.34,
	// 2nd lookup rebinds the same hostname to 127.0.0.1 (or 169.254.169.254).
	var lookupCount atomic.Int32
	var dialedAddrs []string
	var mu sync.Mutex

	resolver := mockResolver{
		fn: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			n := lookupCount.Add(1)
			switch n {
			case 1:
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			case 2:
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			default:
				// Mixed public + private answer must fail closed!
				return []netip.Addr{
					netip.MustParseAddr("93.184.216.34"),
					netip.MustParseAddr("169.254.169.254"),
				}, nil
			}
		},
	}

	policy := ssrfproxy.Policy{
		Resolver: resolver,
		DialFunc: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialedAddrs = append(dialedAddrs, addr)
			mu.Unlock()
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}

	dial := ssrfproxy.SafeDialContext(policy)

	// 1st dial: resolves ONCE and dials the pinned IP literal directly (NOT hostname!).
	conn, err := dial(context.Background(), "tcp", "rebind.attacker.example:443")
	if err != nil {
		t.Fatalf("1st dial unexpectedly failed: %v", err)
	}
	_ = conn.Close()
	if got := lookupCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 DNS lookup per dial, got %d", got)
	}
	mu.Lock()
	if len(dialedAddrs) != 1 || dialedAddrs[0] != "93.184.216.34:443" {
		t.Fatalf("expected pinned IP dial 93.184.216.34:443, got %v", dialedAddrs)
	}
	mu.Unlock()

	// 2nd dial: hostname rebinds to 127.0.0.1 -> blocked without dialing!
	if _, err := dial(context.Background(), "tcp", "rebind.attacker.example:443"); !errors.Is(err, ssrfproxy.ErrUpstreamBlocked) {
		t.Fatalf("rebound 127.0.0.1 MUST fail with ErrUpstreamBlocked, got %v", err)
	}

	// 3rd dial: mixed public + IMDS answer -> fails closed without dialing!
	if _, err := dial(context.Background(), "tcp", "rebind.attacker.example:443"); !errors.Is(err, ssrfproxy.ErrUpstreamBlocked) {
		t.Fatalf("mixed public+IMDS answer MUST fail with ErrUpstreamBlocked, got %v", err)
	}
	mu.Lock()
	if len(dialedAddrs) != 1 {
		t.Fatalf("DialFunc must never be called for blocked IPs, got %v", dialedAddrs)
	}
	mu.Unlock()

	// Real socket-level loopback blocking via NewSafeHTTPClient + NewSafeDialer Control guard
	localServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer localServer.Close()

	strictClient := ssrfproxy.NewSafeHTTPClient(ssrfproxy.Policy{AllowInsecureHTTP: true}, nil)
	if _, err := strictClient.Get(localServer.URL); !errors.Is(err, ssrfproxy.ErrUpstreamBlocked) {
		t.Fatalf("strict SafeHTTPClient must block loopback httptest server, got %v", err)
	}
}

func TestRedirectRevalidationAndHeaderStripping(t *testing.T) {
	t.Parallel()

	// 1. Public -> private 302 (169.254.169.254) blocked with 502
	imdsRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"http://169.254.169.254/latest/meta-data/"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	p1 := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{Transport: imdsRT})
	rec1 := httptest.NewRecorder()
	p1.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/proxy?url=https://public.example/start", nil))
	if rec1.Code != http.StatusBadGateway {
		t.Fatalf("public -> IMDS 302 got %d, want 502", rec1.Code)
	}

	// 2. Public -> loopback 302 (https://127.0.0.1) blocked with 502
	loopRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://127.0.0.1/secret"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	p2 := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{Transport: loopRT})
	rec2 := httptest.NewRecorder()
	p2.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/proxy?url=https://public.example/start", nil))
	if rec2.Code != http.StatusBadGateway {
		t.Fatalf("public -> 127.0.0.1 302 got %d, want 502", rec2.Code)
	}

	// 3. Cross-scheme HTTPS -> HTTP downgrade blocked with 502
	downgradeRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"http://public.example/downgraded"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	p3 := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{Transport: downgradeRT})
	rec3 := httptest.NewRecorder()
	p3.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/proxy?url=https://public.example/start", nil))
	if rec3.Code != http.StatusBadGateway {
		t.Fatalf("HTTPS -> HTTP downgrade 302 got %d, want 502", rec3.Code)
	}

	// 4. Cross-origin allowed redirect strips sensitive credentials
	var secondHopHdr http.Header
	crossRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "origin.example" {
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://cdn.example/payload"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}
		secondHopHdr = r.Header.Clone()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/plain"}},
			Body:       io.NopCloser(strings.NewReader("ok")),
		}, nil
	})
	hdrCfg := ssrfproxy.DefaultHeaderScrubConfig()
	hdrCfg.StripAuthorization = false
	hdrCfg.StripCookies = false
	p4 := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
		Transport: crossRT,
		Headers:   &hdrCfg,
	})
	req4 := httptest.NewRequest(http.MethodGet, "/proxy?url=https://origin.example/go", nil)
	req4.Header.Set("Authorization", "Bearer top-secret")
	req4.Header.Set("Cookie", "sid=123")
	req4.Header.Set("X-CSRF-Token", "csrf-123")
	req4.Header.Set("X-Safe-Header", "keep-me")
	rec4 := httptest.NewRecorder()
	p4.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusOK || rec4.Body.String() != "ok" {
		t.Fatalf("cross-origin allowed redirect failed: %d %q", rec4.Code, rec4.Body.String())
	}
	for _, stripped := range []string{"Authorization", "Cookie", "X-Csrf-Token"} {
		if secondHopHdr.Get(stripped) != "" {
			t.Errorf("cross-origin redirect leaked %q=%q", stripped, secondHopHdr.Get(stripped))
		}
	}
	if secondHopHdr.Get("X-Safe-Header") != "keep-me" {
		t.Errorf("expected X-Safe-Header preserved, got %q", secondHopHdr.Get("X-Safe-Header"))
	}

	// 5. MaxRedirects cap
	var hops atomic.Int32
	loopForeverRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hops.Add(1)
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://public.example/loop"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	clientMax3 := ssrfproxy.NewSafeHTTPClient(ssrfproxy.Policy{MaxRedirects: 3}, loopForeverRT)
	if _, err := clientMax3.Get("https://public.example/loop"); !errors.Is(err, ssrfproxy.ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects, got %v", err)
	}
	if hops.Load() != 4 {
		t.Fatalf("expected 1 initial request + 3 redirect hops (4 requests total), got %d", hops.Load())
	}

	// 6. DisableRedirects blocks even same-origin redirect
	clientNoRedir := ssrfproxy.NewSafeHTTPClient(ssrfproxy.Policy{DisableRedirects: true}, loopForeverRT)
	if _, err := clientNoRedir.Get("https://public.example/loop"); !errors.Is(err, ssrfproxy.ErrUpstreamBlocked) {
		t.Fatalf("expected ErrUpstreamBlocked when DisableRedirects=true, got %v", err)
	}

	// 7. Open-redirect-proof NewRedirectHandler
	rh, err := ssrfproxy.NewRedirectHandler("https://portal.example/activate", "/activate", "", ssrfproxy.Policy{})
	if err != nil {
		t.Fatalf("NewRedirectHandler: %v", err)
	}
	recGood := httptest.NewRecorder()
	rh.ServeHTTP(recGood, httptest.NewRequest(http.MethodGet, "/activate/verify?code=123", nil))
	if recGood.Code != http.StatusFound || recGood.Header().Get("Location") != "https://portal.example/activate/verify?code=123" {
		t.Fatalf("unexpected redirect: %d %q", recGood.Code, recGood.Header().Get("Location"))
	}
	for _, bad := range []string{"/activate//evil.com", "/activate/../../etc/passwd", "/activate/%2e%2e/secret"} {
		recBad := httptest.NewRecorder()
		rh.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, bad, nil))
		if recBad.Code != http.StatusBadRequest {
			t.Errorf("bad redirect path %q = %d, want 400", bad, recBad.Code)
		}
	}
}

func TestProxyHeaderScrubbingByteCapsAndTimeouts(t *testing.T) {
	t.Parallel()

	// 1. Header scrubbing (request + response including framing/CSP headers)
	var seenReqHdr http.Header
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seenReqHdr = r.Header.Clone()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type":                        []string{"text/plain"},
				"Set-Cookie":                          []string{"session=secret; HttpOnly"},
				"X-Frame-Options":                     []string{"DENY"},
				"Content-Security-Policy":             []string{"frame-ancestors 'none'"},
				"Content-Security-Policy-Report-Only": []string{"default-src 'self'"},
				"Cross-Origin-Embedder-Policy":        []string{"require-corp"},
				"Access-Control-Allow-Origin":         []string{"*"},
				"Access-Control-Allow-Credentials":    []string{"true"},
				"Connection":                          []string{"X-Hop-Resp"},
				"X-Hop-Resp":                          []string{"drop-me"},
				"X-Custom-Resp":                       []string{"keep-me"},
			},
			Body: io.NopCloser(strings.NewReader("hello")),
		}, nil
	})

	scrubCfg := ssrfproxy.DefaultHeaderScrubConfig()
	scrubCfg.StripFramingHeaders = true
	p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
		Transport:           rt,
		Headers:             &scrubCfg,
		MaxRequestBodyBytes: 32,
	})

	req := httptest.NewRequest(http.MethodPost, "/proxy?url=https://upstream.example/data", strings.NewReader("small"))
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Cookie", "sid=secret")
	req.Header.Set("X-CSRF-Token", "tok")
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	req.Header.Set("X-Forwarded-Host", "proxy.internal")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Forwarded", "for=10.0.0.1")
	req.Header.Set("Connection", "X-Hop-Req")
	req.Header.Set("X-Hop-Req", "drop-me")
	req.Header.Set("X-Trace-ID", "trace-1")

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
		t.Fatalf("proxy got %d %q", rec.Code, rec.Body.String())
	}
	for _, h := range []string{"Authorization", "Cookie", "X-Csrf-Token", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "Connection", "X-Hop-Req"} {
		if seenReqHdr.Get(h) != "" {
			t.Errorf("request header %q leaked: %q", h, seenReqHdr.Get(h))
		}
	}
	if seenReqHdr.Get("X-Trace-Id") != "trace-1" {
		t.Errorf("expected X-Trace-Id preserved, got %q", seenReqHdr.Get("X-Trace-Id"))
	}
	for _, h := range []string{"Set-Cookie", "X-Frame-Options", "Content-Security-Policy", "Content-Security-Policy-Report-Only", "Cross-Origin-Embedder-Policy", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "X-Hop-Resp"} {
		if rec.Header().Get(h) != "" {
			t.Errorf("response header %q leaked: %q", h, rec.Header().Get(h))
		}
	}
	if rec.Header().Get("X-Custom-Resp") != "keep-me" || rec.Header().Get("Content-Encoding") != "identity" {
		t.Fatalf("unexpected response headers: %+v", rec.Header())
	}

	// 2. Oversized request body rejected with 413
	recBigReq := httptest.NewRecorder()
	p.ServeHTTP(recBigReq, httptest.NewRequest(http.MethodPost, "/proxy?url=https://upstream.example/data", strings.NewReader(strings.Repeat("a", 64))))
	if recBigReq.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request got %d, want 413", recBigReq.Code)
	}

	// 3. Response byte cap: known Content-Length, chunked small cap, exact boundary, gzip bomb, and large streaming cap
	var capErrors atomic.Int32
	onErr := func(_ *http.Request, err error) {
		if errors.Is(err, ssrfproxy.ErrResponseTooLarge) {
			capErrors.Add(1)
		}
	}

	// 3a. Known Content-Length > cap -> 502 before body
	pSmallCap := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
		MaxResponseBytes: 100,
		OnError:          onErr,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/known-big":
				return &http.Response{
					StatusCode:    http.StatusOK,
					ContentLength: 500,
					Header:        http.Header{"Content-Length": []string{"500"}},
					Body:          io.NopCloser(strings.NewReader(strings.Repeat("x", 500))),
				}, nil
			case "/chunked-big":
				return &http.Response{
					StatusCode:    http.StatusOK,
					ContentLength: -1,
					Header:        http.Header{},
					Body:          io.NopCloser(strings.NewReader(strings.Repeat("y", 101))),
				}, nil
			case "/exact":
				return &http.Response{
					StatusCode:    http.StatusOK,
					ContentLength: -1,
					Header:        http.Header{},
					Body:          io.NopCloser(strings.NewReader(strings.Repeat("z", 100))),
				}, nil
			case "/gzip-bomb":
				var gz bytes.Buffer
				gw := gzip.NewWriter(&gz)
				_, _ = gw.Write(bytes.Repeat([]byte("A"), 10000))
				_ = gw.Close()
				return &http.Response{
					StatusCode:    http.StatusOK,
					ContentLength: int64(gz.Len()), // compressed is < 100 bytes, decompressed is 10,000 bytes!
					Header:        http.Header{"Content-Encoding": []string{"gzip"}},
					Body:          io.NopCloser(bytes.NewReader(gz.Bytes())),
				}, nil
			default:
				return &http.Response{StatusCode: 404, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
		}),
	})

	for _, path := range []string{"/known-big", "/chunked-big", "/gzip-bomb"} {
		recCap := httptest.NewRecorder()
		pSmallCap.ServeHTTP(recCap, httptest.NewRequest(http.MethodGet, "/proxy?url=https://upstream.example"+path, nil))
		if recCap.Code != http.StatusBadGateway {
			t.Errorf("%s expected 502 on MaxResponseBytes exceeded, got %d", path, recCap.Code)
		}
	}
	recExact := httptest.NewRecorder()
	pSmallCap.ServeHTTP(recExact, httptest.NewRequest(http.MethodGet, "/proxy?url=https://upstream.example/exact", nil))
	if recExact.Code != http.StatusOK || recExact.Body.Len() != 100 {
		t.Fatalf("/exact got %d len=%d, want 200 len=100", recExact.Code, recExact.Body.Len())
	}

	// 3b. Large streaming cap (> 32 KiB): never writes more than MaxResponseBytes and triggers OnError
	var streamErr atomic.Bool
	pStreamCap := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
		MaxResponseBytes: 40 * 1024,
		OnError: func(_ *http.Request, err error) {
			if errors.Is(err, ssrfproxy.ErrResponseTooLarge) {
				streamErr.Store(true)
			}
		},
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				ContentLength: -1,
				Header:        http.Header{},
				Body:          io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("B"), 80*1024))),
			}, nil
		}),
	})
	recStream := httptest.NewRecorder()
	var panicked any
	func() {
		defer func() { panicked = recover() }()
		pStreamCap.ServeHTTP(recStream, httptest.NewRequest(http.MethodGet, "/proxy?url=https://upstream.example/big", nil))
	}()
	if panicked != http.ErrAbortHandler {
		t.Fatalf("expected http.ErrAbortHandler abort on mid-stream overflow, got %v", panicked)
	}
	if recStream.Body.Len() > 40*1024 {
		t.Fatalf("stream exceeded MaxResponseBytes: wrote %d bytes", recStream.Body.Len())
	}
	if !streamErr.Load() {
		t.Fatal("expected OnError(ErrResponseTooLarge) on truncated stream")
	}

	// 4. Prefix proxy blocks traversal & SubPath proxy deduplicates subpath
	prefixProxy, err := ssrfproxy.NewPrefixProxy("/updates", "https://cdn.example/app", ssrfproxy.ProxyConfig{Transport: rt})
	if err != nil {
		t.Fatalf("NewPrefixProxy: %v", err)
	}
	for _, bad := range []string{"/updates/../../etc/passwd", "/updates/%2e%2e/secret", "/updates//evil.com"} {
		recTrav := httptest.NewRecorder()
		prefixProxy.ServeHTTP(recTrav, httptest.NewRequest(http.MethodGet, bad, nil))
		if recTrav.Code != http.StatusBadRequest {
			t.Errorf("prefix traversal %q got %d, want 400", bad, recTrav.Code)
		}
	}

	var gotSubPathURL string
	subProxy, err := ssrfproxy.NewSubPathProxy("https://api.example/api/graphql", "/api/graphql", ssrfproxy.ProxyConfig{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotSubPathURL = r.URL.String()
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewSubPathProxy: %v", err)
	}
	recSub := httptest.NewRecorder()
	subProxy.ServeHTTP(recSub, httptest.NewRequest(http.MethodPost, "/backend?x=1", nil))
	if recSub.Code != 200 || gotSubPathURL != "https://api.example/api/graphql?x=1" {
		t.Fatalf("subpath proxy got %d url=%q", recSub.Code, gotSubPathURL)
	}

	// 5. RequestTimeout returns 504 Gateway Timeout
	slowProxy := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
		RequestTimeout: 30 * time.Millisecond,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(time.Second):
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("late"))}, nil
			}
		}),
	})
	recSlow := httptest.NewRecorder()
	slowProxy.ServeHTTP(recSlow, httptest.NewRequest(http.MethodGet, "/proxy?url=https://slow.example/wait", nil))
	if recSlow.Code != http.StatusGatewayTimeout {
		t.Fatalf("slow upstream got %d, want 504", recSlow.Code)
	}
}

func TestMetaRefreshSanitizationAndRewriting(t *testing.T) {
	t.Parallel()

	base, _ := url.Parse("https://docs.example/page/index.html")
	sampleHTML := `<!doctype html><html><head>` +
		`<meta charset="utf-8">` +
		`<!-- <meta http-equiv="refresh" content="0; url=https://commented.example"> -->` +
		`<meta http-equiv="refresh" content="0; url=http://169.254.169.254/latest/meta-data/">` +
		`<META CONTENT="3; URL='https://docs.example/next'" HTTP-EQUIV=Refresh>` +
		`<meta http-equiv="&#x72;efresh" content="0; url=http:&#x2f;&#x2f;127.0.0.1/secret">` +
		`<meta http-equiv="refresh" content="0;url=javascript:alert(1)">` +
		`<meta http-equiv="refresh" content="2; url=/guide/start">` +
		`</head><body>Hello</body></html>`

	// Mode 1: MetaRefreshStrip removes ALL refresh tags while keeping charset & comments
	stripped := string(ssrfproxy.ProcessMetaRefreshHTML([]byte(sampleHTML), ssrfproxy.MetaRefreshOptions{
		Mode: ssrfproxy.MetaRefreshStrip,
	}))
	if !strings.Contains(stripped, `<meta charset="utf-8">`) {
		t.Fatalf("charset meta was stripped: %s", stripped)
	}
	if !strings.Contains(stripped, `<!-- <meta http-equiv="refresh"`) {
		t.Fatalf("HTML comment was mangled: %s", stripped)
	}
	if strings.Contains(strings.ToLower(stripped), `169.254.169.254`) ||
		strings.Contains(strings.ToLower(stripped), `docs.example/next`) ||
		strings.Contains(strings.ToLower(stripped), `127.0.0.1`) ||
		strings.Contains(strings.ToLower(stripped), `javascript:`) ||
		strings.Contains(strings.ToLower(stripped), `/guide/start`) {
		t.Fatalf("MetaRefreshStrip left refresh tags behind: %s", stripped)
	}

	// Mode 2: MetaRefreshRewrite strips unsafe/private/JS/entity-encoded targets and rewrites allowed ones
	rewritten := string(ssrfproxy.ProcessMetaRefreshHTML([]byte(sampleHTML), ssrfproxy.MetaRefreshOptions{
		Mode:    ssrfproxy.MetaRefreshRewrite,
		Policy:  ssrfproxy.Policy{},
		BaseURL: base,
		RewriteURL: func(resolved *url.URL) string {
			return "/proxy?url=" + url.QueryEscape(resolved.String())
		},
	}))
	for _, forbidden := range []string{"169.254.169.254", "127.0.0.1", "javascript:"} {
		if strings.Contains(strings.ToLower(rewritten), forbidden) {
			t.Errorf("MetaRefreshRewrite failed to strip %q: %s", forbidden, rewritten)
		}
	}
	wantAbs := `/proxy?url=` + url.QueryEscape("https://docs.example/next")
	wantRel := `/proxy?url=` + url.QueryEscape("https://docs.example/guide/start")
	if !strings.Contains(rewritten, wantAbs) || !strings.Contains(rewritten, wantRel) {
		t.Fatalf("MetaRefreshRewrite missing rewritten allowed targets:\nwant %q & %q\ngot  %s", wantAbs, wantRel, rewritten)
	}

	// End-to-end through Proxy handler
	p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
		MetaRefresh: ssrfproxy.MetaRefreshRewrite,
		MetaRefreshRewriteURL: func(resolved *url.URL) string {
			return "/p?u=" + url.QueryEscape(resolved.String())
		},
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Request:    r,
				Header:     http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
				Body:       io.NopCloser(strings.NewReader(sampleHTML)),
			}, nil
		}),
	})
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/p?url=https://docs.example/page/index.html", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("HTML proxy got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "169.254.169.254") || !strings.Contains(rec.Body.String(), "/p?u=") {
		t.Fatalf("end-to-end meta-refresh rewrite failed: %s", rec.Body.String())
	}
}

func TestCORSMiddlewareAllowlistRegexWildcardAndCredentials(t *testing.T) {
	t.Parallel()

	cfg := ssrfproxy.CORSConfig{
		AllowedOrigins: []string{
			"https://sizzy.co",
			"https://*.example.com",
			"*.multi.test",
		},
		AllowedOriginPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)^app://[a-z0-9.-]+$`),
		},
		AllowOriginFunc: func(origin string) bool {
			return origin == "https://dynamic.allowed.dev"
		},
		AllowLocalhost:   true,
		AllowCredentials: true,
		ExposeHeaders:    []string{"X-Request-ID"},
		MaxAgeSeconds:    3600,
	}

	allowedOrigins := []string{
		"https://sizzy.co",
		"https://app.example.com",
		"https://a.b.example.com",
		"https://sub.multi.test",
		"app://sizzy-desktop",
		"https://dynamic.allowed.dev",
		"http://localhost",
		"http://localhost:3000",
		"http://127.0.0.1:8080",
	}
	for _, o := range allowedOrigins {
		if got := cfg.ResolveOrigin(o); got != o {
			t.Errorf("ResolveOrigin(%q) = %q, want %q", o, got, o)
		}
	}

	deniedOrigins := []string{
		"",
		"null",
		"https://evil.example",
		"https://example.com",          // apex does not match *.example.com
		"http://app.example.com",       // wrong scheme for https://*.example.com
		"http://sub.multi.test",        // scheme-less *.multi.test defaults to https:// when AllowCredentials=true
		"https://app.example.com:8443", // unexpected port
		"https://evil-example.com",     // label boundary bypass attempt
		"https://example.com.evil.com", // suffix spoof
		"https://sizzy.co.evil.com",    // prefix spoof
		"http://localhost:0",           // invalid port
		"http://localhost:99999",       // invalid port
		"https://localhost:3000",       // https localhost not matched by http local rule
		"app://evil/path",              // path rejected by regex
	}
	for _, o := range deniedOrigins {
		if got := cfg.ResolveOrigin(o); got != "" {
			t.Errorf("ResolveOrigin(%q) = %q, want empty (denied)", o, got)
		}
	}

	var nextCalled atomic.Bool
	h := ssrfproxy.CORSMiddleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled.Store(true)
		w.Header().Set("Vary", "Accept-Encoding")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	// 1. Preflight OPTIONS (with Access-Control-Request-Method) must NOT call next
	optReq := httptest.NewRequest(http.MethodOptions, "/api", nil)
	optReq.Header.Set("Origin", "https://app.example.com")
	optReq.Header.Set("Access-Control-Request-Method", http.MethodPost)
	optRec := httptest.NewRecorder()
	h.ServeHTTP(optRec, optReq)
	if nextCalled.Load() {
		t.Fatal("OPTIONS preflight must not invoke next handler")
	}
	if optRec.Code != http.StatusNoContent ||
		optRec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" ||
		optRec.Header().Get("Access-Control-Allow-Credentials") != "true" ||
		optRec.Header().Get("Access-Control-Max-Age") != "3600" {
		t.Fatalf("unexpected OPTIONS headers: code=%d hdr=%+v", optRec.Code, optRec.Header())
	}

	// 1b. Non-preflight OPTIONS (without Access-Control-Request-Method) passes through to next handler
	plainOptReq := httptest.NewRequest(http.MethodOptions, "/api", nil)
	plainOptReq.Header.Set("Origin", "https://app.example.com")
	plainOptRec := httptest.NewRecorder()
	h.ServeHTTP(plainOptRec, plainOptReq)
	if !nextCalled.Load() {
		t.Fatal("non-preflight OPTIONS without Access-Control-Request-Method must invoke next handler")
	}
	if plainOptRec.Code != http.StatusOK || plainOptRec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("unexpected non-preflight OPTIONS response: code=%d hdr=%+v", plainOptRec.Code, plainOptRec.Header())
	}

	// 2. Evil origin strips upstream ACAO/ACAC and leaves Vary: Accept-Encoding, Origin
	evilReq := httptest.NewRequest(http.MethodGet, "/api", nil)
	evilReq.Header.Set("Origin", "https://evil.example")
	evilRec := httptest.NewRecorder()
	h.ServeHTTP(evilRec, evilReq)
	if evilRec.Header().Get("Access-Control-Allow-Origin") != "" || evilRec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("evil origin leaked CORS headers: %+v", evilRec.Header())
	}
	vary := evilRec.Header().Get("Vary")
	if !strings.Contains(vary, "Accept-Encoding") || !strings.Contains(vary, "Origin") {
		t.Fatalf("Vary merge failed: %q", vary)
	}

	// 3. Allowed origin gets echoed ACAO + ACAC + ExposeHeaders
	goodReq := httptest.NewRequest(http.MethodGet, "/api", nil)
	goodReq.Header.Set("Origin", "https://sizzy.co")
	goodRec := httptest.NewRecorder()
	h.ServeHTTP(goodRec, goodReq)
	if goodRec.Header().Get("Access-Control-Allow-Origin") != "https://sizzy.co" ||
		goodRec.Header().Get("Access-Control-Allow-Credentials") != "true" ||
		goodRec.Header().Get("Access-Control-Expose-Headers") != "X-Request-ID" {
		t.Fatalf("good origin missing headers: %+v", goodRec.Header())
	}

	// 4. Wildcard/null origin NEVER emits Access-Control-Allow-Credentials: true
	wildH := ssrfproxy.CORSMiddleware(ssrfproxy.CORSConfig{
		AllowedOrigins:        []string{"*"},
		AllowNullOrigin:       true,
		AllowNoOriginWildcard: true,
		AllowCredentials:      false,
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, orig := range []string{"", "null", "https://any.example"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if orig != "" {
			req.Header.Set("Origin", orig)
		}
		rec := httptest.NewRecorder()
		wildH.ServeHTTP(rec, req)
		if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
			t.Errorf("origin=%q expected '*', got %q", orig, rec.Header().Get("Access-Control-Allow-Origin"))
		}
		if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("origin=%q must NEVER send credentials with '*'", orig)
		}
	}

	// Credentials + wildcard config must refuse to emit "*" + credentials together
	unsafeCredCfg := ssrfproxy.CORSConfig{
		AllowedOrigins:        []string{"*"},
		AllowNullOrigin:       true,
		AllowNoOriginWildcard: true,
		AllowCredentials:      true,
	}
	if unsafeCredCfg.ResolveOrigin("https://any.example") != "" || unsafeCredCfg.ResolveOrigin("null") != "" || unsafeCredCfg.ResolveOrigin("") != "" {
		t.Fatal("AllowCredentials=true must never resolve wildcard or null origins")
	}
}

func TestAuthAndPrivacyHelpers(t *testing.T) {
	t.Parallel()

	if !ssrfproxy.ConstantTimeTokenEqual("secret-123", "secret-123") {
		t.Fatal("expected equal tokens to match")
	}
	if ssrfproxy.ConstantTimeTokenEqual("secret-123", "secret-124") ||
		ssrfproxy.ConstantTimeTokenEqual("", "") ||
		ssrfproxy.ConstantTimeTokenEqual("short", "much-longer") {
		t.Fatal("mismatched or empty tokens must fail")
	}

	req := httptest.NewRequest(http.MethodPost, "/refresh?a=1;token=smuggled", nil)
	req.Header.Set("Authorization", "bearer my-token-xyz")
	if tok, ok := ssrfproxy.ExtractBearerToken(req); !ok || tok != "my-token-xyz" {
		t.Fatalf("ExtractBearerToken = (%q, %v)", tok, ok)
	}
	if !ssrfproxy.HasQueryParam(req, "token") {
		t.Fatal("HasQueryParam must catch semicolon-smuggled token parameter")
	}
	if ssrfproxy.HasQueryParam(req, "missing") {
		t.Fatal("HasQueryParam unexpectedly matched missing param")
	}

	if got := ssrfproxy.RedactURL("https://user:pass@api.example.com/v1/items?secret=123#frag"); got != "https://api.example.com/v1/items" {
		t.Fatalf("RedactURL = %q", got)
	}
	if got := ssrfproxy.RedactURL("file:///etc/passwd"); got != "[redacted-url]" {
		t.Fatalf("RedactURL(file) = %q", got)
	}
}

func TestConcurrentRaceSafety(t *testing.T) {
	t.Parallel()

	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Request:    r,
			Header: http.Header{
				"Content-Type":                []string{"text/html"},
				"Set-Cookie":                  []string{"s=1"},
				"Access-Control-Allow-Origin": []string{"*"},
			},
			Body: io.NopCloser(strings.NewReader(`<meta http-equiv="refresh" content="0; url=http://127.0.0.1/">ok`)),
		}, nil
	})

	p := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
		Transport:        rt,
		MaxResponseBytes: 4096,
		MetaRefresh:      ssrfproxy.MetaRefreshStrip,
		CORS: &ssrfproxy.CORSConfig{
			AllowedOrigins: []string{"https://app.example.com", "https://*.trusted.example"},
		},
	})

	var wg sync.WaitGroup
	for i := 0; i < 48; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			switch idx % 4 {
			case 0:
				req := httptest.NewRequest(http.MethodGet, "/proxy?url=https://public.example/page", nil)
				req.Header.Set("Origin", "https://app.example.com")
				rec := httptest.NewRecorder()
				p.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
					t.Errorf("allowed proxy req failed: %d %+v", rec.Code, rec.Header())
				}
				if strings.Contains(rec.Body.String(), "127.0.0.1") {
					t.Errorf("meta-refresh not stripped: %s", rec.Body.String())
				}
			case 1:
				req := httptest.NewRequest(http.MethodGet, "/proxy?url=https://169.254.169.254/latest/meta-data/", nil)
				req.Header.Set("Origin", "https://evil.example")
				rec := httptest.NewRecorder()
				p.ServeHTTP(rec, req)
				if rec.Code != http.StatusBadGateway || rec.Header().Get("Access-Control-Allow-Origin") != "" {
					t.Errorf("blocked IMDS req failed: %d %+v", rec.Code, rec.Header())
				}
			case 2:
				req := httptest.NewRequest(http.MethodOptions, "/proxy", nil)
				req.Header.Set("Origin", "https://sub.trusted.example")
				req.Header.Set("Access-Control-Request-Method", http.MethodGet)
				rec := httptest.NewRecorder()
				p.ServeHTTP(rec, req)
				if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://sub.trusted.example" {
					t.Errorf("OPTIONS preflight failed: %d %+v", rec.Code, rec.Header())
				}
			case 3:
				_ = ssrfproxy.IsBlockedIP(netip.MustParseAddr("::ffff:127.0.0.1"))
				_ = ssrfproxy.IsBlockedIP(netip.MustParseAddr("1.1.1.1"))
			}
		}(i)
	}
	wg.Wait()
}

func TestCORSFlushWritesHeadersAndSchemelessWildcardPolicy(t *testing.T) {
	t.Parallel()

	// 1. Without AllowCredentials, scheme-less wildcard still permits http:// and https://.
	noCredCfg := ssrfproxy.CORSConfig{
		AllowedOrigins:   []string{"*.multi.test"},
		AllowCredentials: false,
	}
	if noCredCfg.ResolveOrigin("http://sub.multi.test") != "http://sub.multi.test" ||
		noCredCfg.ResolveOrigin("https://sub.multi.test") != "https://sub.multi.test" {
		t.Fatal("scheme-less wildcard without credentials should allow both http and https")
	}

	// 2. With AllowCredentials, scheme-less wildcard defaults to https:// only.
	credCfg := ssrfproxy.CORSConfig{
		AllowedOrigins:   []string{"*.multi.test"},
		AllowCredentials: true,
	}
	if credCfg.ResolveOrigin("http://sub.multi.test") != "" {
		t.Fatal("scheme-less wildcard with AllowCredentials=true must reject http://")
	}
	if credCfg.ResolveOrigin("https://sub.multi.test") != "https://sub.multi.test" {
		t.Fatal("scheme-less wildcard with AllowCredentials=true must allow https://")
	}

	// 3. Flush() before WriteHeader/Write triggers WriteHeader(200) so CORS headers are applied and upstream ones stripped before flushing.
	var flushedWithHeaders bool
	h := ssrfproxy.CORSMiddleware(credCfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "https://evil.upstream")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		flushedWithHeaders = w.Header().Get("Access-Control-Allow-Origin") == "https://sub.multi.test"
	}))
	req := httptest.NewRequest(http.MethodGet, "/stream", nil)
	req.Header.Set("Origin", "https://sub.multi.test")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !rec.Flushed || rec.Code != http.StatusOK || !flushedWithHeaders {
		t.Fatalf("Flush did not apply CORS headers before flushing: flushed=%v code=%d hdr=%+v", rec.Flushed, rec.Code, rec.Header())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://sub.multi.test" ||
		rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("unexpected flushed CORS headers: %+v", rec.Header())
	}
}
