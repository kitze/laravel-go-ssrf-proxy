# laravel-go-ssrf-proxy

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-ssrf-proxy.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-ssrf-proxy)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Dependencies](https://img.shields.io/badge/Dependencies-0%20(stdlib%20only)-brightgreen)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency, stdlib-only SSRF-hardened HTTP dialer, transport, reverse proxy, redirect validator, `<meta http-equiv="refresh">` sanitizer, and origin-allowlist CORS middleware for Go and Laravel for Go applications.

## Installation

```bash
go get github.com/kitze/laravel-go-ssrf-proxy
```

## Key Features

- **Zero external dependencies**: 100% Go standard library (`go.mod` has no `require` directives).
- **DNS-rebinding-proof Dialer & Transport**: `SafeDialContext` resolves each hostname once via a configurable `Resolver`, verifies every returned IP against the full SSRF matrix, and dials the validated IP literal directly (plus a socket-level `net.Dialer.Control` guard in `NewSafeDialer`).
- **Comprehensive IPv4 / IPv6 SSRF blocking**: Blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), link-local & cloud metadata (`169.254/16`, `169.254.169.254`, `fe80::/10`, `fd00:ec2::254`), ULA (`fc00::/7`), unspecified, multicast, documentation/benchmark/reserved ranges, **IPv4-mapped IPv6** (`::ffff:127.0.0.1`), **IPv4-compatible IPv6** (`::/96`), **IPv4-translated** (`::ffff:0:0:0/96`), **6to4** (`2002::/16`), **Teredo** (`2001::/32`), and **NAT64** (`64:ff9b::/96`).
- **Redirect hop re-validation**: `NewCheckRedirect` re-validates scheme, credentials, host/port allow & deny lists, and IP literals on every hop, blocks HTTPS → HTTP downgrades, enforces `MaxRedirects`, and strips sensitive headers (`Authorization`, `Cookie`, CSRF tokens) on cross-origin redirects.
- **Hardened HTTP reverse proxy**: Dynamic (`NewProxy`), prefix (`NewPrefixProxy`), and subpath (`NewSubPathProxy`) handlers with hop-by-hop and sensitive header scrubbing (`Authorization`, `Cookie`, `Set-Cookie`, `X-Forwarded-*`, optional iframe/CSP header stripping), request & decompressed response byte caps (gzip bomb defense), configurable timeouts, and `<meta http-equiv="refresh">` stripping or rewriting.
- **Origin-allowlist CORS middleware**: Exact origins, wildcard subdomains (`https://*.example.com`), regex patterns, custom predicates, `Vary: Origin` merging, upstream `Access-Control-*` stripping, `OPTIONS` preflight (`204`), and safe credential enforcement (never paired with `*` or `null`).

## Quick Start

### SSRF-Safe Outbound HTTP Client

```go
package main

import (
	"fmt"
	"io"

	"github.com/kitze/laravel-go-ssrf-proxy"
)

func main() {
	client := ssrfproxy.NewSafeHTTPClient(ssrfproxy.Policy{
		AllowedHosts: []string{"api.example.com", "*.cdn.example.com"},
		AllowedPorts: []int{443},
		MaxRedirects: 5,
	}, nil)

	resp, err := client.Get("https://api.example.com/status")
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	fmt.Println(resp.StatusCode, len(body))
}
```

### Hardened Reverse Proxy with Byte Caps, Meta-Refresh Sanitization & CORS

```go
package main

import (
	"net/http"
	"net/url"
	"time"

	"github.com/kitze/laravel-go-ssrf-proxy"
)

func main() {
	headers := ssrfproxy.DefaultHeaderScrubConfig()
	headers.StripFramingHeaders = true // strips X-Frame-Options & CSP for preview/iframe proxies

	proxy := ssrfproxy.NewProxy(ssrfproxy.ProxyConfig{
		Policy: ssrfproxy.Policy{
			AllowedHosts: []string{"docs.example.com", "*.example.com"},
		},
		Headers:          &headers,
		MaxResponseBytes: 5 << 20, // 5 MiB cap (including decompressed gzip streams)
		RequestTimeout:   15 * time.Second,
		MetaRefresh:      ssrfproxy.MetaRefreshRewrite,
		MetaRefreshRewriteURL: func(resolved *url.URL) string {
			return "/proxy?url=" + url.QueryEscape(resolved.String())
		},
		CORS: &ssrfproxy.CORSConfig{
			AllowedOrigins: []string{"https://app.example.com", "https://*.example.com"},
			AllowLocalhost: true,
		},
	})

	mux := http.NewServeMux()
	mux.Handle("/proxy", proxy)
	_ = mux
}
```

## API Overview

- **SSRF Policy & Transport**: `Policy`, `Resolver`, `IsBlockedIP`, `IsBlockedHostname`, `NewSafeDialer`, `SafeDialContext`, `NewSafeTransport`, `NewCheckRedirect`, `NewSafeHTTPClient`
- **Reverse Proxy**: `Proxy`, `ProxyConfig`, `HeaderScrubConfig`, `DefaultHeaderScrubConfig`, `ScrubRequestHeaders`, `ScrubResponseHeaders`, `NewProxy`, `NewPrefixProxy`, `NewSubPathProxy`
- **Redirects & HTML Safety**: `ValidateSafeSubpath`, `ValidateSafeQuery`, `BuildRedirectURL`, `NewRedirectHandler`, `ProcessMetaRefreshHTML`, `MetaRefreshMode`
- **CORS Middleware**: `CORSConfig`, `CORSMiddleware`, `StripUpstreamCORSHeaders`, `AppendVary`
- **Auth & Redaction Helpers**: `ConstantTimeTokenEqual`, `ExtractBearerToken`, `HasQueryParam`, `RedactURL`

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
