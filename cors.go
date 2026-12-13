package ssrfproxy

import (
	"bufio"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	// DefaultCORSAllowMethods is the default Access-Control-Allow-Methods value.
	DefaultCORSAllowMethods = "GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD"
	// DefaultCORSAllowHeaders is the default Access-Control-Allow-Headers value.
	DefaultCORSAllowHeaders = "Content-Type, Authorization, X-Requested-With"
)

var localDevOriginPattern = regexp.MustCompile(`^http://(localhost|127\.0\.0\.1)(:(\d{1,5}))?$`)

// CORSConfig configures origin-allowlist CORS enforcement.
type CORSConfig struct {
	// AllowedOrigins lists exact origins ("https://example.com") or wildcard
	// subdomain patterns ("https://*.example.com" or "*.example.com").
	AllowedOrigins []string

	// AllowedOriginPatterns matches origins against compiled regular expressions.
	AllowedOriginPatterns []*regexp.Regexp

	// AllowOriginFunc optionally evaluates origins dynamically.
	AllowOriginFunc func(origin string) bool

	// AllowLocalhost permits http://localhost[:port] and http://127.0.0.1[:port]
	// (with valid port 1..65535).
	AllowLocalhost bool

	// AllowNullOrigin permits Origin: null (e.g. packaged file:// desktop renderers).
	// When true and Origin is "null", Access-Control-Allow-Origin is "*" (never paired with credentials).
	AllowNullOrigin bool

	// AllowNoOriginWildcard emits Access-Control-Allow-Origin: * when no Origin header
	// is present (e.g. non-browser clients). Ignored if AllowCredentials is true.
	AllowNoOriginWildcard bool

	// AllowCredentials emits Access-Control-Allow-Credentials: true ONLY when an
	// explicit non-wildcard, non-null origin matches.
	AllowCredentials bool

	// AllowMethods overrides Access-Control-Allow-Methods on preflight responses.
	AllowMethods []string

	// AllowHeaders overrides Access-Control-Allow-Headers on preflight responses.
	AllowHeaders []string

	// ExposeHeaders sets Access-Control-Expose-Headers on non-preflight responses.
	ExposeHeaders []string

	// MaxAgeSeconds sets Access-Control-Max-Age on preflight responses when > 0.
	MaxAgeSeconds int
}

// ResolveOrigin evaluates origin against CORSConfig and returns the exact
// Access-Control-Allow-Origin header value to emit, or "" if denied.
func (c CORSConfig) ResolveOrigin(origin string) string {
	if origin == "" {
		if c.AllowNoOriginWildcard && !c.AllowCredentials {
			return "*"
		}
		return ""
	}
	if origin == "null" {
		if c.AllowNullOrigin && !c.AllowCredentials {
			return "*"
		}
		return ""
	}

	for _, rawPat := range c.AllowedOrigins {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			continue
		}
		if pat == "*" {
			if !c.AllowCredentials {
				return "*"
			}
			continue
		}
		if matchOriginPattern(origin, pat, c.AllowCredentials) {
			return origin
		}
	}

	for _, re := range c.AllowedOriginPatterns {
		if re != nil && re.MatchString(origin) {
			return origin
		}
	}

	if c.AllowOriginFunc != nil && c.AllowOriginFunc(origin) {
		return origin
	}

	if c.AllowLocalhost && isLocalhostOrigin(origin) {
		return origin
	}

	return ""
}

func isLocalhostOrigin(origin string) bool {
	m := localDevOriginPattern.FindStringSubmatch(origin)
	if m == nil {
		return false
	}
	if m[3] != "" {
		port, err := strconv.Atoi(m[3])
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}

func matchOriginPattern(origin, pattern string, allowCredentials bool) bool {
	if origin == pattern {
		return true
	}

	// Wildcard subdomain support: "https://*.example.com" (with optional port) or "*.example.com".
	// When AllowCredentials is enabled, scheme-less wildcard patterns default to "https"
	// so credentialed responses are never exposed over plaintext http://.
	if !strings.Contains(pattern, "*.") {
		return false
	}

	ou, err := url.Parse(origin)
	if err != nil || ou.Host == "" || ou.User != nil || (ou.Path != "" && ou.Path != "/") || ou.RawQuery != "" || ou.Fragment != "" {
		return false
	}
	origScheme := strings.ToLower(ou.Scheme)
	if origScheme != "http" && origScheme != "https" {
		return false
	}
	origHost := strings.ToLower(ou.Hostname())
	origPort := ou.Port()

	patScheme := ""
	patHostPort := pattern
	if idx := strings.Index(pattern, "://"); idx >= 0 {
		patScheme = strings.ToLower(pattern[:idx])
		patHostPort = pattern[idx+3:]
	} else if allowCredentials {
		patScheme = "https"
	}
	if patScheme != "" && patScheme != origScheme {
		return false
	}

	// Split optional port from pattern (e.g. "*.example.com:8443").
	patHost := strings.ToLower(patHostPort)
	patPort := ""
	if colon := strings.LastIndexByte(patHost, ':'); colon >= 0 {
		patPort = patHost[colon+1:]
		patHost = patHost[:colon]
	}
	if patPort != "" && patPort != origPort {
		return false
	}
	if patPort == "" && origPort != "" && patScheme != "" {
		// Explicit scheme pattern without port requires default port (no explicit port).
		return false
	}

	if !strings.HasPrefix(patHost, "*.") {
		return false
	}
	suffix := patHost[1:] // ".example.com"
	return strings.HasSuffix(origHost, suffix) && len(origHost) > len(suffix)
}

func (c CORSConfig) allowMethodsValue() string {
	if len(c.AllowMethods) == 0 {
		return DefaultCORSAllowMethods
	}
	return strings.Join(c.AllowMethods, ", ")
}

func (c CORSConfig) allowHeadersValue() string {
	if len(c.AllowHeaders) == 0 {
		return DefaultCORSAllowHeaders
	}
	return strings.Join(c.AllowHeaders, ", ")
}

// StripUpstreamCORSHeaders deletes all Access-Control-* headers so proxy CORS
// configuration is always authoritative.
func StripUpstreamCORSHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			h.Del(k)
		}
	}
}

// AppendVary adds tokens to the Vary header while preserving existing entries
// and avoiding case-insensitive duplicates.
func AppendVary(h http.Header, tokens ...string) {
	seen := make(map[string]struct{})
	var existing []string
	for _, raw := range h.Values("Vary") {
		for _, part := range strings.Split(raw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			lower := strings.ToLower(trimmed)
			if _, ok := seen[lower]; !ok {
				seen[lower] = struct{}{}
				existing = append(existing, trimmed)
			}
		}
	}
	for _, tok := range tokens {
		trimmed := strings.TrimSpace(tok)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if _, ok := seen[lower]; !ok {
			seen[lower] = struct{}{}
			existing = append(existing, trimmed)
		}
	}
	if len(existing) > 0 {
		h.Set("Vary", strings.Join(existing, ", "))
	}
}

// CORSMiddleware enforces CORSConfig on wrapped handlers, strips any upstream
// Access-Control-* headers, merges Vary: Origin, handles OPTIONS preflight with
// 204 No Content, and never pairs Access-Control-Allow-Credentials with "*" or "null".
func CORSMiddleware(cfg CORSConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			allowed := cfg.ResolveOrigin(origin)

			if r.Method == http.MethodOptions && strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")) != "" {
				hdr := w.Header()
				StripUpstreamCORSHeaders(hdr)
				if allowed != "" {
					hdr.Set("Access-Control-Allow-Origin", allowed)
					hdr.Set("Access-Control-Allow-Methods", cfg.allowMethodsValue())
					hdr.Set("Access-Control-Allow-Headers", cfg.allowHeadersValue())
					if cfg.AllowCredentials && allowed != "*" && allowed != "null" {
						hdr.Set("Access-Control-Allow-Credentials", "true")
					}
					if cfg.MaxAgeSeconds > 0 {
						hdr.Set("Access-Control-Max-Age", strconv.Itoa(cfg.MaxAgeSeconds))
					}
				}
				AppendVary(hdr, "Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers")
				w.WriteHeader(http.StatusNoContent)
				return
			}

			cw := &corsResponseWriter{
				ResponseWriter: w,
				cfg:            cfg,
				allowed:        allowed,
			}
			next.ServeHTTP(cw, r)
			if !cw.wroteHeader {
				cw.applyCORSHeaders()
			}
		})
	}
}

type corsResponseWriter struct {
	http.ResponseWriter
	cfg         CORSConfig
	allowed     string
	wroteHeader bool
}

func (rw *corsResponseWriter) applyCORSHeaders() {
	hdr := rw.Header()
	StripUpstreamCORSHeaders(hdr)
	if rw.allowed != "" {
		hdr.Set("Access-Control-Allow-Origin", rw.allowed)
		if rw.cfg.AllowCredentials && rw.allowed != "*" && rw.allowed != "null" {
			hdr.Set("Access-Control-Allow-Credentials", "true")
		}
		if len(rw.cfg.ExposeHeaders) > 0 {
			hdr.Set("Access-Control-Expose-Headers", strings.Join(rw.cfg.ExposeHeaders, ", "))
		}
	}
	AppendVary(hdr, "Origin")
}

func (rw *corsResponseWriter) WriteHeader(statusCode int) {
	if rw.wroteHeader {
		return
	}
	if statusCode >= 100 && statusCode < 200 && statusCode != http.StatusSwitchingProtocols {
		rw.ResponseWriter.WriteHeader(statusCode)
		return
	}
	rw.wroteHeader = true
	rw.applyCORSHeaders()
	rw.ResponseWriter.WriteHeader(statusCode)
}

func (rw *corsResponseWriter) Write(p []byte) (int, error) {
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	return rw.ResponseWriter.Write(p)
}

func (rw *corsResponseWriter) FlushError() error {
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(rw.ResponseWriter).Flush()
}

func (rw *corsResponseWriter) Flush() {
	_ = rw.FlushError()
}

func (rw *corsResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := rw.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (rw *corsResponseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}
