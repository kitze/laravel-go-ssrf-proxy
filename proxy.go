package ssrfproxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxRequestBodyBytes is the default 10 MiB cap on forwarded request bodies.
	DefaultMaxRequestBodyBytes = int64(10 << 20)
	// DefaultMaxHTMLRewriteBytes is the default 2 MiB buffer ceiling for HTML meta-refresh rewriting.
	DefaultMaxHTMLRewriteBytes = int64(2 << 20)
	streamChunkSize            = 32 * 1024
)

var copyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, streamChunkSize)
		return &buf
	},
}

// hopByHopHeaders are RFC 9110 connection-scoped headers that must never cross hops.
var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

var forwardedHeaders = []string{
	"Forwarded",
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Forwarded-Port",
}

var framingHeaders = []string{
	"X-Frame-Options",
	"Content-Security-Policy",
	"Content-Security-Policy-Report-Only",
	"Cross-Origin-Embedder-Policy",
	"Cross-Origin-Opener-Policy",
	"Cross-Origin-Resource-Policy",
}

// HeaderScrubConfig controls request and response header sanitization.
type HeaderScrubConfig struct {
	// StripAuthorization strips the request Authorization header before forwarding.
	StripAuthorization bool
	// StripCookies strips Cookie, X-CSRF-Token, and X-XSRF-Token from forwarded requests.
	StripCookies bool
	// StripForwardedHeaders strips Forwarded and X-Forwarded-* headers from forwarded requests.
	StripForwardedHeaders bool
	// StripSetCookie strips Set-Cookie headers from upstream responses.
	StripSetCookie bool
	// StripFramingHeaders strips X-Frame-Options, Content-Security-Policy*, and Cross-Origin-*
	// headers from upstream responses (useful for iframe / preview proxies).
	StripFramingHeaders bool
	// ForceIdentityEncoding sets `Content-Encoding: identity` on responses to prevent
	// downstream reverse proxies from re-compressing already-processed or binary payloads.
	ForceIdentityEncoding bool
	// ExtraStripRequestHeaders removes additional request headers (case-insensitive).
	ExtraStripRequestHeaders []string
	// ExtraStripResponseHeaders removes additional response headers (case-insensitive).
	ExtraStripResponseHeaders []string
}

// DefaultHeaderScrubConfig returns hardened defaults that strip hop-by-hop headers,
// Authorization, Cookie/CSRF headers, X-Forwarded-*, Set-Cookie, and upstream CORS headers.
func DefaultHeaderScrubConfig() HeaderScrubConfig {
	return HeaderScrubConfig{
		StripAuthorization:    true,
		StripCookies:          true,
		StripForwardedHeaders: true,
		StripSetCookie:        true,
		StripFramingHeaders:   false,
		ForceIdentityEncoding: true,
	}
}

// ScrubRequestHeaders clones src while stripping hop-by-hop headers, Host,
// Content-Length, Accept-Encoding, and configured sensitive headers.
func ScrubRequestHeaders(src http.Header, cfg HeaderScrubConfig) http.Header {
	out := make(http.Header, len(src))
	for k, vals := range src {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		for _, v := range vals {
			out.Add(ck, v)
		}
	}

	stripHopByHop(out)

	out.Del("Host")
	out.Del("Content-Length")
	out.Del("Accept-Encoding")

	if cfg.StripForwardedHeaders {
		for _, h := range forwardedHeaders {
			out.Del(h)
		}
	}
	if cfg.StripCookies {
		out.Del("Cookie")
		out.Del("X-CSRF-Token")
		out.Del("X-XSRF-Token")
	}
	if cfg.StripAuthorization {
		out.Del("Authorization")
	}
	for _, h := range cfg.ExtraStripRequestHeaders {
		if t := strings.TrimSpace(h); t != "" {
			out.Del(t)
		}
	}
	return out
}

// ScrubResponseHeaders sanitizes upstream response headers:
//   - Drops Content-Length when upstream was compressed/decompressed (keeping exact
//     Content-Length for unencoded binary streams).
//   - Strips hop-by-hop headers, Transfer-Encoding, Content-Encoding, and upstream Access-Control-*.
//   - Strips Set-Cookie and iframe/CSP headers when enabled in cfg.
func ScrubResponseHeaders(src http.Header, uncompressed bool, cfg HeaderScrubConfig) http.Header {
	out := make(http.Header, len(src)+1)
	for k, vals := range src {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		for _, v := range vals {
			out.Add(ck, v)
		}
	}

	upstreamEncoding := strings.ToLower(strings.TrimSpace(out.Get("Content-Encoding")))
	if uncompressed || (upstreamEncoding != "" && upstreamEncoding != "identity") {
		out.Del("Content-Length")
	}

	stripHopByHop(out)

	out.Del("Content-Encoding")
	out.Del("Transfer-Encoding")
	StripUpstreamCORSHeaders(out)

	if cfg.StripSetCookie {
		out.Del("Set-Cookie")
	}
	if cfg.StripFramingHeaders {
		for _, h := range framingHeaders {
			out.Del(h)
		}
	}
	for _, h := range cfg.ExtraStripResponseHeaders {
		if t := strings.TrimSpace(h); t != "" {
			out.Del(t)
		}
	}
	if cfg.ForceIdentityEncoding {
		out.Set("Content-Encoding", "identity")
	}
	return out
}

func stripHopByHop(h http.Header) {
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if f := strings.TrimSpace(field); f != "" {
				h.Del(f)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

// ProxyConfig configures a hardened SSRF-safe reverse proxy handler.
type ProxyConfig struct {
	// Policy governs SSRF URL/IP/DNS/redirect validation.
	Policy Policy

	// Transport optionally overrides the upstream RoundTripper while keeping
	// hardened CheckRedirect from Policy.
	Transport http.RoundTripper

	// HTTPClient optionally overrides the entire *http.Client (caller assumes
	// responsibility for CheckRedirect/Transport if set).
	HTTPClient *http.Client

	// Headers configures request/response header scrubbing. When nil, DefaultHeaderScrubConfig is used.
	Headers *HeaderScrubConfig

	// MaxRequestBodyBytes caps incoming request body size (default DefaultMaxRequestBodyBytes = 10 MiB).
	// Set < 0 to disable request body capping.
	MaxRequestBodyBytes int64

	// MaxResponseBytes caps upstream response body bytes (0 = unlimited).
	// Enforced both via Content-Length pre-check and on the decompressed stream
	// (defending against oversized responses and gzip bombs).
	MaxResponseBytes int64

	// RequestTimeout optionally enforces an overall per-request deadline via context.WithTimeout.
	RequestTimeout time.Duration

	// TargetExtractor extracts the raw target URL for dynamic proxy requests.
	// Defaults to reading the "url" query parameter (?url=https://...).
	TargetExtractor func(r *http.Request) (string, error)

	// MetaRefresh controls <meta http-equiv="refresh"> sanitization/rewriting on HTML responses.
	MetaRefresh MetaRefreshMode

	// MetaRefreshRewriteURL rewrites allowed refresh target URLs when MetaRefresh is MetaRefreshRewrite.
	MetaRefreshRewriteURL func(resolved *url.URL) string

	// MaxHTMLRewriteBytes caps buffered HTML size when MetaRefresh sanitization is active
	// (defaults to DefaultMaxHTMLRewriteBytes = 2 MiB).
	MaxHTMLRewriteBytes int64

	// CORS optionally wraps the proxy handler in CORSMiddleware.
	CORS *CORSConfig

	// ErrorHandler optionally customizes error responses written to clients.
	ErrorHandler func(w http.ResponseWriter, r *http.Request, status int, err error)

	// OnError is invoked when an upstream or mid-stream cap error occurs.
	OnError func(r *http.Request, err error)
}

// Proxy is a hardened SSRF-safe HTTP reverse proxy implementing http.Handler.
type Proxy struct {
	cfg        ProxyConfig
	headers    HeaderScrubConfig
	httpClient *http.Client
	targetFn   func(r *http.Request) (string, error)
	handler    http.Handler
}

// DefaultTargetExtractor reads the target URL from the "url" query parameter.
func DefaultTargetExtractor(r *http.Request) (string, error) {
	if r == nil || r.URL == nil {
		return "", ErrInvalidPath
	}
	raw := strings.TrimSpace(r.URL.Query().Get("url"))
	if raw == "" {
		return "", ErrInvalidPath
	}
	return raw, nil
}

// NewProxy creates a dynamic-target SSRF-safe reverse proxy that extracts the target
// URL on each request (via cfg.TargetExtractor or `?url=`), validates it against
// cfg.Policy, scrubs headers, enforces byte caps and timeouts, and streams safely.
func NewProxy(cfg ProxyConfig) *Proxy {
	targetFn := cfg.TargetExtractor
	if targetFn == nil {
		targetFn = DefaultTargetExtractor
	}
	return newProxyWithTarget(cfg, targetFn)
}

// NewPrefixProxy creates a fixed-upstream prefix reverse proxy mapping `<routePrefix>/*`
// to `<upstreamBaseURL>/*` while blocking path traversal and escaping base paths.
func NewPrefixProxy(routePrefix, upstreamBaseURL string, cfg ProxyConfig) (*Proxy, error) {
	parsedBase, err := cfg.Policy.ValidateRawURL(upstreamBaseURL)
	if err != nil {
		return nil, err
	}
	targetFn := func(r *http.Request) (string, error) {
		return buildPrefixProxyURL(parsedBase, routePrefix, r.URL.Path, r.URL.RawPath, r.URL.RawQuery)
	}
	return newProxyWithTarget(cfg, targetFn), nil
}

// NewSubPathProxy creates a fixed-upstream reverse proxy mapping requests to
// `<upstreamBaseURL><targetSubPath>`, deduplicating targetSubPath if already present.
func NewSubPathProxy(upstreamBaseURL, targetSubPath string, cfg ProxyConfig) (*Proxy, error) {
	parsed, err := cfg.Policy.ValidateRawURL(upstreamBaseURL)
	if err != nil {
		return nil, err
	}
	cleanURL := strings.TrimRight(parsed.String(), "/")
	baseURL := strings.TrimSuffix(cleanURL, targetSubPath)
	fullTarget := baseURL + targetSubPath

	targetFn := func(r *http.Request) (string, error) {
		if err := ValidateSafeQuery(r.URL.RawQuery); err != nil {
			return "", err
		}
		if r.URL.RawQuery != "" {
			return fullTarget + "?" + r.URL.RawQuery, nil
		}
		return fullTarget, nil
	}
	return newProxyWithTarget(cfg, targetFn), nil
}

func newProxyWithTarget(cfg ProxyConfig, targetFn func(*http.Request) (string, error)) *Proxy {
	headers := DefaultHeaderScrubConfig()
	if cfg.Headers != nil {
		headers = *cfg.Headers
	}
	if cfg.MaxRequestBodyBytes == 0 {
		cfg.MaxRequestBodyBytes = DefaultMaxRequestBodyBytes
	}
	if cfg.MaxHTMLRewriteBytes <= 0 {
		cfg.MaxHTMLRewriteBytes = DefaultMaxHTMLRewriteBytes
	}

	client := cfg.HTTPClient
	if client == nil {
		client = NewSafeHTTPClient(cfg.Policy, cfg.Transport)
	}

	p := &Proxy{
		cfg:        cfg,
		headers:    headers,
		httpClient: client,
		targetFn:   targetFn,
	}

	var h http.Handler = http.HandlerFunc(p.serveProxy)
	if cfg.CORS != nil {
		h = CORSMiddleware(*cfg.CORS)(h)
	}
	p.handler = h
	return p
}

// ServeHTTP satisfies http.Handler.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.handler.ServeHTTP(w, r)
}

// WithCORS returns an http.Handler wrapping p in CORSMiddleware(cfg).
func (p *Proxy) WithCORS(cfg CORSConfig) http.Handler {
	return CORSMiddleware(cfg)(p)
}

// Client returns the underlying SSRF-hardened *http.Client.
func (p *Proxy) Client() *http.Client {
	return p.httpClient
}

func buildPrefixProxyURL(base *url.URL, routePrefix, reqPath, rawPath, rawQuery string) (string, error) {
	if err := ValidateSafeQuery(rawQuery); err != nil {
		return "", err
	}
	subpath, ok := matchPrefix(reqPath, routePrefix)
	if !ok {
		return "", ErrInvalidPath
	}
	if err := ValidateSafeSubpath(subpath); err != nil {
		return "", err
	}
	if rawPath != "" {
		if rawSub, rawOK := matchPrefix(rawPath, routePrefix); rawOK {
			if err := ValidateSafeSubpath(rawSub); err != nil {
				return "", ErrInvalidPath
			}
		}
	}

	targetPath := subpath
	if targetPath == "" {
		targetPath = "/"
	}

	u := *base
	u.Path = strings.TrimRight(base.Path, "/") + targetPath
	u.RawPath = ""
	u.RawQuery = rawQuery
	u.Fragment = ""
	u.RawFragment = ""

	if !strings.EqualFold(u.Scheme, base.Scheme) ||
		!strings.EqualFold(u.Host, base.Host) ||
		u.User != nil {
		return "", ErrInvalidPath
	}
	cleanBase := path.Clean("/" + strings.Trim(base.Path, "/"))
	cleanTarget := path.Clean("/" + strings.TrimPrefix(u.Path, "/"))
	if cleanBase != "/" && cleanTarget != cleanBase && !strings.HasPrefix(cleanTarget, cleanBase+"/") {
		return "", ErrInvalidPath
	}
	return u.String(), nil
}

func (p *Proxy) serveProxy(w http.ResponseWriter, r *http.Request) {
	rawTarget, err := p.targetFn(r)
	if err != nil {
		p.writeError(w, r, http.StatusBadRequest, err, "Invalid target URL")
		return
	}

	parsedTarget, err := p.cfg.Policy.ValidateRawURL(rawTarget)
	if err != nil {
		p.writeError(w, r, http.StatusBadGateway, err, "Upstream blocked")
		return
	}

	ctx := r.Context()
	var cancel context.CancelFunc
	if p.cfg.RequestTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, p.cfg.RequestTimeout)
		defer cancel()
	}

	var body io.Reader
	var contentLength int64
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Body != nil && r.Body != http.NoBody {
		if p.cfg.MaxRequestBodyBytes > 0 {
			if r.ContentLength > p.cfg.MaxRequestBodyBytes {
				p.writeError(w, r, http.StatusRequestEntityTooLarge, &http.MaxBytesError{Limit: p.cfg.MaxRequestBodyBytes}, "Request body too large")
				return
			}
			if r.ContentLength != 0 {
				body = http.MaxBytesReader(w, r.Body, p.cfg.MaxRequestBodyBytes)
				contentLength = r.ContentLength
			}
		} else if r.ContentLength != 0 {
			body = r.Body
			contentLength = r.ContentLength
		}
	}

	upReq, err := http.NewRequestWithContext(ctx, r.Method, parsedTarget.String(), body)
	if err != nil {
		p.writeError(w, r, http.StatusBadRequest, err, "Invalid upstream request")
		return
	}
	if body != nil && contentLength > 0 {
		upReq.ContentLength = contentLength
	}
	upReq.Header = ScrubRequestHeaders(r.Header, p.headers)

	resp, err := p.httpClient.Do(upReq)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			p.writeError(w, r, http.StatusRequestEntityTooLarge, err, "Request body too large")
			return
		}
		if errors.Is(err, ErrUpstreamBlocked) || errors.Is(err, ErrTooManyRedirects) {
			p.writeError(w, r, http.StatusBadGateway, err, "Upstream blocked")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			p.writeError(w, r, http.StatusGatewayTimeout, err, "Upstream timeout")
			return
		}
		p.writeError(w, r, http.StatusBadGateway, err, "Upstream request failed")
		return
	}
	defer resp.Body.Close()

	upstreamEncoding := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	isEncoded := upstreamEncoding != "" && upstreamEncoding != "identity"

	// Fast-fail on known oversized unencoded responses before writing any headers.
	if p.cfg.MaxResponseBytes > 0 && !resp.Uncompressed && !isEncoded && resp.ContentLength > p.cfg.MaxResponseBytes {
		p.writeError(w, r, http.StatusBadGateway, ErrResponseTooLarge, "Upstream response too large")
		return
	}

	respHeaders := ScrubResponseHeaders(resp.Header, resp.Uncompressed, p.headers)

	if r.Method == http.MethodHead ||
		resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusResetContent ||
		resp.StatusCode == http.StatusNotModified {
		copyHeaders(w.Header(), respHeaders)
		w.WriteHeader(resp.StatusCode)
		return
	}

	var reader io.Reader = resp.Body
	if !resp.Uncompressed && upstreamEncoding == "gzip" {
		br := bufio.NewReader(resp.Body)
		if magic, peekErr := br.Peek(2); peekErr == nil && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
			if gr, gzErr := gzip.NewReader(br); gzErr == nil {
				defer gr.Close()
				reader = gr
			} else {
				reader = br
			}
		} else {
			reader = br
		}
	}

	// Optional HTML <meta http-equiv="refresh"> sanitization/rewriting.
	if p.cfg.MetaRefresh != MetaRefreshPassthrough && isHTMLContentType(respHeaders.Get("Content-Type")) {
		p.serveSanitizedHTML(w, r, resp, respHeaders, reader, parsedTarget)
		return
	}

	p.streamResponse(w, r, resp.StatusCode, respHeaders, reader)
}

func (p *Proxy) serveSanitizedHTML(w http.ResponseWriter, r *http.Request, resp *http.Response, respHeaders http.Header, reader io.Reader, fallbackBase *url.URL) {
	limit := p.cfg.MaxHTMLRewriteBytes
	if p.cfg.MaxResponseBytes > 0 && p.cfg.MaxResponseBytes < limit {
		limit = p.cfg.MaxResponseBytes
	}

	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		p.writeError(w, r, http.StatusBadGateway, err, "Failed reading upstream response")
		return
	}
	if int64(len(data)) > limit {
		if p.cfg.MaxResponseBytes > 0 && int64(len(data)) > p.cfg.MaxResponseBytes {
			p.writeError(w, r, http.StatusBadGateway, ErrResponseTooLarge, "Upstream response too large")
			return
		}
		// Exceeded HTML rewrite buffer ceiling, fall back to safe streaming of remaining body.
		combined := io.MultiReader(bytes.NewReader(data), reader)
		p.streamResponse(w, r, resp.StatusCode, respHeaders, combined)
		return
	}

	baseURL := fallbackBase
	if resp.Request != nil && resp.Request.URL != nil {
		baseURL = resp.Request.URL
	}
	sanitized := ProcessMetaRefreshHTML(data, MetaRefreshOptions{
		Mode:       p.cfg.MetaRefresh,
		Policy:     p.cfg.Policy,
		BaseURL:    baseURL,
		RewriteURL: p.cfg.MetaRefreshRewriteURL,
	})
	respHeaders.Set("Content-Length", strconv.Itoa(len(sanitized)))
	copyHeaders(w.Header(), respHeaders)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(sanitized)
}

func (p *Proxy) streamResponse(w http.ResponseWriter, r *http.Request, statusCode int, respHeaders http.Header, reader io.Reader) {
	maxBytes := p.cfg.MaxResponseBytes
	if maxBytes <= 0 {
		copyHeaders(w.Header(), respHeaders)
		w.WriteHeader(statusCode)
		bufPtr := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(w, reader, *bufPtr)
		return
	}

	// Probe up to min(maxBytes+1, streamChunkSize) before committing response headers
	// so responses exceeding small/medium caps fail cleanly with 502 Bad Gateway.
	probeLimit := min(maxBytes+1, int64(streamChunkSize))
	probe, readErr := io.ReadAll(io.LimitReader(reader, probeLimit))
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		p.writeError(w, r, http.StatusBadGateway, readErr, "Failed reading upstream response")
		return
	}
	if int64(len(probe)) > maxBytes {
		p.writeError(w, r, http.StatusBadGateway, ErrResponseTooLarge, "Upstream response too large")
		return
	}

	// If probe hit exact cap, peek 1 more byte before writing headers to detect exact-boundary overflow!
	if int64(len(probe)) == maxBytes {
		var extra [1]byte
		n, _ := reader.Read(extra[:])
		if n > 0 {
			p.writeError(w, r, http.StatusBadGateway, ErrResponseTooLarge, "Upstream response too large")
			return
		}
		copyHeaders(w.Header(), respHeaders)
		w.WriteHeader(statusCode)
		_, _ = w.Write(probe)
		return
	}

	copyHeaders(w.Header(), respHeaders)
	w.WriteHeader(statusCode)
	if len(probe) > 0 {
		if _, err := w.Write(probe); err != nil {
			return
		}
	}

	remaining := maxBytes - int64(len(probe))
	if remaining <= 0 {
		return
	}

	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	copied, _ := io.CopyBuffer(w, io.LimitReader(reader, remaining), *bufPtr)
	if copied == remaining {
		// Check whether upstream still had bytes beyond MaxResponseBytes.
		var extra [1]byte
		if n, _ := reader.Read(extra[:]); n > 0 && p.cfg.OnError != nil {
			p.cfg.OnError(r, ErrResponseTooLarge)
		}
	}
}

func isHTMLContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		lower := strings.ToLower(ct)
		return strings.Contains(lower, "text/html") || strings.Contains(lower, "application/xhtml+xml")
	}
	return strings.EqualFold(mediaType, "text/html") || strings.EqualFold(mediaType, "application/xhtml+xml")
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		dst[ck] = append([]string(nil), vals...)
	}
}

func (p *Proxy) writeError(w http.ResponseWriter, r *http.Request, status int, err error, publicMessage string) {
	if p.cfg.OnError != nil {
		p.cfg.OnError(r, err)
	}
	if p.cfg.ErrorHandler != nil {
		p.cfg.ErrorHandler(w, r, status, err)
		return
	}
	writeJSONError(w, status, publicMessage)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
