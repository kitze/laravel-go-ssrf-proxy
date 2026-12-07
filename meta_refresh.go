package ssrfproxy

import (
	"bytes"
	"fmt"
	"html"
	"net/url"
	"strings"
)

// MetaRefreshMode controls how <meta http-equiv="refresh"> tags in proxied HTML
// responses are handled.
type MetaRefreshMode int

const (
	// MetaRefreshPassthrough leaves HTML untouched (default).
	MetaRefreshPassthrough MetaRefreshMode = iota
	// MetaRefreshStrip removes all <meta http-equiv="refresh"> tags from HTML responses.
	MetaRefreshStrip
	// MetaRefreshRewrite validates each refresh target URL against Policy, stripping
	// any blocked/unsafe refresh tags (e.g. private IPs, metadata, javascript:) and
	// rewriting allowed target URLs via RewriteURL (when provided).
	MetaRefreshRewrite
)

// MetaRefreshOptions configures ProcessMetaRefreshHTML.
type MetaRefreshOptions struct {
	Mode       MetaRefreshMode
	Policy     Policy
	BaseURL    *url.URL
	RewriteURL func(resolved *url.URL) string
}

// ProcessMetaRefreshHTML inspects htmlBody for <meta http-equiv="refresh"> tags
// (skipping HTML comments) and strips or rewrites them according to opts.
// Attribute values are HTML-entity unescaped before inspection so entity-encoded
// schemes or private IPs cannot bypass validation.
func ProcessMetaRefreshHTML(htmlBody []byte, opts MetaRefreshOptions) []byte {
	if opts.Mode == MetaRefreshPassthrough || len(htmlBody) == 0 {
		return htmlBody
	}

	var out bytes.Buffer
	out.Grow(len(htmlBody))

	i := 0
	n := len(htmlBody)
	for i < n {
		// Preserve HTML comments verbatim.
		if i+4 <= n && bytes.Equal(htmlBody[i:i+4], []byte("<!--")) {
			end := bytes.Index(htmlBody[i+4:], []byte("-->"))
			if end < 0 {
				out.Write(htmlBody[i:])
				return out.Bytes()
			}
			endIdx := i + 4 + end + 3
			out.Write(htmlBody[i:endIdx])
			i = endIdx
			continue
		}

		if htmlBody[i] != '<' {
			next := bytes.IndexByte(htmlBody[i:], '<')
			if next < 0 {
				out.Write(htmlBody[i:])
				return out.Bytes()
			}
			out.Write(htmlBody[i : i+next])
			i += next
			continue
		}

		// Check for <meta followed by whitespace or '/'.
		if !isMetaOpenTag(htmlBody[i:]) {
			out.WriteByte(htmlBody[i])
			i++
			continue
		}

		tagEnd := findTagEnd(htmlBody, i)
		if tagEnd < 0 {
			out.Write(htmlBody[i:])
			return out.Bytes()
		}

		rawTag := htmlBody[i : tagEnd+1]
		attrs := parseHTMLTagAttrs(string(rawTag[5 : len(rawTag)-1]))
		if !isRefreshMeta(attrs) {
			out.Write(rawTag)
			i = tagEnd + 1
			continue
		}

		if opts.Mode == MetaRefreshStrip {
			// Drop the refresh tag completely.
			i = tagEnd + 1
			continue
		}

		// MetaRefreshRewrite: validate target URL and optionally rewrite.
		rewritten, keep := rewriteRefreshMetaTag(attrs, opts)
		if keep {
			out.WriteString(rewritten)
		}
		i = tagEnd + 1
	}

	return out.Bytes()
}

func isMetaOpenTag(b []byte) bool {
	if len(b) < 6 || b[0] != '<' {
		return false
	}
	if !strings.EqualFold(string(b[1:5]), "meta") {
		return false
	}
	c := b[5]
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '/' || c == '>'
}

func findTagEnd(b []byte, start int) int {
	var quote byte
	for i := start + 1; i < len(b); i++ {
		c := b[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '>' {
			return i
		}
	}
	return -1
}

type htmlAttr struct {
	name  string
	value string
}

func parseHTMLTagAttrs(s string) []htmlAttr {
	var attrs []htmlAttr
	i := 0
	n := len(s)
	for i < n {
		for i < n && (isHTMLSpace(s[i]) || s[i] == '/') {
			i++
		}
		if i >= n {
			break
		}
		nameStart := i
		for i < n && !isHTMLSpace(s[i]) && s[i] != '=' && s[i] != '/' {
			i++
		}
		name := strings.ToLower(s[nameStart:i])
		for i < n && isHTMLSpace(s[i]) {
			i++
		}
		val := ""
		if i < n && s[i] == '=' {
			i++
			for i < n && isHTMLSpace(s[i]) {
				i++
			}
			if i < n && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				i++
				valStart := i
				for i < n && s[i] != q {
					i++
				}
				val = s[valStart:i]
				if i < n {
					i++
				}
			} else {
				valStart := i
				for i < n && !isHTMLSpace(s[i]) {
					i++
				}
				val = s[valStart:i]
			}
		}
		if name != "" {
			attrs = append(attrs, htmlAttr{name: name, value: html.UnescapeString(val)})
		}
	}
	return attrs
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

func isRefreshMeta(attrs []htmlAttr) bool {
	for _, a := range attrs {
		if a.name == "http-equiv" && strings.EqualFold(strings.TrimSpace(a.value), "refresh") {
			return true
		}
	}
	return false
}

func parseMetaRefreshContent(content string) (delay string, rawURL string, hasURL bool) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return "", "", false
	}
	sep := strings.IndexAny(trimmed, ";,")
	if sep < 0 {
		return trimmed, "", false
	}
	delay = strings.TrimSpace(trimmed[:sep])
	rest := strings.TrimSpace(trimmed[sep+1:])
	if rest == "" {
		return delay, "", false
	}

	// Strip optional leading "url=" (case-insensitive, allowing spaces around '=').
	lower := strings.ToLower(rest)
	if strings.HasPrefix(lower, "url") {
		after := strings.TrimSpace(rest[3:])
		if strings.HasPrefix(after, "=") {
			rest = strings.TrimSpace(after[1:])
		}
	}

	if len(rest) >= 2 && ((rest[0] == '\'' && rest[len(rest)-1] == '\'') || (rest[0] == '"' && rest[len(rest)-1] == '"')) {
		rest = strings.TrimSpace(rest[1 : len(rest)-1])
	}
	if rest == "" {
		return delay, "", false
	}
	return delay, rest, true
}

func rewriteRefreshMetaTag(attrs []htmlAttr, opts MetaRefreshOptions) (string, bool) {
	var content string
	for _, a := range attrs {
		if a.name == "content" {
			content = a.value
			break
		}
	}
	delay, rawTarget, hasURL := parseMetaRefreshContent(content)
	if !hasURL {
		// Delay-only self-refresh; keep safe numeric delay only.
		if delay == "" {
			return "", false
		}
		return fmt.Sprintf(`<meta http-equiv="refresh" content="%s">`, html.EscapeString(delay)), true
	}

	parsed, err := url.Parse(strings.TrimSpace(rawTarget))
	if err != nil {
		return "", false
	}
	resolved := parsed
	if !parsed.IsAbs() {
		if opts.BaseURL == nil {
			return "", false
		}
		resolved = opts.BaseURL.ResolveReference(parsed)
	}
	if err := opts.Policy.ValidateURL(resolved); err != nil {
		// Target violates SSRF/scheme/host policy -> strip the tag.
		return "", false
	}

	finalURL := resolved.String()
	if opts.RewriteURL != nil {
		rewritten := strings.TrimSpace(opts.RewriteURL(resolved))
		if rewritten == "" {
			return "", false
		}
		finalURL = rewritten
	}

	newContent := finalURL
	if delay != "" {
		newContent = delay + "; url=" + finalURL
	} else {
		newContent = "0; url=" + finalURL
	}
	return fmt.Sprintf(`<meta http-equiv="refresh" content="%s">`, html.EscapeString(newContent)), true
}
