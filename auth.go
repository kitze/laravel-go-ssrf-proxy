package ssrfproxy

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var bearerHeaderPattern = regexp.MustCompile(`(?i)^Bearer\s+(\S+)\s*$`)

// ConstantTimeTokenEqual compares two secrets in constant time by hashing both
// values with SHA-256 first, preventing timing leaks on secret length.
func ConstantTimeTokenEqual(provided, expected string) bool {
	if provided == "" || expected == "" {
		return false
	}
	a := sha256.Sum256([]byte(provided))
	b := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// ExtractBearerToken parses an `Authorization: Bearer <token>` header from r.
func ExtractBearerToken(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" {
		return "", false
	}
	m := bearerHeaderPattern.FindStringSubmatch(auth)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// HasQueryParam reports whether r contains query parameter name, inspecting both
// standard '&' and legacy ';' separators to prevent query-parameter smuggling.
func HasQueryParam(r *http.Request, name string) bool {
	if r == nil || r.URL == nil || name == "" {
		return false
	}
	if r.URL.Query().Has(name) {
		return true
	}
	raw := r.URL.RawQuery
	if raw == "" {
		return false
	}
	for _, part := range strings.FieldsFunc(raw, func(c rune) bool { return c == '&' || c == ';' }) {
		key := part
		if idx := strings.IndexByte(part, '='); idx >= 0 {
			key = part[:idx]
		}
		if key == name {
			return true
		}
	}
	return false
}

// RedactURL strips embedded credentials, fragments, and query strings from raw
// so URLs can be logged safely without leaking tokens or secrets.
func RedactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "[redacted-url]"
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return "[redacted-url]"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}
