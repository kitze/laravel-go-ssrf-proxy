package ssrfproxy

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// ErrInvalidPath is returned when a request subpath or query contains path traversal,
// control characters, backslashes, or protocol-relative prefixes.
var ErrInvalidPath = errors.New("ssrfproxy: invalid request path")

// ValidateSafeSubpath rejects control characters, backslashes, protocol-relative
// prefixes ("//"), and path traversal segments ("..") in both raw and percent-decoded forms.
func ValidateSafeSubpath(subpath string) error {
	if subpath == "" || subpath == "/" {
		return nil
	}
	if strings.ContainsAny(subpath, "\x00\r\n\\") {
		return ErrInvalidPath
	}
	if strings.HasPrefix(subpath, "//") {
		return ErrInvalidPath
	}
	if hasDotDotSegment(subpath) {
		return ErrInvalidPath
	}
	unescaped, err := url.PathUnescape(subpath)
	if err != nil {
		return ErrInvalidPath
	}
	if strings.ContainsAny(unescaped, "\x00\r\n\\") || strings.HasPrefix(unescaped, "//") || hasDotDotSegment(unescaped) {
		return ErrInvalidPath
	}
	return nil
}

// ValidateSafeQuery rejects NUL/CRLF characters in a raw query string.
func ValidateSafeQuery(rawQuery string) error {
	if strings.ContainsAny(rawQuery, "\x00\r\n") {
		return ErrInvalidPath
	}
	return nil
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// matchPrefix checks whether reqPath equals prefix or starts with prefix+"/".
// Returns the remainder starting with "/" (or "" for an exact match).
func matchPrefix(reqPath, prefix string) (string, bool) {
	prefix = strings.TrimRight(prefix, "/")
	if prefix == "" {
		return reqPath, true
	}
	if reqPath == prefix {
		return "", true
	}
	if strings.HasPrefix(reqPath, prefix+"/") {
		return reqPath[len(prefix):], true
	}
	return "", false
}

// BuildRedirectURL builds a safe redirect destination anchored to base, preventing
// open redirects, scheme/host escapes, and path traversal.
func BuildRedirectURL(base *url.URL, subpath, insertPathSegment, rawQuery string) (string, error) {
	if base == nil {
		return "", ErrInvalidPath
	}
	if err := ValidateSafeSubpath(subpath); err != nil {
		return "", err
	}
	if err := ValidateSafeQuery(rawQuery); err != nil {
		return "", err
	}

	u := *base
	u.Fragment = ""
	u.RawFragment = ""
	if subpath != "" && subpath != "/" {
		if !strings.HasPrefix(subpath, "/") {
			return "", ErrInvalidPath
		}
		u.Path = strings.TrimRight(base.Path, "/") + insertPathSegment + subpath
		u.RawPath = ""
	}
	if rawQuery != "" {
		if u.RawQuery != "" {
			u.RawQuery += "&" + rawQuery
		} else {
			u.RawQuery = rawQuery
		}
	}

	if !strings.EqualFold(u.Scheme, base.Scheme) ||
		!strings.EqualFold(u.Host, base.Host) ||
		u.User != nil {
		return "", ErrInvalidPath
	}
	return u.String(), nil
}

// NewRedirectHandler returns an http.Handler issuing open-redirect-proof 302 redirects
// from routePrefix (and routePrefix/*) onto rawBaseURL after validating rawBaseURL against policy.
func NewRedirectHandler(rawBaseURL, routePrefix, insertPathSegment string, policy Policy) (http.Handler, error) {
	base, err := policy.ValidateRawURL(rawBaseURL)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subpath, ok := matchPrefix(r.URL.Path, routePrefix)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.URL.RawPath != "" {
			if rawSub, rawOK := matchPrefix(r.URL.RawPath, routePrefix); rawOK {
				if err := ValidateSafeSubpath(rawSub); err != nil {
					writeJSONError(w, http.StatusBadRequest, "Invalid request path")
					return
				}
			}
		}
		target, err := BuildRedirectURL(base, subpath, insertPathSegment, r.URL.RawQuery)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid request path")
			return
		}
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusFound)
	}), nil
}
