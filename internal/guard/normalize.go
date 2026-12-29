package guard

import (
	"net"
	"strings"
)

// maxInspect caps how much of a path or query the rules look at. A longer
// request scores under the built-in oversize rule.
const maxInspect = 2048

const maxDecodePasses = 3

// target is the normalised form of one request that rules match against. The
// app still receives the original request.
type target struct {
	path     string // decoded, slashes collapsed, lower case, no query
	uri      string // path plus the decoded query
	oversize bool
}

func normalize(requestURI string) target {
	raw, query, hasQuery := strings.Cut(requestURI, "?")
	raw = stripAuthority(raw)

	var t target
	if len(raw) > maxInspect {
		raw, t.oversize = raw[:maxInspect], true
	}
	if len(query) > maxInspect {
		query, t.oversize = query[:maxInspect], true
	}

	t.path = strings.ToLower(collapseSlashes(strings.ReplaceAll(decode(raw), `\`, "/")))
	if t.path == "" {
		t.path = "/"
	}
	t.uri = t.path
	if hasQuery {
		query = decode(strings.ReplaceAll(query, "+", " "))
		t.uri += "?" + strings.ToLower(strings.ReplaceAll(query, `\`, "/"))
	}
	return t
}

// stripAuthority reduces an absolute-form target such as http://host/x to /x.
func stripAuthority(raw string) string {
	if strings.HasPrefix(raw, "/") {
		return raw
	}
	_, rest, found := strings.Cut(raw, "://")
	if !found {
		return raw
	}
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		return rest[slash:]
	}
	return "/"
}

// decode percent-decodes until the text stops changing, so that double
// encoding cannot hide a path. Invalid escapes stay as they are.
func decode(s string) string {
	for range maxDecodePasses {
		next := decodeOnce(s)
		if next == s {
			break
		}
		s = next
	}
	return s
}

func decodeOnce(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			high, okHigh := unhex(s[i+1])
			low, okLow := unhex(s[i+2])
			if okHigh && okLow {
				out.WriteByte(high<<4 | low)
				i += 2
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func collapseSlashes(s string) string {
	if !strings.Contains(s, "//") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '/' && i > 0 && s[i-1] == '/' {
			continue
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

// NormalizeHost lower-cases a Host value and removes the port, IPv6 brackets
// and a trailing dot.
func NormalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	return strings.TrimSuffix(host, ".")
}
