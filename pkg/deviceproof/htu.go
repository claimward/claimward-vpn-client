package deviceproof

import (
	"errors"
	"net/url"
	"strings"
)

// NormalizeHTU returns the comparison form of an htu value (design 4.2): an
// https URL with scheme and host lower-cased, the default port dropped, dot
// segments removed and the path re-encoded canonically; no userinfo, query or
// fragment. The trailing slash is NOT folded. Anything else is refused.
func NormalizeHTU(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil {
		return "", errors.New("deviceproof: htu is not a URL")
	}
	switch {
	case !strings.EqualFold(u.Scheme, "https"):
		return "", errors.New("deviceproof: htu is not https")
	case u.User != nil:
		return "", errors.New("deviceproof: htu has userinfo")
	case u.RawQuery != "" || u.ForceQuery:
		return "", errors.New("deviceproof: htu has a query")
	case u.Fragment != "" || strings.Contains(s, "#"):
		return "", errors.New("deviceproof: htu has a fragment")
	case u.Opaque != "" || u.Hostname() == "":
		return "", errors.New("deviceproof: htu has no host")
	}
	host := u.Hostname()
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 || host[i] == '%' {
			return "", errors.New("deviceproof: htu host is not plain ASCII")
		}
	}
	host = strings.ToLower(host)
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := u.Port(); p != "" && p != "443" {
		host += ":" + p
	}
	return "https://" + host + normalizeEscapedPath(u.EscapedPath()), nil
}
