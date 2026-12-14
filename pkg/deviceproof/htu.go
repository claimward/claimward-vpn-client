package deviceproof

import (
	"errors"
	"net/url"
	"path"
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
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := u.Port(); p != "" && p != "443" {
		host += ":" + p
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	trailing := strings.HasSuffix(p, "/")
	p = path.Clean(p)
	if trailing && p != "/" {
		p += "/"
	}
	return "https://" + host + (&url.URL{Path: p}).EscapedPath(), nil
}
