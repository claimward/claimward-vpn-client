package deviceproof

import "testing"

func TestNormalizeHTU(t *testing.T) {
	const want = "https://vpn.example.org/api/v1/enroll"
	for _, in := range []string{
		"https://vpn.example.org/api/v1/enroll",
		"HTTPS://VPN.Example.ORG/api/v1/enroll",
		"https://vpn.example.org:443/api/v1/enroll",
		"https://vpn.example.org/api/./v1/x/../enroll",
		"https://vpn.example.org/api/%76%31/enroll",
	} {
		got, err := NormalizeHTU(in)
		if err != nil || got != want {
			t.Errorf("%q -> %q, %v; want %q", in, got, err, want)
		}
	}
	for in, w := range map[string]string{
		"https://vpn.example.org:8443/a":  "https://vpn.example.org:8443/a",
		"https://vpn.example.org":         "https://vpn.example.org/",
		"https://vpn.example.org/a/":      "https://vpn.example.org/a/",
		"https://[::1]:443/a":             "https://[::1]/a",
		"https://[::1]:8443/a":            "https://[::1]:8443/a",
		"https://vpn.example.org/a%20b":   "https://vpn.example.org/a%20b",
		"https://vpn.example.org/a/../b/": "https://vpn.example.org/b/",
	} {
		got, err := NormalizeHTU(in)
		if err != nil || got != w {
			t.Errorf("%q -> %q, %v; want %q", in, got, err, w)
		}
	}
	// Empty segments and encoded reserved characters are not folded.
	base, _ := NormalizeHTU("https://vpn.example.org/api/v1/enroll")
	for _, in := range []string{
		"https://vpn.example.org//api/v1/enroll",
		"https://vpn.example.org/api//v1///enroll",
		"https://vpn.example.org/api%2Fv1%2Fenroll",
		"https://vpn.example.org/api%2fv1/enroll",
	} {
		got, err := NormalizeHTU(in)
		if err != nil || got == base {
			t.Errorf("%q folded into %q (%v)", in, got, err)
		}
	}
	if got, _ := NormalizeHTU("https://vpn.example.org/a%2fb/%7euser/%2e%2e/c%3a"); got != "https://vpn.example.org/a%2Fb/c%3A" {
		t.Errorf("escape normalisation: %q", got)
	}
	// The trailing slash is not folded.
	a, _ := NormalizeHTU("https://vpn.example.org/a")
	b, _ := NormalizeHTU("https://vpn.example.org/a/")
	if a == b {
		t.Error("trailing slash folded")
	}
	for in, sub := range map[string]string{
		"http://vpn.example.org/a":      "not https",
		"://x":                          "not a URL",
		"https://u:p@vpn.example.org/a": "userinfo",
		"https://vpn.example.org/a?x=1": "query",
		"https://vpn.example.org/a?":    "query",
		"https://vpn.example.org/a#f":   "fragment",
		"https://vpn.example.org/a#":    "fragment",
		"https:///a":                    "no host",
		"https:opaque":                  "no host",
		"mailto:a@b":                    "not https",
		"https://vpn.example.org%25x/a": "plain ASCII",
		"https://[fe80::1%25eth0]/a":    "plain ASCII",
		"https://Key.example/a":         "plain ASCII",
		"":                              "not https",
	} {
		_, err := NormalizeHTU(in)
		wantErr(t, in, err, sub)
	}
}

func TestCheckComparesHTUNormalised(t *testing.T) {
	p, _ := build(t)
	pr, err := Parse(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{
		goodExpect().URL,
		"HTTPS://" + goodExpect().URL[len("https://"):],
	} {
		e := goodExpect()
		e.URL = u
		if err := pr.Check(e); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
	e := goodExpect()
	e.URL = "https://other.example.org/api/v1/enroll"
	wantErr(t, "other host", pr.Check(e), "htu differs")
	e.URL = "http://x"
	wantErr(t, "bad expected URL", pr.Check(e), "not https")
	pr.Claims.HTU = "https://vpn.example.org/a?x=1"
	wantErr(t, "bad claimed URL", pr.Check(goodExpect()), "has a query")
}
