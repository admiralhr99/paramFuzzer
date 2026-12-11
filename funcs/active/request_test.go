package active

import (
	"sort"
	"strings"
	"testing"

	"github.com/admiralhr99/paramFuzzer/v2/funcs/opt"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
)

func TestSameSite(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"www.example.com", "api.example.com", true},
		{"example.com", "cdn.example.com", true},
		{"example.co.uk", "evil.co.uk", false},
		{"a.example.co.uk", "b.example.co.uk", true},
		{"example.com", "example.net", false},
		{"127.0.0.1", "127.0.0.1", true},
		{"127.0.0.1", "localhost", false},
		{"localhost", "LOCALHOST.", true},
		{"10.0.0.1", "10.0.0.2", false},
	}
	for _, c := range cases {
		if got := sameSite(c.a, c.b); got != c.want {
			t.Errorf("sameSite(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func paused(u string, rt network.ResourceType) *fetch.EventRequestPaused {
	return &fetch.EventRequestPaused{
		Request:      &network.Request{URL: u, Headers: network.Headers{"Accept": "*/*", "User-Agent": "UA"}},
		ResourceType: rt,
	}
}

func names(h []*fetch.HeaderEntry) string {
	var out []string
	for _, e := range h {
		out = append(out, e.Name+"="+e.Value)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func TestHeaderRuleScopesHeaders(t *testing.T) {
	r := headerRule{targetHost: "app.example.com", custom: [][2]string{
		{"Authorization", "Bearer T"}, {"Cookie", "s=1"}, {"Sec-Fetch-Dest", "document"}, {"Accept", "text/html"},
	}}
	nav := names(r.headersFor(paused("https://app.example.com/home", network.ResourceTypeDocument)))
	if nav != "Accept=text/html,Authorization=Bearer T,Cookie=s=1,Sec-Fetch-Dest=document,User-Agent=UA" {
		t.Errorf("navigation headers = %s", nav)
	}
	sub := names(r.headersFor(paused("https://api.example.com/v1/me", network.ResourceTypeXHR)))
	if sub != "Accept=*/*,Authorization=Bearer T,Cookie=s=1,User-Agent=UA" {
		t.Errorf("same-site XHR headers = %s", sub)
	}
	if h := r.headersFor(paused("https://www.google-analytics.com/collect", network.ResourceTypeImage)); h != nil {
		t.Errorf("third-party request got headers: %s", names(h))
	}
	only := headerRule{targetHost: "app.example.com", custom: [][2]string{{"Accept", "text/html"}}}
	if h := only.headersFor(paused("https://app.example.com/app.js", network.ResourceTypeScript)); h != nil {
		t.Errorf("navigation-only header added to a script request: %s", names(h))
	}
}

func TestPerCrawlerRate(t *testing.T) {
	for _, c := range []struct{ rl, threads, want int }{{150, 1, 150}, {150, 10, 15}, {5, 10, 1}, {100, 0, 100}} {
		if got := perCrawlerRate(&opt.Options{RateLimit: c.rl, Thread: c.threads}); got != c.want {
			t.Errorf("perCrawlerRate(rl=%d, t=%d) = %d, want %d", c.rl, c.threads, got, c.want)
		}
	}
}
