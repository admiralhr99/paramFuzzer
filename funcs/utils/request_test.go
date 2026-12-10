package utils

import (
	"strings"
	"testing"
)

func TestParseRawRequestBurpCRLF(t *testing.T) {
	body := "user=admin&pass=x\r\nline2"
	raw := "POST /api/login?next=/home HTTP/1.1\r\n" +
		"Host: target.example\r\n" +
		"Cookie: s=1\r\n" +
		"Accept-Encoding: gzip, deflate, br\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Length: 24\r\n" +
		"Connection: close\r\n\r\n" + body + "\r\n"
	req, err := ParseRawRequest([]byte(raw), "")
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != "POST" || req.URL != "https://target.example/api/login?next=/home" {
		t.Fatalf("method/url = %s %s", req.Method, req.URL)
	}
	if req.Body != body {
		t.Fatalf("body = %q, want %q", req.Body, body)
	}
	hs := strings.Join(req.Headers, "|")
	if strings.Contains(hs, "Host:") || strings.Contains(hs, "Content-Length") || strings.Contains(hs, "Connection") {
		t.Fatalf("hop-by-hop/computed headers kept: %s", hs)
	}
	if !strings.Contains(hs, "Cookie: s=1") {
		t.Fatalf("headers = %s", hs)
	}
}

func TestParseRawRequestVariants(t *testing.T) {
	cases := []struct {
		name, raw, scheme, url, body string
	}{
		{"lf only, port 80", "GET /a?b=1 HTTP/1.1\nHost: x.test:80\n\n", "", "http://x.test:80/a?b=1", ""},
		{"scheme flag", "GET / HTTP/1.1\nHost: x.test\n\n", "http", "http://x.test/", ""},
		{"no blank line", "GET /p HTTP/1.1\r\nHost: x.test", "", "https://x.test/p", ""},
		{"absolute url", "GET http://y.test/z?q=1 HTTP/1.1\nHost: ignored\n\n", "", "http://y.test/z?q=1", ""},
		{"http2 burp", "POST /gql HTTP/2\r\nHost: api.test\r\n\r\n{\"a\":1}\r\n", "", "https://api.test/gql", `{"a":1}`},
		{"pseudo headers", "GET /x HTTP/2\n:authority: h.test\n:scheme: http\n\n", "", "http://h.test/x", ""},
		{"edited body longer than CL", "POST / HTTP/1.1\nHost: x.test\nContent-Length: 3\n\nabcdef", "", "https://x.test/", "abc"},
		{"leading blank lines", "\n\nGET / HTTP/1.1\nHost: x.test\n\n", "", "https://x.test/", ""},
	}
	for _, c := range cases {
		req, err := ParseRawRequest([]byte(c.raw), c.scheme)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if req.URL != c.url || req.Body != c.body {
			t.Errorf("%s: url=%q body=%q, want %q %q", c.name, req.URL, req.Body, c.url, c.body)
		}
	}
}

func TestParseRawRequestErrors(t *testing.T) {
	for _, raw := range []string{"", "   \n", "GARBAGE\n\n", "GET / HTTP/1.1\nNoColonHere\n\n", "GET / HTTP/1.1\nX-A: b\n\n"} {
		if _, err := ParseRawRequest([]byte(raw), ""); err == nil {
			t.Errorf("expected error for %q", raw)
		}
	}
}
