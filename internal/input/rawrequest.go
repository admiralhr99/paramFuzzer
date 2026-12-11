package input

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/admiralhr99/paramFuzzer/v2/internal/config"
)

// RawRequest is an HTTP request read from a file (e.g. saved from Burp).
type RawRequest struct {
	Method  string
	URL     string
	Headers []string // "Name: Value"
	Body    string
}

var headBodySep = regexp.MustCompile(`\r?\n\r?\n`)

// headers that must not be replayed verbatim: Go computes them itself, or the
// URL already carries them.
var skipRawHeaders = map[string]bool{
	"host":              true,
	"content-length":    true,
	"connection":        true,
	"transfer-encoding": true,
	"keep-alive":        true,
	"proxy-connection":  true,
	"upgrade":           true,
}

// ParseRawRequest parses a raw HTTP/1.x request (HTTP/2 requests copied from
// Burp are accepted too). scheme is used when the request line has no
// absolute URL; when empty it is guessed from the port (80 means http,
// anything else https).
func ParseRawRequest(data []byte, scheme string) (*RawRequest, error) {
	text := strings.TrimLeft(string(data), "\r\n\t ")
	if text == "" {
		return nil, errors.New("request file is empty")
	}

	head, body := text, ""
	if loc := headBodySep.FindStringIndex(text); loc != nil {
		head, body = text[:loc[0]], text[loc[1]:]
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")

	fields := strings.Fields(lines[0])
	if len(fields) < 2 {
		return nil, fmt.Errorf("malformed request line %q", lines[0])
	}
	req := &RawRequest{Method: strings.ToUpper(fields[0])}
	target := fields[1]

	var host, pseudoScheme string
	contentLength := -1
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, ":") { // HTTP/2 pseudo-header
			name, value, _ := strings.Cut(line[1:], ":")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "authority":
				if host == "" {
					host = strings.TrimSpace(value)
				}
			case "scheme":
				pseudoScheme = strings.ToLower(strings.TrimSpace(value))
			}
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("malformed header line %q", line)
		}
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		lname := strings.ToLower(name)
		switch lname {
		case "host":
			host = value
		case "content-length":
			if n, err := strconv.Atoi(value); err == nil && n >= 0 {
				contentLength = n
			}
		}
		if !skipRawHeaders[lname] {
			req.Headers = append(req.Headers, name+": "+value)
		}
	}

	lowerTarget := strings.ToLower(target)
	if strings.HasPrefix(lowerTarget, "http://") || strings.HasPrefix(lowerTarget, "https://") {
		req.URL = target
	} else {
		if host == "" {
			return nil, errors.New("request has no Host header and no absolute URL")
		}
		if scheme == "" {
			scheme = pseudoScheme
		}
		if scheme == "" {
			scheme = "https"
			if strings.HasSuffix(host, ":80") {
				scheme = "http"
			}
		}
		if !strings.HasPrefix(target, "/") {
			target = "/" + target
		}
		req.URL = scheme + "://" + host + target
	}

	// Editors often append a newline after the body. Honour Content-Length
	// when it is shorter than what's in the file; otherwise (body edited by
	// hand, or no Content-Length) send what's there minus trailing newlines.
	if contentLength >= 0 && contentLength < len(body) {
		body = body[:contentLength]
	} else if contentLength < 0 {
		body = strings.TrimRight(body, "\r\n")
	}
	req.Body = body
	return req, nil
}

// ParseHttpRequest loads options.InputHttpRequest and copies its method, URL,
// headers and body into options. Headers given with -H are kept after the
// file's headers so they take precedence.
func ParseHttpRequest(options *config.Options) error {
	data, err := os.ReadFile(options.InputHttpRequest)
	if err != nil {
		return err
	}
	req, err := ParseRawRequest(data, strings.ToLower(options.RequestScheme))
	if err != nil {
		return fmt.Errorf("%s: %w", options.InputHttpRequest, err)
	}
	options.RawRequestURL = req.URL
	options.RequestHttpMethod = req.Method
	options.RequestBody = req.Body
	options.CustomHeaders = append(append([]string{}, req.Headers...), options.CustomHeaders...)
	return nil
}
