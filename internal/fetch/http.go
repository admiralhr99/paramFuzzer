package fetch

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/admiralhr99/paramFuzzer/v2/internal/config"

	"github.com/projectdiscovery/gologger"
)

// MaxBodySize caps how much of a response body is read and parsed.
const MaxBodySize = 20 << 20

const userAgent = "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/114.0"

// parseHeader safely parses a header string in "Key: Value" format
func parseHeader(header string) (string, string, error) {
	parts := strings.SplitN(header, ":", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid header format: %s", header)
	}
	key := strings.TrimSpace(parts[0])
	value := strings.TrimSpace(parts[1])

	if key == "" {
		return "", "", fmt.Errorf("empty header key in: %s", header)
	}

	return key, value, nil
}

var (
	clientOnce sync.Once
	client     *http.Client
)

// httpClient returns one client shared by all workers so connections are
// reused instead of opening a new transport (and leaking idle connections)
// for every URL.
func httpClient(proxyURL string) *http.Client {
	clientOnce.Do(func() {
		transport := &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"h2", "http/1.1"},
			},
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: 15 * time.Second,
			ForceAttemptHTTP2:   true,
		}
		if proxyURL != "" {
			if pURL, err := url.Parse(proxyURL); err != nil {
				gologger.Warning().Msgf("Invalid proxy URL: %s", err)
			} else {
				transport.Proxy = http.ProxyURL(pURL)
			}
		}
		client = &http.Client{Timeout: 60 * time.Second, Transport: transport}
	})
	return client
}

// SendRequest fetches link and returns the response (nil on failure) and up to
// MaxBodySize bytes of its decoded body.
func SendRequest(link string, myOptions *config.Options) (*http.Response, string) {
	var body io.Reader
	if myOptions.RequestBody != "" {
		body = strings.NewReader(myOptions.RequestBody)
	}
	req, err := http.NewRequest(strings.ToUpper(myOptions.RequestHttpMethod), link, body)
	if err != nil {
		gologger.Warning().Msgf("Failed to create request for %s: %s", link, err)
		return nil, ""
	}

	// Default browser-like headers unless the request comes from a raw file
	if myOptions.InputHttpRequest == "" {
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.5")
		req.Header.Set("Sec-Fetch-Dest", "document")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-Site", "none")
		req.Header.Set("Sec-Fetch-User", "?1")
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Referer", link)
	}

	for _, v := range myOptions.CustomHeaders {
		key, value, err := parseHeader(v)
		if err != nil {
			gologger.Warning().Msgf("Skipping invalid header: %s", err)
			continue
		}
		switch strings.ToLower(key) {
		case "host":
			req.Host = value // Header.Set("Host") is ignored by net/http
		case "accept-encoding":
			// Setting it by hand disables Go's transparent decompression, which
			// would leave gzip/br bytes for the parameter regexes. Let the
			// transport negotiate gzip and decode it.
		default:
			req.Header.Set(key, value)
		}
	}

	res, err := httpClient(myOptions.ProxyUrl).Do(req)
	if err != nil {
		gologger.Warning().Msgf("Request failed for %s: %s", link, err)
		return nil, ""
	}
	defer res.Body.Close()

	resByte, err := io.ReadAll(io.LimitReader(res.Body, MaxBodySize))
	if err != nil {
		gologger.Warning().Msgf("Failed to read response body for %s: %s", link, err)
		return res, ""
	}
	return res, string(resByte)
}
