package active

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/admiralhr99/paramFuzzer/funcs/opt"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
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
func SendRequest(link string, myOptions *opt.Options) (*http.Response, string) {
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

var (
	browserOnce   sync.Once
	browserCtx    context.Context
	browserCancel context.CancelFunc
	browserErr    error
)

// startBrowser launches one headless Chrome that every HeadlessBrowser call
// reuses (one tab per URL) instead of starting a browser per URL.
func startBrowser(myOptions *opt.Options) error {
	options := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("no-first-run", true),
		chromedp.Flag("no-default-browser-check", true),
		chromedp.Flag("disable-infobars", true),
		chromedp.Flag("headless", true),
		chromedp.Flag("enable-automation", false),
		chromedp.Flag("password-store", false),
		chromedp.Flag("disable-extensions", false),
		chromedp.Flag("ignore-certificate-errors", "1"),
		chromedp.Flag("disable-web-security", true),
		chromedp.Flag("disable-features", "VizDisplayCompositor"),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true),
	)
	if myOptions.ProxyUrl != "" {
		options = append(options, chromedp.Flag("proxy-server", myOptions.ProxyUrl))
	}

	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), options...)
	// chromedp logs CDP events it can't decode (newer Chrome versions add enum
	// values) straight to stderr; that's noise, keep it at debug level.
	ctx, cancel := chromedp.NewContext(allocCtx, chromedp.WithErrorf(func(format string, args ...interface{}) {
		gologger.Debug().Msgf(format, args...)
	}))
	if err := chromedp.Run(ctx); err != nil {
		cancel()
		allocCancel()
		return err
	}
	browserCtx = ctx
	browserCancel = func() {
		cancel()
		allocCancel()
	}
	return nil
}

// Shutdown closes the shared headless browser, if one was started.
func Shutdown() {
	if browserCancel != nil {
		browserCancel()
	}
}

func HeadlessBrowser(link string, myOptions *opt.Options) string {
	browserOnce.Do(func() {
		if browserErr = startBrowser(myOptions); browserErr != nil {
			gologger.Error().Msgf("Could not start headless Chrome: %s", browserErr)
		}
	})
	if browserErr != nil {
		return ""
	}

	headers := map[string]interface{}{}
	if myOptions.InputHttpRequest == "" {
		headers = map[string]interface{}{
			"User-Agent":      userAgent,
			"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
			"Accept-Language": "en-US,en;q=0.5",
			"Sec-Fetch-Dest":  "document",
			"Sec-Fetch-Mode":  "navigate",
			"Sec-Fetch-Site":  "none",
			"Sec-Fetch-User":  "?1",
			"Referer":         link,
		}
	}
	for _, head := range myOptions.CustomHeaders {
		key, value, err := parseHeader(head)
		if err != nil {
			gologger.Warning().Msgf("Skipping invalid header in headless mode: %s", err)
			continue
		}
		switch strings.ToLower(key) {
		case "host", "accept-encoding", "content-length":
			// managed by the browser
		default:
			headers[key] = value
		}
	}

	tabCtx, cancelTab := chromedp.NewContext(browserCtx)
	defer cancelTab()
	ctx, cancel := context.WithTimeout(tabCtx, 30*time.Second)
	defer cancel()

	var htmlContent string
	err := chromedp.Run(ctx,
		network.Enable(),
		network.SetExtraHTTPHeaders(headers),
		chromedp.Navigate(link),
		chromedp.WaitReady("body", chromedp.ByQuery),
		chromedp.Sleep(2*time.Second), // let scripts run
		chromedp.OuterHTML("html", &htmlContent),
	)
	if err != nil {
		gologger.Warning().Msgf("Headless browser failed for %s: %s", link, err)
		return ""
	}
	return htmlContent
}
