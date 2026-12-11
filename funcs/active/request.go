package active

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/admiralhr99/paramFuzzer/v2/funcs/opt"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/projectdiscovery/gologger"
	"golang.org/x/net/publicsuffix"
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
	browserOnce sync.Once
	browserErr  error
	// browserMu guards the shared browser state, which Shutdown reads from
	// the signal handler while workers may still be starting the browser.
	browserMu     sync.Mutex
	browserCtx    context.Context
	browserCancel func() // closes Chrome and waits for it to exit
	browserClosed bool   // Shutdown has run: don't start a browser
	// browserStarting is closed once the first chromedp.Run (launching
	// Chrome) has returned.
	browserStarting chan struct{}
	browserUA       string // the browser's own user agent minus "Headless"
)

var errShuttingDown = errors.New("shutting down")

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

	browserMu.Lock()
	if browserClosed {
		browserMu.Unlock()
		return errShuttingDown
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), options...)
	// chromedp logs CDP events it can't decode (newer Chrome versions add enum
	// values) straight to stderr; that's noise, keep it at debug level.
	ctx, cancel := chromedp.NewContext(allocCtx, chromedp.WithErrorf(func(format string, args ...interface{}) {
		gologger.Debug().Msgf(format, args...)
	}))
	browserCtx = ctx
	// Registered before Chrome is launched, so a Shutdown (Ctrl+C) that
	// arrives while it is still starting stops it too. chromedp.Cancel waits
	// for the browser process to exit; plain context cancellation doesn't,
	// and the process exits right after Shutdown, which left Chrome running.
	browserCancel = func() {
		_ = chromedp.Cancel(ctx)
		cancel()
		allocCancel()
	}
	starting := make(chan struct{})
	browserStarting = starting
	browserMu.Unlock()

	var ua string
	err := chromedp.Run(ctx, chromedp.Evaluate(`navigator.userAgent`, &ua))
	close(starting)
	if err != nil {
		releaseBrowser()
		return err
	}
	browserMu.Lock()
	browserUA = strings.Replace(ua, "HeadlessChrome", "Chrome", 1)
	browserMu.Unlock()
	return nil
}

// releaseBrowser closes the browser, if one is running or starting, and
// waits for Chrome to exit.
func releaseBrowser() {
	browserMu.Lock()
	stop := browserCancel
	browserCancel = nil
	browserMu.Unlock()
	if stop != nil {
		stop() // outside the lock: it waits for Chrome
	}
}

// maxStartupWait bounds how long Shutdown waits for a browser that is
// still launching.
const maxStartupWait = 10 * time.Second

// Shutdown closes the shared headless browser, also one that is still
// starting, and keeps a new one from being started. A launch in progress is
// allowed to finish first (normally well under a second): chromedp.Cancel
// isn't safe to call while the first chromedp.Run is still setting the
// browser up.
func Shutdown() {
	browserMu.Lock()
	browserClosed = true
	starting := browserStarting
	browserMu.Unlock()
	if starting != nil {
		select {
		case <-starting:
		case <-time.After(maxStartupWait):
		}
	}
	releaseBrowser()
}

// Headers the browser sets for every request itself; never overridden.
var browserManagedHeaders = map[string]bool{
	"host": true, "content-length": true, "accept-encoding": true, "connection": true,
	"transfer-encoding": true, "keep-alive": true, "proxy-connection": true, "upgrade": true,
	"user-agent": true, // applied to the whole tab instead
}

// navigationOnlyHeader reports headers that describe a document load (as
// copied from a raw request: Accept: text/html, Sec-Fetch-Dest: document...).
// Sent on a script or image request they make Chrome refuse to load it, so
// they only go on the top-level navigation.
func navigationOnlyHeader(name string) bool {
	switch name {
	case "accept", "accept-language", "referer", "origin", "upgrade-insecure-requests",
		"cache-control", "pragma", "priority", "te", "content-type":
		return true
	}
	return strings.HasPrefix(name, "sec-")
}

// sameSite reports whether two hostnames belong to the same registrable
// domain (api.example.com and www.example.com do). IPs and single-label
// hosts (localhost) only match themselves.
func sameSite(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSuffix(a, ".")), strings.ToLower(strings.TrimSuffix(b, "."))
	if a == b {
		return true
	}
	if net.ParseIP(a) != nil || net.ParseIP(b) != nil || !strings.Contains(a, ".") || !strings.Contains(b, ".") {
		return false
	}
	ra, errA := publicsuffix.EffectiveTLDPlusOne(a)
	rb, errB := publicsuffix.EffectiveTLDPlusOne(b)
	return errA == nil && errB == nil && ra == rb
}

// headerRule decides which custom headers a request gets: everything on the
// top-level navigation to the target, the credential-style ones (Cookie,
// Authorization, X-...) on other requests to the same site, and nothing on
// third-party requests, so tokens given with -H or -r never reach CDNs or
// analytics hosts the page loads.
type headerRule struct {
	targetHost string
	custom     [][2]string // name (canonical), value
}

func (h headerRule) headersFor(e *fetch.EventRequestPaused) []*fetch.HeaderEntry {
	u, err := url.Parse(e.Request.URL)
	if err != nil || !sameSite(u.Hostname(), h.targetHost) {
		return nil
	}
	nav := e.ResourceType == network.ResourceTypeDocument && strings.EqualFold(u.Hostname(), h.targetHost)
	merged := map[string][2]string{} // lower name -> (name, value)
	for k, v := range e.Request.Headers {
		merged[strings.ToLower(k)] = [2]string{k, fmt.Sprint(v)}
	}
	added := false
	for _, kv := range h.custom {
		lower := strings.ToLower(kv[0])
		if !nav && navigationOnlyHeader(lower) {
			continue
		}
		merged[lower] = kv
		added = true
	}
	if !added {
		return nil
	}
	out := make([]*fetch.HeaderEntry, 0, len(merged))
	for _, kv := range merged {
		out = append(out, &fetch.HeaderEntry{Name: kv[0], Value: kv[1]})
	}
	return out
}

func HeadlessBrowser(link string, myOptions *opt.Options) string {
	browserOnce.Do(func() {
		if browserErr = startBrowser(myOptions); browserErr != nil && !errors.Is(browserErr, errShuttingDown) {
			browserMu.Lock()
			closed := browserClosed
			browserMu.Unlock()
			if !closed { // a failure caused by Ctrl+C isn't worth reporting
				gologger.Error().Msgf("Could not start headless Chrome: %s", browserErr)
			}
		}
	})
	if browserErr != nil {
		return ""
	}
	browserMu.Lock()
	parent, ua := browserCtx, browserUA
	running := browserCancel != nil
	browserMu.Unlock()
	if !running {
		return "" // shutting down
	}

	target, err := url.Parse(link)
	if err != nil {
		gologger.Warning().Msgf("Headless browser: bad URL %s: %s", link, err)
		return ""
	}
	rule := headerRule{targetHost: target.Hostname()}
	for _, head := range myOptions.CustomHeaders {
		key, value, err := parseHeader(head)
		if err != nil {
			gologger.Warning().Msgf("Skipping invalid header in headless mode: %s", err)
			continue
		}
		lower := strings.ToLower(key)
		if lower == "user-agent" {
			ua = value
			continue
		}
		if browserManagedHeaders[lower] {
			continue
		}
		rule.custom = append(rule.custom, [2]string{key, value})
	}

	tabCtx, cancelTab := chromedp.NewContext(parent)
	defer cancelTab()
	ctx, cancel := context.WithTimeout(tabCtx, 30*time.Second)
	defer cancel()

	actions := []chromedp.Action{emulation.SetUserAgentOverride(ua)}
	if len(rule.custom) > 0 {
		chromedp.ListenTarget(tabCtx, func(ev interface{}) {
			e, ok := ev.(*fetch.EventRequestPaused)
			if !ok {
				return
			}
			go func() {
				c := chromedp.FromContext(tabCtx)
				if c == nil || c.Target == nil {
					return
				}
				req := fetch.ContinueRequest(e.RequestID)
				if hdrs := rule.headersFor(e); hdrs != nil {
					req = req.WithHeaders(hdrs)
				}
				if err := req.Do(cdp.WithExecutor(tabCtx, c.Target)); err != nil {
					gologger.Debug().Msgf("continuing %s: %s", e.Request.URL, err)
				}
			}()
		})
		actions = append(actions, fetch.Enable())
	}

	var htmlContent string
	actions = append(actions,
		chromedp.Navigate(link),
		chromedp.WaitReady("body", chromedp.ByQuery),
		chromedp.Sleep(2*time.Second), // let scripts run
		chromedp.OuterHTML("html", &htmlContent),
	)
	if err := chromedp.Run(ctx, actions...); err != nil {
		gologger.Warning().Msgf("Headless browser failed for %s: %s", link, err)
		return ""
	}
	return htmlContent
}
