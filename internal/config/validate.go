package config

import (
	"net/url"
	"os"
	"strings"

	errorutil "github.com/projectdiscovery/utils/errors"
)

// Validate checks the parsed flags for missing input and invalid combinations.
func Validate(options *Options) error {
	info, err := os.Stdin.Stat()
	stdinHasData := err == nil && (info.Mode()&os.ModeCharDevice) == 0

	if options.InputUrls == "" && options.InputDIR == "" && options.InputHttpRequest == "" && !stdinHasData {
		return errorutil.New("input is empty! Provide a URL, file, directory, or pipe data from stdin")
	}
	if options.InputDIR != "" && (options.InputUrls != "" || options.InputHttpRequest != "") {
		return errorutil.New("offline mode (-directory) cannot be combined with -url or -request")
	}
	if options.Thread <= 0 {
		return errorutil.New("number of threads (-thread) must be greater than 0")
	}
	if options.Delay < 0 {
		return errorutil.New("request delay (-delay) cannot be negative")
	}
	if options.MaxLength <= 0 {
		return errorutil.New("the maximum length (-max-length) must be greater than 0")
	}
	if options.MinLength < 0 {
		return errorutil.New("the minimum length (-min-length) cannot be negative")
	}
	if options.MinLength > options.MaxLength {
		return errorutil.New("the maximum length (-max-length) must not be smaller than the minimum length (-min-length)")
	}
	if options.CrawlMode && options.MaxDepth <= 0 && options.CrawlDuration <= 0 {
		return errorutil.New("crawl mode needs a positive -depth or -crawl-duration")
	}
	if options.InputDIR != "" && options.CrawlMode {
		return errorutil.New("crawl mode (-crawl) and offline mode (-directory) cannot be used together")
	}
	if options.InputDIR != "" && options.Headless {
		return errorutil.New("headless mode (-headless) and offline mode (-directory) cannot be used together")
	}
	if options.CrawlMode && (strings.ToUpper(options.RequestHttpMethod) != "GET" || options.RequestBody != "") {
		return errorutil.New("crawl mode (-crawl) works only with GET requests without a body")
	}
	if options.Headless && !options.CrawlMode && (strings.ToUpper(options.RequestHttpMethod) != "GET" || options.RequestBody != "") {
		return errorutil.New("headless mode (-headless) works only with GET requests without a body")
	}
	if options.ProxyUrl != "" {
		u, err := url.Parse(options.ProxyUrl)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return errorutil.New("the proxy URL (-proxy) is invalid")
		}
	}
	if options.CrawlMode && options.RateLimit <= 0 {
		return errorutil.New("the crawl rate limit (-rate-limit) must be greater than 0")
	}
	switch strings.ToLower(options.FieldScope) {
	case "rdn", "fqdn", "dn":
	default:
		return errorutil.New("unsupported field scope (-field-scope): use rdn, fqdn or dn")
	}
	switch strings.ToLower(options.ExportFormat) {
	case "txt", "csv", "json":
	default:
		return errorutil.New("unsupported output format (-format): use txt, csv or json")
	}
	switch strings.ToLower(options.OutputSortOrder) {
	case "alpha", "length", "sus", "none":
	default:
		return errorutil.New("unsupported sort order (-sort): use alpha, length, sus or none")
	}
	switch strings.ToLower(options.RequestScheme) {
	case "", "http", "https":
	default:
		return errorutil.New("unsupported scheme (-scheme): use http or https")
	}
	return nil
}
