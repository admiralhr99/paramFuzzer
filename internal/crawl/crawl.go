package crawl

import (
	"errors"
	"sync"
	"sync/atomic"

	"github.com/admiralhr99/paramFuzzer/v2/internal/fetch"

	"github.com/admiralhr99/paramFuzzer/v2/internal/config"
	"github.com/admiralhr99/paramFuzzer/v2/internal/parameters"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/engine"
	"github.com/projectdiscovery/katana/pkg/engine/hybrid"
	"github.com/projectdiscovery/katana/pkg/engine/standard"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
)

// quietWriter replaces katana's standard writer, which prints every crawled
// URL to stdout. It keeps the extension filter so OnResult only sees results
// katana would have reported.
type quietWriter struct {
	opts  *types.CrawlerOptions
	count atomic.Int64
}

func (w *quietWriter) Close() error { return nil }

func (w *quietWriter) WriteErr(*output.Error) error { return nil }

func (w *quietWriter) GetResultCount() int64 { return w.count.Load() }

func (w *quietWriter) Write(r *output.Result) error {
	if r == nil || r.Request == nil {
		return errors.New("empty result")
	}
	if !w.opts.ValidatePath(r.Request.URL) {
		return errors.New("filtered by extension")
	}
	w.count.Add(1)
	return nil
}

// resultParams collects parameters from everything katana saw for one page:
// the response body, the request (URL and body, e.g. a submitted form), the
// forms katana parsed and, in headless mode, the XHR requests the page made.
// Names from requests and forms are reported as trusted (real parameters).
func resultParams(r output.Result) ([]string, map[string]bool) {
	resp := r.Response
	contentType := ""
	if resp.Resp != nil { // the caller checks HasResponse(), which covers this; kept for safety
		contentType = resp.Resp.Header.Get("Content-Type")
	}
	params, trusted := parameters.Extract(r.Request.URL, resp.Body, contentType)
	var seen []string
	seen = append(seen, parameters.BodyKeys(r.Request.Body)...)
	for _, form := range resp.Forms {
		seen = append(seen, form.Parameters...)
		seen = append(seen, parameters.QueryStringKey(form.Action)...)
	}
	for _, xhr := range resp.XhrRequests {
		seen = append(seen, parameters.QueryStringKey(xhr.URL)...)
		seen = append(seen, parameters.BodyKeys(xhr.Body)...)
	}
	var extra []string
	for _, n := range seen {
		for _, c := range parameters.CleanRequestParameter(n) {
			trusted[c] = true
			extra = append(extra, c)
		}
	}
	return parameters.MergeNames(params, extra), trusted
}

// perCrawlerRate splits -rate-limit across the -thread workers: each worker
// runs its own katana crawler, so passing -rl to each would multiply it.
func perCrawlerRate(o *config.Options) int {
	threads := o.Thread
	if threads < 1 {
		threads = 1
	}
	if r := o.RateLimit / threads; r > 0 {
		return r
	}
	return 1
}

// SimpleCrawl crawls link and returns the parameters of every page, each
// with the page it came from.
func Run(link string, myOptions *config.Options) []parameters.Found {
	var (
		mu        sync.Mutex
		allParams []parameters.Found
	)
	options := &types.Options{
		MaxDepth:               myOptions.MaxDepth,
		ScrapeJSResponses:      true,
		ScrapeJSLuiceResponses: true,
		CrawlDuration:          myOptions.CrawlDuration,
		Timeout:                10,
		Retries:                1,
		Concurrency:            10,
		Parallelism:            10,
		FormExtraction:         true,
		XhrExtraction:          myOptions.Headless,
		Headless:               myOptions.Headless,
		UseInstalledChrome:     myOptions.Headless, // same Chrome the -hl mode uses; no download
		ShowBrowser:            false,
		HeadlessNoSandbox:      true,
		HeadlessNoIncognito:    false,
		TlsImpersonate:         false,
		CustomHeaders:          myOptions.CustomHeaders,
		IgnoreQueryParams:      false,
		Delay:                  myOptions.Delay,
		Scope:                  myOptions.CrawlScope,
		OutOfScope:             myOptions.CrawlOutScope,
		NoScope:                false,
		DisplayOutScope:        false,
		KnownFiles:             "all",
		ExtensionFilter: []string{
			".css", ".jpg", ".jpeg", ".png", ".svg", ".img", ".gif", ".exe", ".mp4", ".flv", ".pdf", ".doc", ".ogv", ".webm", ".wmv",
			".webp", ".mov", ".mp3", ".m4a", ".m4p", ".ppt", ".pptx", ".scss", ".tif", ".tiff", ".ttf", ".otf", ".woff", ".woff2", ".bmp",
			".ico", ".eot", ".htc", ".swf", ".rtf", ".image", ".rf"},
		Silent:           true,
		FieldScope:       myOptions.FieldScope,
		BodyReadSize:     fetch.MaxBodySize,
		DisableRedirects: false,
		RateLimit:        perCrawlerRate(myOptions),
		Strategy:         "depth-first",
		Proxy:            myOptions.ProxyUrl,
		OnResult: func(result output.Result) {
			if !result.HasResponse() || result.Request == nil {
				return
			}
			names, trusted := resultParams(result)
			found := parameters.FoundAt(names, result.Request.URL, trusted)
			mu.Lock()
			allParams = append(allParams, found...)
			mu.Unlock()
		},
	}

	crawlerOptions, err := types.NewCrawlerOptions(options)
	if err != nil {
		gologger.Warning().Msgf("Could not set up crawler for %s: %s", link, err)
		return nil
	}
	defer crawlerOptions.Close()
	if crawlerOptions.OutputWriter != nil {
		crawlerOptions.OutputWriter.Close()
	}
	crawlerOptions.OutputWriter = &quietWriter{opts: crawlerOptions}

	var crawler engine.Engine
	if myOptions.Headless {
		crawler, err = hybrid.New(crawlerOptions)
		if err != nil {
			gologger.Warning().Msgf("Headless crawler unavailable (%s); falling back to the standard crawler", err)
		}
	}
	if crawler == nil {
		crawler, err = standard.New(crawlerOptions)
		if err != nil {
			gologger.Warning().Msgf("Could not start crawler for %s: %s", link, err)
			return nil
		}
	}
	defer crawler.Close()

	if err := crawler.Crawl(link); err != nil {
		gologger.Warning().Msgf("Could not crawl %s: %s", link, err)
	}

	mu.Lock()
	defer mu.Unlock()
	return allParams
}
