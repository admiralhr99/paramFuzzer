package active

import (
	"errors"
	"sync"
	"sync/atomic"

	"github.com/admiralhr99/paramFuzzer/funcs/opt"
	"github.com/admiralhr99/paramFuzzer/funcs/parameters"
	"github.com/admiralhr99/paramFuzzer/funcs/utils"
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
func resultParams(r output.Result) []string {
	resp := r.Response
	params := parameters.Find(r.Request.URL, resp.Body, resp.Resp.Header.Get("Content-Type"))
	params = append(params, parameters.BodyKeys(r.Request.Body)...)
	for _, form := range resp.Forms {
		params = append(params, form.Parameters...)
		params = append(params, parameters.QueryStringKey(form.Action)...)
	}
	for _, xhr := range resp.XhrRequests {
		params = append(params, parameters.QueryStringKey(xhr.URL)...)
		params = append(params, parameters.BodyKeys(xhr.Body)...)
	}
	return parameters.CleanParameterList(params)
}

// SimpleCrawl crawls link and returns the parameters of every page, each
// with the page it came from.
func SimpleCrawl(link string, myOptions *opt.Options) []utils.Found {
	var (
		mu        sync.Mutex
		allParams []utils.Found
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
		BodyReadSize:     MaxBodySize,
		DisableRedirects: false,
		RateLimit:        myOptions.RateLimit,
		Strategy:         "depth-first",
		Proxy:            myOptions.ProxyUrl,
		OnResult: func(result output.Result) {
			if !result.HasResponse() || result.Request == nil {
				return
			}
			found := utils.FoundAt(resultParams(result), result.Request.URL)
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
