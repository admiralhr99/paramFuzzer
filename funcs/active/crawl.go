package active

import (
	"errors"
	"sync"

	"github.com/admiralhr99/paramFuzzer/funcs/opt"
	"github.com/admiralhr99/paramFuzzer/funcs/parameters"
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
	opts *types.CrawlerOptions
}

func (w quietWriter) Close() error { return nil }

func (w quietWriter) WriteErr(*output.Error) error { return nil }

func (w quietWriter) Write(r *output.Result) error {
	if r == nil || r.Request == nil {
		return errors.New("empty result")
	}
	if !w.opts.ValidatePath(r.Request.URL) {
		return errors.New("filtered by extension")
	}
	return nil
}

func SimpleCrawl(link string, myOptions *opt.Options) []string {
	var (
		mu        sync.Mutex
		allParams []string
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
		Headless:               myOptions.Headless,
		UseInstalledChrome:     myOptions.Headless, // same Chrome the -hl mode uses; no download
		ShowBrowser:            false,
		HeadlessNoSandbox:      true,
		HeadlessNoIncognito:    false,
		TlsImpersonate:         false,
		CustomHeaders:          myOptions.CustomHeaders,
		IgnoreQueryParams:      false,
		Delay:                  myOptions.Delay,
		NoScope:                false,
		DisplayOutScope:        false,
		KnownFiles:             "all",
		ExtensionFilter: []string{
			".css", ".jpg", ".jpeg", ".png", ".svg", ".img", ".gif", ".exe", ".mp4", ".flv", ".pdf", ".doc", ".ogv", ".webm", ".wmv",
			".webp", ".mov", ".mp3", ".m4a", ".m4p", ".ppt", ".pptx", ".scss", ".tif", ".tiff", ".ttf", ".otf", ".woff", ".woff2", ".bmp",
			".ico", ".eot", ".htc", ".swf", ".rtf", ".image", ".rf"},
		Silent:           true,
		FieldScope:       "rdn",
		BodyReadSize:     MaxBodySize,
		DisableRedirects: false,
		RateLimit:        150,
		Strategy:         "depth-first",
		Proxy:            myOptions.ProxyUrl,
		OnResult: func(result output.Result) {
			if !result.HasResponse() || result.Request == nil {
				return
			}
			found := parameters.Find(result.Request.URL, result.Response.Body, result.Response.Resp.Header.Get("Content-Type"))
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
	crawlerOptions.OutputWriter = quietWriter{opts: crawlerOptions}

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
