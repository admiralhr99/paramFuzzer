package runner

import (
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/admiralhr99/paramFuzzer/v2/internal/config"
	"github.com/admiralhr99/paramFuzzer/v2/internal/crawl"
	"github.com/admiralhr99/paramFuzzer/v2/internal/fetch"
	"github.com/admiralhr99/paramFuzzer/v2/internal/input"
	"github.com/admiralhr99/paramFuzzer/v2/internal/output"
	"github.com/admiralhr99/paramFuzzer/v2/internal/parameters"
)

var contentTypeRe = regexp.MustCompile(`(?i)content-type\s*:\s*([\w\-/+.]+)`)

// Do extracts parameters from one input, each with its origin: the page it
// was found on (crawled pages included), or for offline files the URL on the
// first line or the file name.
func Do(inp input.Input, myOptions *config.Options) []parameters.Found {
	if inp.URL != "" {
		if myOptions.CrawlMode {
			return crawl.Run(inp.URL, myOptions)
		}
		var body, contentType string
		if myOptions.Headless {
			body = fetch.HeadlessBrowser(inp.URL, myOptions)
		} else {
			res, b := fetch.SendRequest(inp.URL, myOptions)
			body = b
			if res != nil {
				contentType = res.Header.Get("Content-Type")
			}
		}
		if myOptions.Delay > 0 {
			time.Sleep(time.Duration(myOptions.Delay) * time.Second)
		}
		names, trusted := parameters.Extract(inp.URL, body, contentType)
		return parameters.FoundAt(names, inp.URL, trusted)
	}

	// Offline file: if its first line is a URL (e.g. a saved request/response
	// with the URL on top), use it so its query parameters are picked up too.
	link := inp.Name
	firstLine, _, _ := strings.Cut(inp.Body, "\n")
	if firstLine = strings.TrimSpace(firstLine); input.IsUrl(firstLine) {
		link = firstLine
	}
	contentType := "NOT-FOUND"
	if m := contentTypeRe.FindStringSubmatch(inp.Body); m != nil {
		contentType = strings.ToLower(m[1])
	}
	names, trusted := parameters.Extract(link, inp.Body, contentType)
	return parameters.FoundAt(names, link, trusted)
}

// lengthOK applies -max-length, and -min-length except to names seen as real
// request parameters: ?q= or <input name="s"> must not be dropped just
// because the default minimum (2) is there to filter minified identifiers.
func lengthOK(f parameters.Found, o *config.Options) bool {
	if len(f.Name) > o.MaxLength || len(f.Name) == 0 {
		return false
	}
	return f.Trusted || len(f.Name) >= o.MinLength
}

func Start(channel <-chan input.Input, myOptions *config.Options, collector *Collector, wg *sync.WaitGroup) {
	defer wg.Done()

	for inp := range channel {
		for _, f := range Do(inp, myOptions) {
			if !lengthOK(f, myOptions) {
				continue
			}
			param := output.Parameter{Name: f.Name}
			if myOptions.IncludeOrigin {
				param.Origin = f.Origin
			}
			if myOptions.ReportSusParams {
				param.IsSus, param.SusType = parameters.IsSusParameter(f.Name)
			}
			collector.Add(param)
		}
	}
}
