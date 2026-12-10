package run

import (
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/admiralhr99/paramFuzzer/funcs/active"
	"github.com/admiralhr99/paramFuzzer/funcs/opt"
	"github.com/admiralhr99/paramFuzzer/funcs/parameters"
	"github.com/admiralhr99/paramFuzzer/funcs/utils"
	"github.com/admiralhr99/paramFuzzer/funcs/validate"
)

var contentTypeRe = regexp.MustCompile(`(?i)content-type\s*:\s*([\w\-/+.]+)`)

// Do extracts parameters from one input and returns them with the origin
// (the URL, or for offline files the URL on the first line or the file name).
func Do(inp utils.Input, myOptions *opt.Options) ([]string, string) {
	if inp.URL != "" {
		if myOptions.CrawlMode {
			return active.SimpleCrawl(inp.URL, myOptions), inp.URL
		}
		var body, contentType string
		if myOptions.Headless {
			body = active.HeadlessBrowser(inp.URL, myOptions)
		} else {
			res, b := active.SendRequest(inp.URL, myOptions)
			body = b
			if res != nil {
				contentType = res.Header.Get("Content-Type")
			}
		}
		if myOptions.Delay > 0 {
			time.Sleep(time.Duration(myOptions.Delay) * time.Second)
		}
		return parameters.Find(inp.URL, body, contentType), inp.URL
	}

	// Offline file: if its first line is a URL (e.g. a saved request/response
	// with the URL on top), use it so its query parameters are picked up too.
	link := inp.Name
	firstLine, _, _ := strings.Cut(inp.Body, "\n")
	if firstLine = strings.TrimSpace(firstLine); validate.IsUrl(firstLine) {
		link = firstLine
	}
	contentType := "NOT-FOUND"
	if m := contentTypeRe.FindStringSubmatch(inp.Body); m != nil {
		contentType = strings.ToLower(m[1])
	}
	return parameters.Find(link, inp.Body, contentType), link
}

func Start(channel <-chan utils.Input, myOptions *opt.Options, collector *Collector, wg *sync.WaitGroup) {
	defer wg.Done()

	for inp := range channel {
		found, origin := Do(inp, myOptions)
		for _, p := range utils.Unique(found) {
			if len(p) > myOptions.MaxLength || len(p) < myOptions.MinLength {
				continue
			}
			param := utils.Parameter{Name: p}
			if myOptions.IncludeOrigin {
				param.Origin = origin
			}
			if myOptions.ReportSusParams {
				param.IsSus, param.SusType = parameters.IsSusParameter(p)
			}
			collector.Add(param)
		}
	}
}
