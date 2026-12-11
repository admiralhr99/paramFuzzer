package main

import (
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/admiralhr99/paramFuzzer/v2/internal/config"
	"github.com/admiralhr99/paramFuzzer/v2/internal/fetch"
	"github.com/admiralhr99/paramFuzzer/v2/internal/input"
	"github.com/admiralhr99/paramFuzzer/v2/internal/output"
	"github.com/admiralhr99/paramFuzzer/v2/internal/runner"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
)

var myOptions = &config.Options{}

const (
	VERSION = "2.4.3"
)

func ReadFlags() *goflags.FlagSet {
	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription("Find All Parameters")

	createGroup(flagSet, "input", "Input",
		flagSet.StringVarP(&myOptions.InputUrls, "url", "u", "", "Input [Filename | URL with http/https] (stdin can also be used for input)"),
		flagSet.StringVarP(&myOptions.InputDIR, "directory", "dir", "", "Stored requests/responses files directory path (offline)"),
		flagSet.StringVarP(&myOptions.InputHttpRequest, "request", "r", "", "File containing the raw http request (with -u, used as a template for every URL)"),
		flagSet.StringVar(&myOptions.RequestScheme, "scheme", "", "Scheme for -r when the request line is a path: http or https (default: https, or http for port 80)"),
	)

	createGroup(flagSet, "rate-limit", "Rate-Limit",
		flagSet.IntVarP(&myOptions.Thread, "thread", "t", 1, "Number of Threads [Number]"),
		flagSet.IntVarP(&myOptions.Delay, "delay", "rd", 0, "Request delay between each request in seconds"),
	)

	createGroup(flagSet, "configs", "Configurations",
		flagSet.BoolVarP(&myOptions.CrawlMode, "crawl", "c", false, "Crawl pages to extract their parameters"),
		flagSet.IntVarP(&myOptions.MaxDepth, "depth", "d", 2, "maximum depth to crawl"),
		flagSet.DurationVarP(&myOptions.CrawlDuration, "crawl-duration", "ct", 0, "maximum duration to crawl the target"),
		flagSet.IntVarP(&myOptions.RateLimit, "rate-limit", "rl", 150, "crawl: maximum requests to send per second"),
		flagSet.StringVarP(&myOptions.FieldScope, "field-scope", "fs", "rdn", "crawl: scope field (rdn, fqdn, dn)"),
		flagSet.StringSliceVarP(&myOptions.CrawlScope, "crawl-scope", "cs", nil, "crawl: in-scope URL regex (repeatable)", goflags.StringSliceOptions),
		flagSet.StringSliceVarP(&myOptions.CrawlOutScope, "crawl-out-scope", "cos", nil, "crawl: out-of-scope URL regex (repeatable)", goflags.StringSliceOptions),
		flagSet.BoolVarP(&myOptions.Headless, "headless", "hl", false, "Discover parameters with headless browser (with -c: headless crawling)"),
		flagSet.VarP(&myOptions.CustomHeaders, "header", "H", "Header `\"Name: Value\"`, separated by colon. Multiple -H flags are accepted."),
		flagSet.StringVarP(&myOptions.RequestHttpMethod, "method", "X", "GET", "HTTP method to use"),
		flagSet.StringVarP(&myOptions.RequestBody, "body", "b", "", "POST data"),
		flagSet.StringVarP(&myOptions.ProxyUrl, "proxy", "x", "", "Proxy URL (SOCKS5 or HTTP). For example: http://127.0.0.1:8080 or socks5://127.0.0.1:8080"),
	)

	createGroup(flagSet, "output", "Output",
		flagSet.StringVarP(&myOptions.OutputFile, "output", "o", "", "File to write output to (default: console output)"),
		flagSet.IntVarP(&myOptions.MaxLength, "max-length", "xl", 30, "Maximum length of words"),
		flagSet.IntVarP(&myOptions.MinLength, "min-length", "nl", 2, "Minimum length of words (1 keeps names like q)"),
		flagSet.BoolVar(&myOptions.SilentMode, "silent", false, "Disables the banner and verbose output"),
		flagSet.BoolVar(&myOptions.ReportSusParams, "sus", false, "Identify and report suspicious parameters"),
		flagSet.StringVar(&myOptions.OutputSortOrder, "sort", "alpha", "Sort parameters in the output file: alpha, length, sus or none"),
		flagSet.StringVar(&myOptions.ExportFormat, "format", "txt", "Output format: txt, csv, or json"),
		flagSet.BoolVar(&myOptions.IncludeOrigin, "include-origin", false, "Include parameter origin in output"),
		flagSet.BoolVarP(&myOptions.JSONOutput, "json", "j", false, "Print parameters to stdout as JSON lines"),
		flagSet.BoolVar(&myOptions.Version, "version", false, "Show version and exit"),
	)

	err := flagSet.Parse()
	output.CheckError(err)

	return flagSet
}

func main() {
	_ = ReadFlags()
	if myOptions.Version {
		gologger.Info().Msgf("paramFuzzer %s", VERSION)
		return
	}
	// gologger ranks Warning above Info, so its default maximum (Info) drops
	// every warning: failed requests, bad headers, the Ctrl+C notice.
	if myOptions.SilentMode {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelError)
	} else {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	}

	// Parse -r first: the method/body it carries take part in validation.
	if myOptions.InputHttpRequest != "" {
		output.CheckError(input.ParseHttpRequest(myOptions))
	}
	output.CheckError(config.Validate(myOptions))

	channel := input.GetInput(myOptions)
	output.ShowBanner(VERSION, input.GetInputEstimate(myOptions), myOptions)

	collector := runner.NewCollector(myOptions, os.Stdout)

	// Ctrl+C: keep what was found so far instead of losing it.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigs
		interrupted.Store(true)
		gologger.Warning().Msg("Interrupted, saving results collected so far")
		finish(collector)
		os.Exit(130)
	}()

	var wg sync.WaitGroup
	for i := 0; i < myOptions.Thread; i++ {
		wg.Add(1)
		go runner.Start(channel, myOptions, collector, &wg)
	}
	wg.Wait()

	signal.Stop(sigs)
	finish(collector)
	// Workers return quickly once Ctrl+C closes the browser, so main can get
	// here before the handler's os.Exit(130): exit with the same status.
	if interrupted.Load() {
		os.Exit(130)
	}
}

var interrupted atomic.Bool

var finishOnce sync.Once

func finish(collector *runner.Collector) {
	finishOnce.Do(func() {
		fetch.Shutdown()
		unique, err := collector.Finish()
		output.CheckError(err)
		output.FinalMessage(myOptions, unique)
	})
}

func createGroup(flagSet *goflags.FlagSet, groupName, description string, flags ...*goflags.FlagData) {
	flagSet.SetGroup(groupName, description)
	for _, currentFlag := range flags {
		currentFlag.Group(groupName)
	}
}
