package config

import (
	"time"

	"github.com/projectdiscovery/goflags"
)

type Options struct {
	InputUrls          string
	InputDIR           string
	Thread             int
	Delay              int
	CrawlMode          bool
	MaxDepth           int
	CrawlDuration      time.Duration
	Headless           bool
	CustomHeaders      goflags.StringSlice
	OutputFile         string
	MaxLength          int
	MinLength          int
	DisableUpdateCheck bool
	RequestHttpMethod  string
	RequestBody        string
	InputHttpRequest   string
	RequestScheme      string // scheme for -r when the request line has no absolute URL
	RawRequestURL      string // target URL parsed from the -r file
	ProxyUrl           string
	SilentMode         bool
	ReportSusParams    bool   // report suspicious parameters
	OutputSortOrder    string // alpha, length, sus or none
	ExportFormat       string // txt, csv or json
	IncludeOrigin      bool   // include parameter origin in output
	JSONOutput         bool   // print JSON lines to stdout
	Version            bool   // print the version and exit
	RateLimit          int    // crawl: max requests per second
	FieldScope         string // crawl: rdn, fqdn or dn
	CrawlScope         goflags.StringSlice
	CrawlOutScope      goflags.StringSlice
}
