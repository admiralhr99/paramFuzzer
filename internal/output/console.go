package output

import (
	"fmt"

	"github.com/admiralhr99/paramFuzzer/v2/internal/config"

	"github.com/projectdiscovery/gologger"
)

const (
	colorReset = "\033[0m"
	colorGreen = "\033[32m"
	colorBlue  = "\033[34m"
)

func Unique(strSlice []string) []string {
	keys := make(map[string]bool)
	var list []string
	for _, entry := range strSlice {
		if _, value := keys[entry]; !value {
			keys[entry] = true
			if entry != "" {
				list = append(list, entry)
			}
		}
	}
	return list
}

func ShowBanner(version string, inputLength int, myOptions *config.Options) {
	if myOptions.SilentMode {
		return
	}
	var banner = `
  _____                           ______
 |  __ \                         |  ____|
 | |__) |_ _ _ __ __ _ _ __ ___  | |__ _   _ ___________ _ __
 |  ___/ _' | '__/ _' | '_ ' _ \ |  __| | | |_  /_  / _ \ '__|
 | |  | (_| | | | (_| | | | | | || |  | |_| |/ / / /  __/ |
 |_|   \__,_|_|  \__,_|_| |_| |_||_|   \__,_/___/___\___|_|

        by @admiralhr99                             v` + version

	gologger.Print().Msgf("%s\n", banner)

	if myOptions.OutputFile != "" {
		gologger.Info().Msgf("Output will be saved to: %s", myOptions.OutputFile)
	} else {
		gologger.Info().Msg("Output mode: Console (use -o filename.txt to save to file)")
	}

	switch inputLength {
	case 1:
		gologger.Info().Msg("Started processing single URL")
	case -1:
		gologger.Info().Msg("Started processing input (streaming mode)")
	default:
		gologger.Info().Msgf("Started processing %d URLs", inputLength)
	}

	if myOptions.CrawlMode {
		gologger.Info().Msg("Crawl mode enabled")
	}
	if myOptions.Headless {
		gologger.Info().Msg("Headless browser mode enabled")
	}
	if myOptions.ProxyUrl != "" {
		gologger.Info().Msgf("Using proxy: %s", myOptions.ProxyUrl)
	}
	if myOptions.ReportSusParams {
		gologger.Info().Msg("Suspicious parameter detection enabled")
	}

	gologger.Print().Msg("")
	if myOptions.OutputFile == "" {
		gologger.Info().Msg("Parameters found:")
		gologger.Print().Msg("")
	}
}

// FinalMessage prints the closing summary. unique is the number of distinct
// parameters that were collected.
func FinalMessage(options *config.Options, unique int) {
	if options.SilentMode {
		return
	}
	if options.OutputFile == "" {
		gologger.Info().Msgf("%sParameter discovery completed%s - results displayed above", colorGreen, colorReset)
		gologger.Info().Msg("Use -o filename.txt to save results to a file")
		return
	}
	if unique == 0 {
		gologger.Warning().Msg("No parameters found; no output file was written")
		return
	}
	gologger.Info().Msg(fmt.Sprintf("Parameter wordlist %ssuccessfully%s generated and saved to %s%s%s [%d unique parameters]",
		colorGreen, colorReset, colorBlue, options.OutputFile, colorReset, unique))
}

func CheckError(e error) {
	if e != nil {
		gologger.Fatal().Msg(e.Error())
	}
}
