package utils

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/admiralhr99/paramFuzzer/v2/funcs/opt"
	"github.com/admiralhr99/paramFuzzer/v2/funcs/validate"
	"github.com/projectdiscovery/gologger"
)

const (
	// MaxLineLength is the longest input line accepted; longer lines are skipped.
	MaxLineLength = 1024 * 1024
	// ChannelBufferSize sets the buffered channel size
	ChannelBufferSize = 1000
	// largeFileWarning is the size above which offline files trigger a warning.
	largeFileWarning = 100 * 1024 * 1024
)

// Input is one unit of work: either a URL to fetch, or an offline file whose
// content is already known.
type Input struct {
	URL  string // set for online targets
	Name string // offline: file name
	Body string // offline: file content
}

// StdinHasData reports whether stdin is a pipe or file rather than a terminal.
func StdinHasData() bool {
	info, err := os.Stdin.Stat()
	return err == nil && (info.Mode()&os.ModeCharDevice) == 0
}

func GetInput(options *opt.Options) chan Input {
	stdinHasData := StdinHasData()
	channel := make(chan Input, ChannelBufferSize)

	go func() {
		defer close(channel)

		switch {
		case options.InputUrls != "":
			processInput(options.InputUrls, channel)
		case options.InputDIR != "":
			processDirectory(options.InputDIR, channel)
		case options.RawRequestURL != "":
			channel <- Input{URL: options.RawRequestURL}
		case stdinHasData:
			gologger.Info().Msg("Reading from stdin...")
			processReader(os.Stdin, channel, "stdin")
		}
	}()

	return channel
}

// processInput handles single URL or file input
func processInput(input string, channel chan<- Input) {
	input = strings.TrimSpace(input)

	if validate.IsUrl(input) {
		gologger.Info().Msgf("Processing URL: %s", input)
		channel <- Input{URL: input}
		return
	}

	gologger.Info().Msgf("Processing file: %s", input)
	file, err := os.Open(input)
	if err != nil {
		if os.IsNotExist(err) {
			gologger.Fatal().Msgf("File '%s' does not exist", input)
		}
		gologger.Fatal().Msgf("Error opening file '%s': %v", input, err)
	}
	defer file.Close()

	processReader(file, channel, input)
}

// processReader reads URLs line by line. Lines that aren't http(s) URLs or
// point to static files are skipped; overlong lines are skipped too instead of
// aborting the whole input.
func processReader(reader io.Reader, channel chan<- Input, source string) {
	br := bufio.NewReaderSize(reader, 64*1024)
	lineCount, validCount, skipped := 0, 0, 0
	var buf []byte

	for {
		buf = buf[:0]
		tooLong := false
		var err error
		for {
			var frag []byte
			frag, err = br.ReadSlice('\n')
			if !tooLong {
				if len(buf)+len(frag) > MaxLineLength {
					tooLong = true
					buf = buf[:0]
				} else {
					buf = append(buf, frag...)
				}
			}
			if !errors.Is(err, bufio.ErrBufferFull) {
				break
			}
		}

		if tooLong {
			lineCount++
			gologger.Warning().Msgf("Skipping line %d of %s: longer than %d bytes", lineCount, source, MaxLineLength)
		} else if line := strings.TrimSpace(string(buf)); line != "" {
			lineCount++
			if u := processLine(line); u != "" {
				channel <- Input{URL: u}
				validCount++
			} else {
				skipped++
				gologger.Debug().Msgf("Skipping input line %d (not an http(s) URL or a static file): %s", lineCount, line)
			}
			if lineCount%10000 == 0 {
				gologger.Info().Msgf("Processed %d lines from %s (%d valid URLs)", lineCount, source, validCount)
			}
		}

		if err != nil {
			if err != io.EOF {
				gologger.Error().Msgf("Error reading from %s: %v", source, err)
			}
			break
		}
	}

	if skipped > 0 {
		gologger.Warning().Msgf("Skipped %d lines from %s that are not http(s) URLs or point to static files", skipped, source)
	}
	if lineCount > 0 {
		gologger.Info().Msgf("Finished processing %s: %d total lines, %d valid URLs", source, lineCount, validCount)
	}
}

// processDirectory sends every file under directory as offline input.
func processDirectory(directory string, channel chan<- Input) {
	if _, err := os.Stat(directory); err != nil {
		gologger.Fatal().Msgf("Cannot access directory %s: %v", directory, err)
	}

	gologger.Info().Msgf("Processing directory: %s", directory)

	err := filepath.WalkDir(directory, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			gologger.Warning().Msgf("Error accessing %s: %v", path, err)
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Size() > largeFileWarning {
			gologger.Warning().Msgf("File %s is very large (%d MB)", path, info.Size()/1024/1024)
		}
		dat, err := os.ReadFile(path)
		if err != nil {
			gologger.Warning().Msgf("Cannot read file %s: %v", path, err)
			return nil
		}
		channel <- Input{Name: d.Name(), Body: string(dat)}
		return nil
	})
	if err != nil {
		gologger.Fatal().Msgf("Error walking directory: %v", err)
	}
}

// processLine returns the URL to scan, or "" when the line should be skipped.
func processLine(line string) string {
	line = strings.TrimSpace(line)
	if !validate.IsUrl(line) {
		return ""
	}
	if filtered := validate.Clear([]string{line}); len(filtered) > 0 {
		return filtered[0]
	}
	return ""
}

// GetInputEstimate returns estimated count for progress (optional)
func GetInputEstimate(options *opt.Options) int {
	if options.RawRequestURL != "" {
		return 1
	}
	if options.InputUrls != "" && validate.IsUrl(strings.TrimSpace(options.InputUrls)) {
		return 1
	}
	return -1
}
