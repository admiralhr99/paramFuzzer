package runner

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/admiralhr99/paramFuzzer/v2/internal/config"
	"github.com/admiralhr99/paramFuzzer/v2/internal/output"

	"github.com/projectdiscovery/gologger"
)

// Collector gathers parameters from all workers, prints each new one once,
// and writes the output file once at the end.
//
// Parameters are unique by name; with -include-origin they are unique by
// (name, origin), so every URL a parameter was seen on is listed.
type Collector struct {
	mu       sync.Mutex
	options  *config.Options
	seen     map[string]struct{}
	params   []output.Parameter
	out      *bufio.Writer
	finished bool
}

func NewCollector(options *config.Options, stdout io.Writer) *Collector {
	c := &Collector{options: options, seen: make(map[string]struct{})}
	// With --silent and -o the file is the only output.
	if !(options.SilentMode && options.OutputFile != "") {
		c.out = bufio.NewWriter(stdout)
	}
	return c
}

func (c *Collector) Add(p output.Parameter) {
	key := p.Name
	if c.options.IncludeOrigin {
		key += "\x00" + p.Origin
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.finished {
		return
	}
	if _, ok := c.seen[key]; ok {
		return
	}
	c.seen[key] = struct{}{}
	c.params = append(c.params, p)
	if c.out != nil {
		c.out.WriteString(c.format(p))
		c.out.WriteByte('\n')
		c.out.Flush() // keep output streaming for pipelines
	}
}

func (c *Collector) format(p output.Parameter) string {
	if c.options.JSONOutput {
		b, _ := json.Marshal(p)
		return string(b)
	}
	if c.options.SilentMode {
		if p.IsSus {
			return fmt.Sprintf("%s [%s]", p.Name, p.SusType)
		}
		return p.Name
	}
	line := p.Name
	if p.Origin != "" {
		line += fmt.Sprintf(" [origin: %s]", p.Origin)
	}
	if p.IsSus {
		line += fmt.Sprintf(" [suspicious: %s]", p.SusType)
	}
	return line
}

// Count returns the number of distinct parameters collected so far.
func (c *Collector) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.params)
}

// Finish stops collection, writes the output file(s) and prints the summary.
// It is safe to call more than once (e.g. from a signal handler); only the
// first call does anything. It returns the number of distinct parameters.
func (c *Collector) Finish() (int, error) {
	c.mu.Lock()
	if c.finished {
		n := len(c.params)
		c.mu.Unlock()
		return n, nil
	}
	c.finished = true
	if c.out != nil {
		c.out.Flush()
	}
	params := append([]output.Parameter(nil), c.params...)
	c.mu.Unlock()

	params = output.SortParameters(params, c.options.OutputSortOrder)

	if c.options.OutputFile != "" && len(params) > 0 {
		if err := output.ExportParameters(c.options.OutputFile, params, c.options.ExportFormat); err != nil {
			return len(params), err
		}
		if c.options.ReportSusParams {
			var sus []output.Parameter
			for _, p := range params {
				if p.IsSus {
					sus = append(sus, p)
				}
			}
			if len(sus) > 0 {
				ext := "." + strings.ToLower(c.options.ExportFormat)
				name := strings.TrimSuffix(c.options.OutputFile, ext) + "_suspicious" + ext
				if err := output.ExportParameters(name, sus, c.options.ExportFormat); err != nil {
					return len(params), err
				}
				if !c.options.SilentMode {
					gologger.Info().Msgf("Suspicious parameters saved to file: %s", name)
				}
			}
		}
	}

	if !c.options.SilentMode {
		sus := 0
		for _, p := range params {
			if p.IsSus {
				sus++
			}
		}
		gologger.Info().Msgf("Found %d total parameters", len(params))
		if c.options.ReportSusParams && sus > 0 {
			gologger.Info().Msgf("Found %d suspicious parameters (%.1f%%)", sus, float64(sus)/float64(len(params))*100)
		}
	}
	return len(params), nil
}
