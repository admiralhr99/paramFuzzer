package utils

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Parameter represents a discovered parameter with metadata
type Parameter struct {
	Name    string `json:"name"`
	Origin  string `json:"origin,omitempty"`
	IsSus   bool   `json:"is_suspicious"`
	SusType string `json:"suspicious_type,omitempty"`
}

// Found is a parameter name and the URL (or file) it was found on.
type Found struct {
	Name   string
	Origin string
	// Trusted names were seen as real request parameters (a query string,
	// form field or request body), not guessed from code; -min-length
	// doesn't drop them.
	Trusted bool
}

// FoundAt pairs every name with the same origin; names in trusted (may be
// nil) are marked Trusted.
func FoundAt(names []string, origin string, trusted map[string]bool) []Found {
	out := make([]Found, 0, len(names))
	for _, n := range names {
		out = append(out, Found{Name: n, Origin: origin, Trusted: trusted[n]})
	}
	return out
}

// ExportParameters exports parameters to a file in the specified format
func ExportParameters(filename string, params []Parameter, format string) error {
	if filename == "" {
		return nil
	}

	switch strings.ToLower(format) {
	case "txt":
		return exportAsTxt(filename, params)
	case "csv":
		return exportAsCsv(filename, params)
	case "json":
		return exportAsJson(filename, params)
	default:
		return fmt.Errorf("unsupported export format: %s", format)
	}
}

// createBuffered creates filename and returns a buffered writer plus a
// function that flushes and closes it, reporting the first error.
func createBuffered(filename string) (*bufio.Writer, func() error, error) {
	file, err := os.Create(filename)
	if err != nil {
		return nil, nil, err
	}
	w := bufio.NewWriter(file)
	done := func() error {
		ferr := w.Flush()
		cerr := file.Close()
		if ferr != nil {
			return ferr
		}
		return cerr
	}
	return w, done, nil
}

// exportAsTxt exports parameters as plain text
func exportAsTxt(filename string, params []Parameter) error {
	w, done, err := createBuffered(filename)
	if err != nil {
		return err
	}
	for _, param := range params {
		line := param.Name
		if param.Origin != "" {
			line += fmt.Sprintf(" [origin: %s]", param.Origin)
		}
		if param.IsSus {
			line += fmt.Sprintf(" [suspicious: %s]", param.SusType)
		}
		w.WriteString(line)
		w.WriteByte('\n')
	}
	return done()
}

// exportAsCsv exports parameters as CSV
func exportAsCsv(filename string, params []Parameter) error {
	w, done, err := createBuffered(filename)
	if err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	cw.Write([]string{"Parameter", "Origin", "Is_Suspicious", "Suspicious_Type"})
	for _, param := range params {
		cw.Write([]string{param.Name, param.Origin, strconv.FormatBool(param.IsSus), param.SusType})
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		done()
		return err
	}
	return done()
}

// exportAsJson exports parameters as JSON
func exportAsJson(filename string, params []Parameter) error {
	w, done, err := createBuffered(filename)
	if err != nil {
		return err
	}
	if params == nil {
		params = []Parameter{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(params); err != nil {
		done()
		return err
	}
	return done()
}

// SortParameters sorts parameters according to the specified order
func SortParameters(params []Parameter, order string) []Parameter {
	switch strings.ToLower(order) {
	case "alpha":
		sort.SliceStable(params, func(i, j int) bool {
			return params[i].Name < params[j].Name
		})
	case "length":
		sort.SliceStable(params, func(i, j int) bool {
			return len(params[i].Name) < len(params[j].Name)
		})
	case "sus":
		sort.SliceStable(params, func(i, j int) bool {
			if params[i].IsSus && !params[j].IsSus {
				return true
			}
			if !params[i].IsSus && params[j].IsSus {
				return false
			}
			return params[i].Name < params[j].Name
		})
	}
	return params
}
