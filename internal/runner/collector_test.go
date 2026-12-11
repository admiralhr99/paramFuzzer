package runner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/admiralhr99/paramFuzzer/v2/internal/config"
	"github.com/admiralhr99/paramFuzzer/v2/internal/input"
	"github.com/admiralhr99/paramFuzzer/v2/internal/output"
	"github.com/admiralhr99/paramFuzzer/v2/internal/parameters"
)

func TestCollectorConcurrentExport(t *testing.T) {
	out := filepath.Join(t.TempDir(), "params.json")
	options := &config.Options{OutputFile: out, ExportFormat: "json", OutputSortOrder: "alpha", SilentMode: true}
	var stdout bytes.Buffer
	c := NewCollector(options, &stdout)

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				c.Add(output.Parameter{Name: fmt.Sprintf("param%d", i%50)})
			}
		}(w)
	}
	wg.Wait()

	n, err := c.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if n != 50 {
		t.Fatalf("unique = %d, want 50", n)
	}
	if stdout.Len() != 0 {
		t.Fatal("--silent with -o must not print to stdout")
	}
	var got []output.Parameter
	b, _ := os.ReadFile(out)
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, b)
	}
	if len(got) != 50 || got[0].Name != "param0" {
		t.Fatalf("got %d params, first %q", len(got), got[0].Name)
	}
	// Finish is idempotent and Add after Finish is ignored.
	c.Add(output.Parameter{Name: "late"})
	if n2, _ := c.Finish(); n2 != 50 {
		t.Fatalf("second Finish = %d", n2)
	}
}

func TestCollectorOriginAndConsole(t *testing.T) {
	options := &config.Options{IncludeOrigin: true, OutputSortOrder: "alpha", ExportFormat: "txt"}
	var stdout bytes.Buffer
	c := NewCollector(options, &stdout)
	c.Add(output.Parameter{Name: "id", Origin: "https://a.test/"})
	c.Add(output.Parameter{Name: "id", Origin: "https://a.test/"})
	c.Add(output.Parameter{Name: "id", Origin: "https://b.test/"})
	if n, _ := c.Finish(); n != 2 {
		t.Fatalf("with -include-origin each (name, origin) pair is kept once; got %d", n)
	}
	if strings.Count(stdout.String(), "\n") != 2 || !strings.Contains(stdout.String(), "id [origin: https://b.test/]") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestDoOfflineOrigin(t *testing.T) {
	options := &config.Options{}
	found := Do(input.Input{Name: "resp1.txt", Body: "https://t.test/page?token=1\nContent-Type: text/html\n\n<input name=\"email\">"}, options)
	var names []string
	for _, f := range found {
		if f.Origin != "https://t.test/page?token=1" {
			t.Fatalf("origin = %q", f.Origin)
		}
		names = append(names, f.Name)
	}
	got := strings.Join(names, ",")
	if !strings.Contains(got, "token") || !strings.Contains(got, "email") {
		t.Fatalf("params = %s", got)
	}
}

func TestCollectorJSONLines(t *testing.T) {
	options := &config.Options{JSONOutput: true, ReportSusParams: true, OutputSortOrder: "alpha", ExportFormat: "txt"}
	var stdout bytes.Buffer
	c := NewCollector(options, &stdout)
	c.Add(output.Parameter{Name: "redirect_url", IsSus: true, SusType: "JS_NAVIGATION"})
	c.Add(output.Parameter{Name: "page"})
	c.Finish()
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("stdout = %q", stdout.String())
	}
	var p output.Parameter
	if err := json.Unmarshal([]byte(lines[0]), &p); err != nil || p.Name != "redirect_url" || p.SusType != "JS_NAVIGATION" {
		t.Fatalf("line %q -> %+v (%v)", lines[0], p, err)
	}
}

func TestLengthOKKeepsTrustedShortNames(t *testing.T) {
	o := &config.Options{MinLength: 2, MaxLength: 30}
	cases := []struct {
		f    parameters.Found
		want bool
	}{
		{parameters.Found{Name: "q", Trusted: true}, true},
		{parameters.Found{Name: "e"}, false},
		{parameters.Found{Name: "ab"}, true},
		{parameters.Found{Name: strings.Repeat("x", 31), Trusted: true}, false},
		{parameters.Found{Name: "", Trusted: true}, false},
	}
	for _, c := range cases {
		if got := lengthOK(c.f, o); got != c.want {
			t.Errorf("lengthOK(%+v) = %v, want %v", c.f, got, c.want)
		}
	}
}
