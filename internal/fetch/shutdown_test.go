package fetch

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/admiralhr99/paramFuzzer/v2/internal/config"
)

func chromeProcesses(t *testing.T) int {
	t.Helper()
	out, _ := exec.Command("pgrep", "-f", "chromedp-runner").Output()
	return len(strings.Fields(string(out)))
}

// Shutdown must stop a browser that is still starting (Ctrl+C right after
// launch) and return only once Chrome has exited.
func TestShutdownStopsStartingBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("starts Chrome")
	}
	found := false
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser", "headless_shell"} {
		if _, err := exec.LookPath(name); err == nil {
			found = true
		}
	}
	if !found {
		t.Skip("no Chrome installed")
	}
	if n := chromeProcesses(t); n != 0 {
		t.Skipf("%d chromedp Chrome processes already running", n)
	}
	for _, delay := range []time.Duration{0, 50 * time.Millisecond, 150 * time.Millisecond, 400 * time.Millisecond, 1500 * time.Millisecond} {
		browserMu.Lock()
		browserClosed, browserCancel, browserCtx, browserStarting = false, nil, nil, nil
		browserMu.Unlock()

		done := make(chan error, 1)
		go func() { done <- startBrowser(&config.Options{}) }()
		time.Sleep(delay)
		Shutdown()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("delay %s: startBrowser didn't return after Shutdown", delay)
		}
		n0 := chromeProcesses(t)
		var gone time.Duration = -1
		for w := time.Duration(0); w <= 5*time.Second; w += 100 * time.Millisecond {
			if chromeProcesses(t) == 0 {
				gone = w
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Logf("delay %s: %d procs right after Shutdown, all gone after %v (-1 = still there after 5s)", delay, n0, gone)
		if gone < 0 {
			out, _ := exec.Command("sh", "-c", "pgrep -af chromedp-runner | cut -c1-160").Output()
			t.Fatalf("delay %s: Chrome left running:\n%s", delay, out)
		}
		if err := startBrowser(&config.Options{}); !errors.Is(err, errShuttingDown) {
			t.Fatalf("delay %s: start after Shutdown = %v, want errShuttingDown", delay, err)
		}
	}
}
