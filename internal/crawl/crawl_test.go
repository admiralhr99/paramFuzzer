package crawl

import (
	"testing"

	"github.com/admiralhr99/paramFuzzer/v2/internal/config"
)

func TestPerCrawlerRate(t *testing.T) {
	for _, c := range []struct{ rl, threads, want int }{{150, 1, 150}, {150, 10, 15}, {5, 10, 1}, {100, 0, 100}} {
		if got := perCrawlerRate(&config.Options{RateLimit: c.rl, Thread: c.threads}); got != c.want {
			t.Errorf("perCrawlerRate(rl=%d, t=%d) = %d, want %d", c.rl, c.threads, got, c.want)
		}
	}
}
