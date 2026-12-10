package validate

import (
	"net/url"
	"strings"
)

var badExtensions = []string{
	".css", ".jpg", ".jpeg", ".png", ".svg", ".img", ".gif", ".exe", ".mp4", ".flv", ".pdf", ".doc", ".ogv", ".webm", ".wmv",
	".webp", ".mov", ".mp3", ".m4a", ".m4p", ".ppt", ".pptx", ".scss", ".tif", ".tiff", ".ttf", ".otf", ".woff", ".woff2", ".bmp",
	".ico", ".eot", ".htc", ".swf", ".rtf", ".image", ".rf"}

// Clear keeps the http(s) URLs that don't point to static assets.
func Clear(links []string) []string {
	var result []string
	for _, link := range links {
		if !IsUrl(link) {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(link))
		if err != nil {
			continue
		}
		path := strings.ToLower(u.Path)
		good := true
		for _, ext := range badExtensions {
			if strings.HasSuffix(path, ext) {
				good = false
				break
			}
		}
		if good {
			result = append(result, link)
		}
	}
	return result
}

// IsUrl checks if a string is a valid URL with scheme (http:// or https://)
func IsUrl(str string) bool {
	str = strings.TrimSpace(str)
	lower := strings.ToLower(str)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return false
	}
	u, err := url.Parse(str)
	if err != nil {
		return false
	}
	return u.Scheme != "" && u.Host != ""
}
