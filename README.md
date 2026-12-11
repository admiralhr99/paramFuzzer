# 🔍 ParamFuzzer

[![Go Version](https://img.shields.io/badge/go-1.27+-blue.svg)](https://golang.org)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![GitHub Release](https://img.shields.io/github/release/admiralhr99/paramFuzzer.svg)](https://github.com/admiralhr99/paramFuzzer/releases)
[![GitHub Stars](https://img.shields.io/github/stars/admiralhr99/paramFuzzer.svg)](https://github.com/admiralhr99/paramFuzzer/stargazers)

A **powerful**, **fast**, and **intelligent** parameter discovery tool for web application security testing. ParamFuzzer extracts parameters from web applications using advanced techniques and identifies potentially suspicious parameters that could be vulnerable to various attacks.

## 🚀 Key Features

- **🌐 Multi-Protocol Support**: Full HTTP/1.1 and HTTP/2 compatibility
- **🧠 Intelligent Parameter Extraction**: Advanced regex engines + GAP.py integration
- **🔥 Real-time Console Output**: See parameters as they're discovered
- **🕷️ Advanced Crawling**: Katana v1.9 integration: parameters from pages, parsed forms, submitted request bodies and (headless) XHR requests
- **🔑 Minified-JS aware**: extracts unquoted object-literal keys from bundles and calls (`save({ProductId:x,BasketId:y})`), not just quoted keys
- **🎯 Suspicious Parameter Detection**: Automatically identifies potential vulnerability sinks
- **⚡ Headless Browser Support**: JavaScript-heavy applications with Chrome integration
- **🧹 Smart Filtering**: Strict ASCII rules with intelligent false-positive removal
- **📝 Multiple Output Formats**: TXT, CSV, JSON with console-first approach
- **🔧 Flexible Input Methods**: URLs, raw HTTP requests, file inputs, stdin
- **🌟 Zero Dependencies**: Single binary, ready to use

## 📦 Installation

### Pre-built Binaries
Download the latest release for your platform from [GitHub Releases](https://github.com/admiralhr99/paramFuzzer/releases).

### Build from Source
```bash
git clone https://github.com/admiralhr99/paramFuzzer.git
cd paramFuzzer
go build -o paramfuzzer .
```

### Go Install
```bash
go install github.com/admiralhr99/paramFuzzer/v2@latest
```
Requires Go 1.27.5+ (with an older Go, `GOTOOLCHAIN=auto` downloads it automatically).

## 🛠️ Usage

### Basic Usage
```bash
# Console output (default)
paramfuzzer -u https://example.com

# Save to file
paramfuzzer -u https://example.com -o parameters.txt

# Use raw HTTP request (Burp "Copy to file"); https is assumed unless the Host is on port 80
paramfuzzer -r request.txt
paramfuzzer -r request.txt -scheme http

# Use a raw request as a template (method, headers, body) for a list of URLs
paramfuzzer -r authenticated_request.txt -u urls.txt -t 10 -o params.txt

# Silent mode (clean output)
paramfuzzer -u https://example.com --silent
```

### Advanced Usage
```bash
# Crawl mode with headless browser
paramfuzzer -u https://example.com -c -hl -d 3

# With proxy (Burp Suite)
paramfuzzer -r request.txt -x http://127.0.0.1:8080

# Detect suspicious parameters
paramfuzzer -u https://example.com --sus

# Custom headers and crawl duration
paramfuzzer -u https://example.com -H "Authorization: Bearer token" -ct 120

# Headless crawl: also captures parameters of XHR/fetch requests the page sends
paramfuzzer -u https://app.example.com -c -hl -d 3

# Crawl scope and rate
paramfuzzer -u https://example.com -c -fs fqdn -cs '/api/' -cos 'logout' -rl 20

# JSON lines on stdout
paramfuzzer -u https://example.com --sus -j | jq -r 'select(.is_suspicious) | .name'
```

### Real-world Examples
```bash
# Bug bounty workflow
echo "https://target.com" | paramfuzzer --silent | grep -E "(id|user|admin|debug)"

# Integration with other tools
cat urls.txt | paramfuzzer --silent -c | sort -u > all_params.txt

# Authenticated testing
paramfuzzer -r authenticated_request.txt -c -d 5 --sus -o results.json --format json
```

## 🎯 Detection Capabilities

ParamFuzzer can extract parameters from:

- **URLs**: Query parameters, path parameters
- **JavaScript**: Variables, object keys, function parameters, AJAX calls
- **HTML**: Form fields, input names, data attributes
- **JSON**: Object keys, nested structures
- **XML**: Element names, attributes
- **HTTP Headers**: Custom headers, cookies
- **API Endpoints**: REST parameters, GraphQL variables
- **Templates**: Template variables, placeholder values

### Suspicious Parameter Detection
`--sus` labels each parameter with the vulnerability class its name suggests (first match wins, in this order):

| Label | Examples |
|---|---|
| `CMDI` (command injection) | cmd, command, exec, shell, ping, system |
| `SQLI` | sql, query, statement, sort_by, orderby, column |
| `LFI` (file inclusion / path traversal) | file, filename, path, include, page, download |
| `REDIRECT` (open redirect) | redirect, redirect_uri, return_to, next, goto |
| `SSRF` | url, uri, dest, host, proxy, webhook, endpoint, callback |
| `DEBUG` (hidden switches) | debug, test, admin, dev, verbose |
| `JS_*` (client-side sinks) | eval, innerHTML, src, onclick, location, template |

Names are matched whole, by word (`redirect_url`, `redirectUrl`, `callback-uri`), with separators removed (`return_to`) and, for concatenated names, as a prefix or suffix (`returnurl`, `callbackfn`). Ordinary words such as `page`, `host`, `name` or `column` only count as the whole name, so `pageSize`, `hostname` or `flex-column` aren't flagged.

## 📋 Command Line Options

```
INPUT:
   -u, -url string          Target URL or file containing URLs
   -r, -request string      Raw HTTP request file (with -u: template for every URL)
   -scheme string           Scheme for -r when the request line is a path: http or https
   -dir string              Directory containing request/response files

CONFIGURATIONS:
   -c, -crawl              Enable crawling mode
   -d, -depth int          Maximum crawl depth (default: 2)
   -ct, -crawl-duration    Maximum crawl duration (e.g., 60s, 5m)
   -hl, -headless          Use headless browser (with -c: headless crawling via installed Chrome).
                           -H/-r headers go on the page request in full; same-site requests only get
                           credential-style headers (Cookie, Authorization, X-...); third-party hosts get none
   -H, -header strings     Custom headers ("Name: Value")
   -X, -method string      HTTP method (default: GET)
   -b, -body string        POST data
   -x, -proxy string       Proxy URL (HTTP/SOCKS5)
   -rl, -rate-limit int    Crawl: maximum requests per second, in total across -t threads (default: 150)
   -fs, -field-scope       Crawl: scope field rdn, fqdn or dn (default: rdn)
   -cs, -crawl-scope       Crawl: in-scope URL regex (repeatable)
   -cos, -crawl-out-scope  Crawl: out-of-scope URL regex (repeatable)

OUTPUT:
   -o, -output string      Save to file (default: console output)
   -format string          Output format: txt, csv, json (default: txt)
   -nl, -min-length int    Minimum length of names guessed from code (default: 2); names seen in a real
                           query string, form field or request body (q, p, view...) are always kept
   -xl, -max-length int    Maximum name length (default: 30)
   --silent               Clean output without banner
   --sus                  Detect suspicious parameters
   --include-origin       Include parameter origin in output
   -j, -json              Print parameters to stdout as JSON lines
   -version               Show version and exit

FILTERING:
   -xl, -max-length int    Maximum parameter length (default: 30)
   -nl, -min-length int    Minimum parameter length (default: 2; use 1 to keep names like q)
   --sort string          Sort order for the output file: alpha, length, sus, none (default: alpha)

RATE LIMITING:
   -t, -thread int         Number of threads (default: 1)
   -rd, -delay int         Request delay in seconds
```

## 🔧 Integration Examples

### With Burp Suite
```bash
paramfuzzer -r burp_request.txt -x http://127.0.0.1:8080 --sus
```

### With Katana Crawler
```bash
echo "https://example.com" | katana -silent | paramfuzzer --silent
```

### Pipeline Integration
```bash
# Complete recon pipeline
subfinder -d target.com | httpx | paramfuzzer -c --sus | grep -v "common" > potential_params.txt
```

### Custom Workflows
```bash
# Find admin parameters
paramfuzzer -u https://target.com -c --sus | grep -i "admin\|debug\|test\|dev"

# API parameter discovery
paramfuzzer -u https://api.target.com -H "Authorization: Bearer $TOKEN" -o api_params.json --format json
```

## 🎨 Output Examples

### Console Output
```
Parameters found:

username
password
email
user_id [suspicious: JS_ATTRIBUTE]
redirect_url [suspicious: JS_URL]
callback [suspicious: SSRF]

Parameter discovery completed - results displayed above
Use -o filename.txt to save results to a file
Found 6 total parameters
Found 3 suspicious parameters (50.0%)
```

### JSON Output
```json
[
  {
    "name": "username",
    "origin": "https://example.com/login",
    "is_suspicious": false
  },
  {
    "name": "callback",
    "origin": "https://example.com/api",
    "is_suspicious": true,
    "suspicious_type": "SSRF"
  }
]
```

### Notes

- Results are deduplicated across all URLs and threads; each parameter is printed once as it is found and the output file is written once at the end. With `--include-origin`, every (parameter, URL) pair is kept.
- Ctrl+C stops the scan and still saves what was collected so far.
- Lines from `-u`/stdin that aren't `http(s)://` URLs, or that point to static files (images, fonts, CSS...), are skipped.
- `--silent` hides the banner and info/warning logs; with `-o` it prints nothing to stdout.
- Headless mode starts one Chrome and opens a tab per URL.

## ⚡ Performance

- **Fast**: Processes 1000+ parameters per second
- **Memory Efficient**: <50MB RAM usage
- **HTTP/2 Ready**: Full multiplexing support
- **Concurrent**: Multi-threaded processing
- **Smart Caching**: Avoids duplicate requests

## 🤝 Contributing

Contributions are welcome! Please read our [Contributing Guidelines](CONTRIBUTING.md) for details.

### Development Setup
```bash
git clone https://github.com/admiralhr99/paramFuzzer.git
cd paramFuzzer
go mod download
go build .
```

### Project Layout
```
main.go               flags and wiring (at the root, so `go install .../paramFuzzer/v2@latest` works)
internal/config       options and their validation
internal/input        URLs, stdin, offline directories, raw (-r) requests
internal/fetch        plain HTTP requests (http.go) and headless Chrome (headless.go)
internal/crawl        katana crawling
internal/parameters   parameter extraction, cleaning, --sus classes
internal/runner       workers and the result collector
internal/output       console messages and file export
```

### Adding New Extractors
1. Add regex patterns to `internal/parameters/find.go`
2. Update tests in `internal/parameters/find_test.go`
3. Submit a pull request

## 📚 Documentation

- [Installation Guide](docs/installation.md)
- [Usage Examples](docs/examples.md)
- [API Documentation](docs/api.md)
- [Contributing Guide](CONTRIBUTING.md)

## 🛡️ Security

ParamFuzzer is designed for **authorized security testing only**. Please ensure you have proper permission before testing any web application.

- Report security issues to: admiral@0x4min.xyz
- Follow responsible disclosure practices
- Do not use for unauthorized testing

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **GAP.py** - Advanced parameter extraction techniques
- **Katana** - Powerful crawling engine integration
- **ProjectDiscovery** - Tools and libraries
- **Bug Bounty Community** - Testing and feedback

## 📊 Comparison

| Feature | ParamFuzzer | Arjun | ParamSpider | Parameth |
|---------|-------------|-------|-------------|----------|
| HTTP/2 Support | ✅ | ❌ | ❌ | ❌ |
| Headless Browser | ✅ | ❌ | ❌ | ❌ |
| Real-time Output | ✅ | ❌ | ❌ | ❌ |
| Suspicious Detection | ✅ | ❌ | ❌ | ❌ |
| Crawling Integration | ✅ | ❌ | ✅ | ❌ |
| Multiple Formats | ✅ | ✅ | ❌ | ❌ |

## 🚀 Roadmap

- [ ] Machine Learning parameter classification
- [ ] GraphQL introspection support
- [ ] WebSocket parameter extraction
- [ ] Cloud function integration
- [ ] Custom wordlist generation
- [ ] API fuzzing capabilities

---

<div align="center">

**If ParamFuzzer helped you find vulnerabilities, consider giving it a ⭐!**

Made with ❤️ for the bug bounty and security community

[Report Bug](https://github.com/admiralhr99/paramFuzzer/issues) · [Request Feature](https://github.com/admiralhr99/paramFuzzer/issues) · [Documentation](https://github.com/admiralhr99/paramFuzzer/wiki)

</div>