package parameters

import (
	"encoding/json"
	"html"
	"mime"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// extractor is one pattern applied to a response body. Patterns are compiled
// once at startup instead of on every response.
type extractor struct {
	re     *regexp.Regexp
	groups []int
	split  bool // the captured text is a comma-separated list of names
}

func ex(pattern string, groups ...int) extractor {
	return extractor{re: regexp.MustCompile(pattern), groups: groups}
}

func exSplit(pattern string, groups ...int) extractor {
	e := ex(pattern, groups...)
	e.split = true
	return e
}

func (e extractor) run(body string, out []string) []string {
	for _, m := range e.re.FindAllStringSubmatch(body, -1) {
		for _, g := range e.groups {
			if g >= len(m) || m[g] == "" {
				continue
			}
			if !e.split {
				out = append(out, m[g])
				continue
			}
			for _, part := range strings.Split(m[g], ",") {
				if part = strings.TrimSpace(part); part != "" {
					out = append(out, part)
				}
			}
		}
	}
	return out
}

// Extractors applied to every body.
var commonExtractors = []extractor{
	// Variable names (let a, b = ...)
	exSplit(`(let|const|var)\s+([\w,\s]+)\s*?(\n|\r|;|=)`, 2),
	// Function names from const/let/var declarations
	ex(`(let|const|var)\s+([\w\-]+)\s*=\s*(?:\([^)]*\)\s*=>|\(.*?\)\s*=>\s*\{|function)`, 2),
	// Arrow function names with parameters
	ex(`(let|const|var)\s+([\w\-]+)\s*=\s*\([^)]*\)\s*=>\s*`, 2),
	// Variable assignments with getElementById, querySelector, etc.
	ex(`(let|const|var)\s+([\w\-]+)\s*=\s*document\.(?:getElementById|querySelector|querySelectorAll|getElementsByClassName)`, 2),
	// ES6 object destructuring
	exSplit(`(let|const)\s*\{\s*([\w\s,]+)\s*\}\s*=`, 2),
	// Array destructuring
	exSplit(`(let|const|var)\s*\[\s*([\w\s,]+)\s*\]\s*=`, 2),
	// JSON and object keys (quoted)
	ex(`["']([\w\-]+)["']\s*?:`, 1),
	// Unquoted object-literal keys, including minified `{a:1,b:2}` and keys of
	// objects passed straight to a call: `save({ProductId:m,BasketId:t})`.
	// Every key is preceded by `{` or `,`, which also keeps CSS `;prop:` and
	// ternaries `x?y:z` from matching.
	ex(`[{,]\s*([A-Za-z_][\w\-]*)\s*:`, 1),
	// Unquoted object property at the start of the body
	ex(`^\s*([\w\-]+)\s*:\s*`, 1),
	// Object properties in multi-line objects
	ex(`\n\s*([\w\-]+)\s*:\s*[^,\n}]+[,}]`, 1),
	// Object keys without quotes (ES6 shorthand)
	ex(`\{\s*([\w\-]+)\s*[,}]`, 1),
	// Object method definitions
	ex(`([\w\-]+)\s*\([^)]*\)\s*\{`, 1),
	// String format variable
	ex(`\$\{\s*([\w\-]+)\s*\}`, 1),
	// Template literal variables
	ex(`\$\{[^}]*?([\w\-]+)[^}]*?\}`, 1),
	// Function call inputs (up to 10 arguments, quoted or not)
	ex(`\(\s*["']?([\w\-]+)["']?\s*(\,\s*["']?([\w\-]+)["']?\s*)?(\,\s*["']?([\w\-]+)["']?\s*)?(\,\s*["']?([\w\-]+)["']?\s*)?(\,\s*["']?([\w\-]+)["']?\s*)?(\,\s*["']?([\w\-]+)["']?\s*)?(\,\s*["']?([\w\-]+)["']?\s*)?(\,\s*["']?([\w\-]+)["']?\s*)?(\,\s*["']?([\w\-]+)["']?\s*)?(\,\s*["']?([\w\-]+)["']?\s*)?\)`,
		1, 3, 5, 7, 9, 11, 13, 15, 17, 19),
	// Arrow function parameters
	ex(`([\w\-]+)\s*=>\s*`, 1),
	// Multi-parameter arrow functions
	exSplit(`\(\s*([\w\-,\s]+)\s*\)\s*=>\s*`, 1),
	// Function declarations with parameters
	exSplit(`function\s+[\w\-]+\s*\(\s*([\w\-,\s]*)\s*\)`, 1),
	// Path parameters: /{id} (OpenAPI style)
	ex(`/\{([\w\-]+)\}`, 1),
	// REST API path parameters: /:id
	ex(`/:([\w\-]+)`, 1),
	// Express.js style parameters
	ex(`req\.params\.([\w\-]+)`, 1),
	// Query string keys in source (?a= &b= and HTML-encoded &amp;c=)
	ex(`(?:\?|&amp;|&)([\w\-]+)=`, 1),
	// URLSearchParams.get("x")
	ex(`URLSearchParams[^}]*?get\s*\(\s*["']([\w\-]+)["']`, 1),
	// Query selector parameters
	ex(`querySelector\s*\(\s*["'][^"']*?([\w\-]+)[^"']*?["']`, 1),
	// Request/response parameter access
	ex(`req(?:uest)?\.(?:query|body|params)\.([\w\-]+)`, 1),
	// FormData.append("x", ...)
	ex(`FormData[^}]*?append\s*\(\s*["']([\w\-]+)["']`, 1),
	// AJAX data parameters
	ex(`data\s*:\s*\{[^}]*?([\w\-]+)\s*:`, 1),
	// Fetch API parameters
	ex(`fetch\s*\([^)]*?\{[^}]*?([\w\-]+)\s*:`, 1),
	// localStorage/sessionStorage keys
	ex(`(?:localStorage|sessionStorage)\.(?:getItem|setItem)\s*\(\s*["']([\w\-]+)["']`, 1),
	// Cookie names
	ex(`document\.cookie[^;]*?([\w\-]+)\s*=`, 1),
	// Event listener names
	ex(`addEventListener\s*\(\s*["']([\w\-]+)["']`, 1),
	// React/Vue component props
	ex(`props\.([\w\-]+)`, 1),
	// Vue.js data properties
	ex(`this\.([\w\-]+)`, 1),
	// Angular bindings
	ex(`\[\(?([\w\-]+)\)?\]`, 1),
	// GraphQL query fields with arguments
	ex(`query[^{]*\{[^}]*?([\w\-]+)\s*\(`, 1),
	// GraphQL variables
	ex(`variables\s*:\s*\{[^}]*?([\w\-]+)\s*:`, 1),
	// @param in line comments
	ex(`//.*?@param\s+([\w\-]+)`, 1),
	// JSDoc parameters
	ex(`\*\s*@param\s+\{[^}]*\}\s+([\w\-]+)`, 1),
	// Environment variables
	ex(`process\.env\.([\w\-]+)`, 1),
	// Configuration object keys
	ex(`config\s*:\s*\{[^}]*?([\w\-]+)\s*:`, 1),
	// SQL-ish assignments
	ex(`(?:WHERE|SELECT|INSERT|UPDATE)[^;]*?([\w\-]+)\s*=`, 1),
	// Webhook parameters
	ex(`webhook[^}]*?([\w\-]+)\s*:`, 1),
	// Header objects
	ex(`headers\s*:\s*\{[^}]*?([\w\-]+)\s*:`, 1),
	// Authorization parameters
	ex(`(?:authorization|auth|token)[^}]*?([\w\-]+)\s*:`, 1),
	// Dataset access (element.dataset.x)
	ex(`dataset\.([\w\-]+)`, 1),
	// CSS id selectors in strings
	ex(`["']#([\w\-]+)["']`, 1),
	// CSS class selectors in strings
	ex(`["']\.([\w\-]+)["']`, 1),
	// for loop variables
	ex(`for\s*\(\s*(?:let|const|var)?\s*([\w\-]+)`, 1),
	// forEach / map / filter callback parameters
	ex(`forEach\s*\(\s*(?:\(?\s*)?([\w\-]+)`, 1),
	ex(`\.map\s*\(\s*(?:\(?\s*)?([\w\-]+)`, 1),
	ex(`\.filter\s*\(\s*(?:\(?\s*)?([\w\-]+)`, 1),
}

// Extractors for markup; skipped for JavaScript responses.
var htmlExtractors = []extractor{
	ex(`id\s*=\s*["']([\w\-]+)["']`, 1),
	ex(`name\s*?=\s*?["']([\w\-]+)["']`, 1),
	ex(`data-([\w\-]+)\s*=`, 1),
	ex(`aria-([\w\-]+)\s*=`, 1),
	ex(`for\s*=\s*["']([\w\-]+)["']`, 1),
	ex(`<meta[^>]*content\s*=\s*["']([^"']+)["']`, 1),
	ex(`<meta[^>]*(?:name|property)=["']([^"']+)["']`, 1),
}

var (
	reClassAttr = regexp.MustCompile(`class\s*=\s*["']([^"']*?)["']`)
	// name attribute of a form control: a real request parameter.
	reFormField = regexp.MustCompile(`(?i)<(?:input|select|textarea|button)\b[^>]*?\sname\s*=\s*["']([^"']+)["']`)
	// href/action query strings; every key is extracted, not only the last one.
	reLinkQuery = regexp.MustCompile(`(?:href|action)\s*=\s*["'][^"'?]*\?([^"'#]*)`)
	// Query strings inside quoted paths in scripts: "/api?x=1&y=2"
	reQuotedPathQuery = regexp.MustCompile(`["']/[^"'?]*\?([^"'#]*)["']`)
	// GAP.py style query parameters
	reGapQuery = regexp.MustCompile(`[?&][a-zA-Z0-9_\-]{3,}=`)

	reXMLTag  = regexp.MustCompile(`<([a-zA-Z0-9$_\.-]*?)>`)
	reXMLAttr = regexp.MustCompile(`<[^>]+\s([\w\-]+)=`)

	// GAP.py: start of an object literal passed to JSON.stringify/dataLayer.push or assigned to a variable
	reNestedObject   = regexp.MustCompile(`(?:JSON\.stringify\(|dataLayer\.push\(|(?:var|let|const)\s+[$A-Za-z0-9_\-\[\]]+\s*=)\s*\{`)
	reNestedKey      = regexp.MustCompile(`["']([A-Za-z0-9_\-\.]+)["']\s*:`)
	reNestedUnquoted = regexp.MustCompile(`\s([A-Za-z_][A-Za-z0-9_\-]*)\s*:`)
)

// reBrowserViewer matches the page Chrome renders around a JSON or plain-text
// response in headless mode.
var reBrowserViewer = regexp.MustCompile(`(?s)^\s*<html><head><meta name="color-scheme" content="light dark">(?:<meta charset="utf-8">)?</head><body><pre[^>]*>(.*?)</pre>`)

// unwrapBrowserViewer returns the original response when body is Chrome's
// JSON/text viewer page, so its markup isn't reported as parameters.
func unwrapBrowserViewer(body, contentType string) (string, string) {
	m := reBrowserViewer.FindStringSubmatch(body)
	if m == nil {
		return body, contentType
	}
	raw := html.UnescapeString(m[1])
	if json.Valid([]byte(raw)) {
		return raw, "application/json"
	}
	return raw, "text/plain"
}

// Find extracts candidate parameter names from a URL and its response body.
// contentType is the response Content-Type (any case, parameters allowed).
func Find(link string, body string, contentType string) []string {
	names, _ := Extract(link, body, contentType)
	return names
}

// Extract is Find that also reports which names were seen as real request
// parameters: keys of the URL's query, of query strings in links, form
// actions and quoted paths, and form field names. Those are kept even when
// shorter than -min-length (q, s, p), which otherwise filters the
// single-letter identifiers minified JavaScript is full of.
func Extract(link string, body string, contentType string) ([]string, map[string]bool) {
	body, contentType = unwrapBrowserViewer(body, contentType)
	contentType = effectiveContentType(link, contentType)
	trusted := map[string]bool{}
	var trustedNames []string
	markTrusted := func(names []string) []string {
		for _, n := range names {
			for _, c := range CleanRequestParameter(n) {
				if !trusted[c] {
					trusted[c] = true
					trustedNames = append(trustedNames, c)
				}
			}
		}
		return names
	}
	all := markTrusted(QueryStringKey(link))

	for _, e := range commonExtractors {
		all = e.run(body, all)
	}

	for _, m := range reGapQuery.FindAllString(body, -1) {
		all = append(all, strings.TrimSuffix(m[1:], "="))
	}
	for _, m := range reQuotedPathQuery.FindAllStringSubmatch(body, -1) {
		all = append(all, markTrusted(queryKeys(m[1]))...)
	}

	// Markup rules are for HTML; JS and JSON responses (including the page a
	// headless browser renders around JSON) only produce noise from them.
	if !isJavaScript(contentType) && !isJSON(contentType) {
		for _, e := range htmlExtractors {
			all = e.run(body, all)
		}
		for _, m := range reClassAttr.FindAllStringSubmatch(body, -1) {
			for _, class := range strings.Fields(m[1]) {
				if len(class) > 2 {
					all = append(all, class)
				}
			}
		}
		for _, m := range reLinkQuery.FindAllStringSubmatch(body, -1) {
			all = append(all, markTrusted(queryKeys(m[1]))...)
		}
		for _, m := range reFormField.FindAllStringSubmatch(body, -1) {
			all = append(all, markTrusted([]string{m[1]})...)
		}
	}

	if strings.Contains(strings.ToLower(contentType), "xml") {
		for _, m := range reXMLTag.FindAllStringSubmatch(body, -1) {
			all = append(all, m[1])
		}
		for _, m := range reXMLAttr.FindAllStringSubmatch(body, -1) {
			all = append(all, m[1])
		}
	}

	all = append(all, nestedObjectKeys(body)...)

	return MergeNames(CleanParameterList(all), trustedNames), trusted
}

// effectiveContentType fills in the content type from the URL's extension when
// the server sent none or a generic one (text/plain, octet-stream), so a .js
// or .json file isn't run through the HTML rules.
func effectiveContentType(link, contentType string) string {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(contentType))
	}
	switch mt {
	case "", "not-found", "text/plain", "application/octet-stream", "binary/octet-stream":
	default:
		return contentType
	}
	u, err := url.Parse(link)
	if err != nil {
		return contentType
	}
	switch strings.ToLower(path.Ext(u.Path)) {
	case ".js", ".mjs", ".cjs":
		return "application/javascript"
	case ".json":
		return "application/json"
	}
	return contentType
}

// maxObjectScan bounds how far one object literal is followed, so an
// unbalanced brace near the top of a large bundle can't make every later
// match rescan the rest of the file.
const maxObjectScan = 512 << 10

// nestedObjectKeys extracts keys of every object literal found by
// reNestedObject, following braces to the end of each object. Braces inside
// string literals, template literals and comments don't count.
func nestedObjectKeys(body string) []string {
	var keys []string
	for _, loc := range reNestedObject.FindAllStringIndex(body, -1) {
		start := loc[1]
		if end := objectEnd(body, start); end >= 0 {
			obj := body[start:end]
			for _, m := range reNestedKey.FindAllStringSubmatch(obj, -1) {
				keys = append(keys, m[1])
			}
			for _, m := range reNestedUnquoted.FindAllStringSubmatch(obj, -1) {
				keys = append(keys, m[1])
			}
		}
	}
	return keys
}

// objectEnd returns the index of the '}' closing the object whose '{' ends
// just before start, or -1 if it isn't closed within maxObjectScan bytes.
func objectEnd(body string, start int) int {
	limit := len(body)
	if start+maxObjectScan < limit {
		limit = start + maxObjectScan
	}
	depth := 0
	var quote byte // ', " or ` while inside a string
	for i := start; i < limit; i++ {
		c := body[i]
		if quote != 0 {
			switch c {
			case '\\':
				i++ // skip the escaped character
			case quote:
				quote = 0
			case '\n':
				if quote != '`' { // unterminated ' or " string: give up on it
					quote = 0
				}
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '/':
			if i+1 < limit && body[i+1] == '/' { // line comment
				for i < limit && body[i] != '\n' {
					i++
				}
			} else if i+1 < limit && body[i+1] == '*' { // block comment
				if j := strings.Index(body[i+2:limit], "*/"); j >= 0 {
					i += j + 3
				} else {
					return -1
				}
			}
		case '{':
			depth++
		case '}':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

// queryKeys returns the keys of a raw query string, accepting both & and
// &amp; and decoding percent-escapes (items%5B%5D -> items[]).
func queryKeys(q string) []string {
	var keys []string
	for _, pair := range strings.Split(strings.ReplaceAll(q, "&amp;", "&"), "&") {
		key, _, _ := strings.Cut(pair, "=")
		if dec, err := url.QueryUnescape(key); err == nil {
			key = dec
		}
		if key = strings.TrimSpace(key); key != "" {
			keys = append(keys, key)
		}
	}
	return keys
}

func isJavaScript(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(contentType))
	}
	return strings.Contains(mt, "javascript") || strings.Contains(mt, "ecmascript")
}

func isJSON(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(contentType))
	}
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

func QueryStringKey(link string) []string {
	var result []string
	linkParsed, err := url.Parse(link)
	if err != nil {
		return result
	}
	for k := range linkParsed.Query() {
		result = append(result, k)
	}
	return result
}

// BodyKeys returns the parameter names in a request body: every key of a
// JSON document (nested ones included) or of a form-encoded body.
func BodyKeys(body string) []string {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil
	}
	var doc any
	if (body[0] == '{' || body[0] == '[') && json.Unmarshal([]byte(body), &doc) == nil {
		var keys []string
		var walk func(any)
		walk = func(v any) {
			switch t := v.(type) {
			case map[string]any:
				for k, child := range t {
					keys = append(keys, k)
					walk(child)
				}
			case []any:
				for _, child := range t {
					walk(child)
				}
			}
		}
		walk(doc)
		return keys
	}
	return queryKeys(body)
}
