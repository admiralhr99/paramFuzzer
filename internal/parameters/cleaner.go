package parameters

import (
	"sort"
	"strings"
	"unicode"
)

// CleanParameter cleans and filters a parameter according to strict ASCII rules
func CleanParameter(param string) []string {
	return cleanParameter(param, false)
}

// CleanRequestParameter cleans a name seen in a real request (query string,
// form field, request body). The syntax rules are the same, but common words
// (p, view, edit, state...) are kept: the application really uses them.
func CleanRequestParameter(param string) []string {
	return cleanParameter(param, true)
}

// MergeNames appends the names in extra that aren't already in list,
// comparing case-insensitively like CleanParameterList.
func MergeNames(list, extra []string) []string {
	seen := make(map[string]bool, len(list)+len(extra))
	for _, n := range list {
		seen[strings.ToLower(n)] = true
	}
	for _, n := range extra {
		if l := strings.ToLower(n); !seen[l] {
			seen[l] = true
			list = append(list, n)
		}
	}
	return list
}

func cleanParameter(param string, keepCommon bool) []string {
	var results []string
	param = strings.TrimSpace(param)
	// PHP/Rails array and hash keys: items[] and user[name] are sent as the
	// parameters items and user.
	if i := strings.IndexByte(param, '['); i > 0 {
		param = param[:i]
	}

	if param == "" {
		return results
	}

	// Special case: If parameter contains =, split it and process both parts
	if strings.Contains(param, "=") {
		parts := strings.Split(param, "=")
		if len(parts) == 2 {
			// Process the part before =
			if cleanedBefore := processSingleParam(parts[0], keepCommon); cleanedBefore != "" {
				results = append(results, cleanedBefore)
			}
			// Process the part after =
			if cleanedAfter := processSingleParam(parts[1], keepCommon); cleanedAfter != "" {
				results = append(results, cleanedAfter)
			}
		}
		return results
	}

	// Process as single parameter
	if cleaned := processSingleParam(param, keepCommon); cleaned != "" {
		results = append(results, cleaned)
	}

	return results
}

// processSingleParam processes a single parameter according to the rules
func processSingleParam(param string, keepCommon bool) string {
	param = strings.TrimSpace(param)
	if param == "" {
		return ""
	}

	// Rule 1: Remove lines that start without ASCII chars (like !, @, /, etc)
	if !isValidStartChar(rune(param[0])) {
		return ""
	}

	// Rule 2: Remove lines that start with numbers
	if unicode.IsDigit(rune(param[0])) {
		return ""
	}

	// Rule 3: Remove lines that end without ASCII letters/digits/underscore (like !, @, /, -)
	lastChar := rune(param[len(param)-1])
	if !isValidEndChar(lastChar) {
		return ""
	}

	// Rule 4: Remove lines that contain spaces in between
	if strings.Contains(param, " ") || strings.Contains(param, "\t") {
		return ""
	}

	// Rule 5: Only keep lines that have ASCII chars, numbers, and - _
	// Remove lines that contain . or other special chars
	if !isValidParameterContent(param) {
		return ""
	}

	// Length limits are applied by the caller (-min-length / -max-length).

	// Remove parameters that are purely numbers (already caught by rule 2, but double check)
	if isAllNumbers(param) {
		return ""
	}

	// Remove common non-parameter words
	if !keepCommon && isCommonNonParameter(param) {
		return ""
	}

	return param
}

// isValidStartChar checks if a character is valid for starting a parameter
func isValidStartChar(char rune) bool {
	// Must be ASCII letter (a-z, A-Z) or underscore
	return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || char == '_'
}

// isValidEndChar checks if a character is valid for ending a parameter.
// A trailing '-' is rejected: it comes from decrements (i--) and prefixes
// (data-, ms-), never from real names. A trailing '_' is kept for names
// like __proto__.
func isValidEndChar(char rune) bool {
	return (char >= 'a' && char <= 'z') ||
		(char >= 'A' && char <= 'Z') ||
		(char >= '0' && char <= '9') ||
		char == '_'
}

// isValidParameterContent checks if the entire parameter contains only valid characters
func isValidParameterContent(param string) bool {
	for _, char := range param {
		// Only allow ASCII letters, numbers, underscore, and hyphen
		if !((char >= 'a' && char <= 'z') ||
			(char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') ||
			char == '_' ||
			char == '-') {
			return false
		}
	}
	return true
}

// isAllNumbers checks if parameter is purely numeric
func isAllNumbers(param string) bool {
	for _, char := range param {
		if !unicode.IsDigit(char) {
			return false
		}
	}
	return true
}

// commonWords are frequent words that are almost never real parameter names.
var commonWords = map[string]bool{
	// Basic words
	"a": true, "an": true, "the": true, "and": true, "or": true, "but": true,
	"in": true, "on": true, "at": true, "to": true, "for": true, "of": true,
	"with": true, "by": true, "from": true, "up": true, "about": true,
	"into": true, "through": true, "during": true, "before": true, "after": true,

	// HTML elements
	"div": true, "span": true, "p": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true, "ul": true, "ol": true, "li": true,
	"table": true, "tr": true, "td": true, "th": true, "thead": true, "tbody": true,
	"form": true, "input": true, "button": true, "select": true, "option": true,
	"textarea": true, "label": true, "img": true, "svg": true, "path": true,

	// Layout words
	"container": true, "content": true, "wrapper": true, "header": true,
	"footer": true, "main": true, "nav": true, "section": true, "article": true,
	"aside": true, "menu": true, "sidebar": true,

	// Common CSS/JS words
	"hidden": true, "visible": true, "block": true, "inline": true, "flex": true,
	"grid": true, "relative": true, "absolute": true, "fixed": true, "static": true,
	"left": true, "right": true, "center": true, "top": true, "bottom": true,
	"active": true, "inactive": true, "disabled": true, "enabled": true,
	"selected": true, "checked": true, "expanded": true, "collapsed": true,

	// Colors and sizes
	"red": true, "blue": true, "green": true, "yellow": true, "black": true,
	"white": true, "gray": true, "grey": true, "dark": true, "light": true,
	"small": true, "medium": true, "large": true, "xl": true, "xs": true,
	"sm": true, "md": true, "lg": true,

	// Actions
	"show": true, "hide": true, "toggle": true, "click": true, "hover": true,
	"focus": true, "load": true, "ready": true, "change": true, "submit": true,
	"reset": true, "close": true, "open": true, "start": true, "stop": true,
	"play": true, "pause": true, "end": true, "begin": true, "finish": true,

	// Boolean/Status
	"true": true, "false": true, "null": true, "undefined": true, "none": true,
	"auto": true, "inherit": true, "initial": true, "unset": true, "revert": true,
	"yes": true, "no": true, "ok": true, "cancel": true, "done": true,

	// Common operations
	"edit": true, "view": true, "save": true, "delete": true, "remove": true,
	"add": true, "create": true, "update": true, "modify": true, "copy": true,
	"paste": true, "cut": true, "undo": true, "redo": true, "clear": true,

	// Programming terms
	"function": true, "return": true, "var": true, "let": true, "const": true,
	"if": true, "else": true, "while": true, "do": true,
	"switch": true, "case": true, "break": true, "continue": true,
	"try": true, "catch": true, "finally": true, "throw": true,
	"class": true, "extends": true, "import": true, "export": true,
	"async": true, "await": true, "new": true, "this": true,
	"queryselector": true, "queryselectorall": true, "getelementbyid": true,

	// Framework terms
	"react": true, "vue": true, "angular": true, "jquery": true,
	"bootstrap": true, "component": true, "props": true, "state": true,
	"render": true, "mount": true, "unmount": true, "lifecycle": true,
}

// isCommonNonParameter filters out common words that are not parameters
func isCommonNonParameter(param string) bool {
	return commonWords[strings.ToLower(param)]
}

// CleanParameterList cleans a list of parameters and handles = splitting
func CleanParameterList(params []string) []string {
	var cleaned []string
	seen := make(map[string]bool)

	for _, param := range params {
		// CleanParameter now returns a slice (handles = splitting)
		cleanedParams := CleanParameter(param)

		for _, cleanParam := range cleanedParams {
			if cleanParam != "" {
				// Normalize for deduplication (lowercase)
				normalized := strings.ToLower(cleanParam)

				// Avoid duplicates (case-insensitive)
				if !seen[normalized] {
					cleaned = append(cleaned, cleanParam)
					seen[normalized] = true
				}
			}
		}
	}

	return cleaned
}

// Suspicious-parameter categories, in priority order: a name that fits more
// than one category gets the first. Server-side classes come before the
// JavaScript sink classes so that e.g. "url" is SSRF and "file" is LFI.
var sinkCategories = []struct {
	typ   string
	sinks []string
}{
	{"CMDI", []string{"cmd", "command", "exec", "execute", "shell", "ping", "system", "daemon", "cli", "proc", "process", "run"}},
	{"SQLI", []string{"sql", "query", "statement", "sort", "sortby", "orderby", "order", "where", "column", "columns", "table", "select", "having", "groupby"}},
	{"LFI", []string{"file", "filename", "filepath", "path", "folder", "dir", "directory", "include", "page", "doc", "document", "download", "pdf"}},
	{"REDIRECT", []string{"redirect", "redir", "next", "goto", "continue", "forward", "return", "returnto", "rurl", "out"}},
	{"SSRF", []string{"url", "uri", "dest", "destination", "domain", "host", "proxy", "feed", "webhook", "endpoint", "target", "site", "server", "callback"}},
	{"DEBUG", []string{"debug", "verbose", "trace", "test", "dev", "admin", "mode", "beta", "internal"}},
	{"JS_CODE_EXEC", []string{"eval", "function", "settimeout", "setinterval", "execscript", "execcommand", "createfunction"}},
	{"JS_DOM_MANIP", []string{"innerhtml", "outerhtml", "insertadjacenthtml", "write", "writeln", "createelement", "appendchild", "insertbefore", "replacechild"}},
	{"JS_SCRIPT_INJ", []string{"script", "javascript", "src", "action", "formaction", "background", "lowsrc", "value", "content"}},
	{"JS_DYN_IMPORT", []string{"import", "require", "load", "module", "plugin", "component", "loadmodule", "importscripts"}},
	{"JS_TEMPLATE", []string{"template", "render", "compile", "mustache", "handlebars", "ejs", "pug", "vue", "angular", "react", "jsx"}},
	{"JS_EVENT", []string{"onclick", "onload", "onerror", "onmouseover", "onfocus", "onblur", "onchange", "onsubmit", "onmouseout", "onkeydown", "onkeyup"}},
	{"JS_NAVIGATION", []string{"location", "href", "assign", "replace", "reload", "open", "close", "navigate", "pushstate", "replacestate"}},
	{"JS_URL", []string{"link", "route", "api", "jsonp", "websocket"}},
	{"JS_JSON", []string{"json", "parse", "stringify", "data", "response", "payload", "config", "options", "params"}},
}

// jsDangerousSinkMap maps each sink name to its category (first one wins).
var jsDangerousSinkMap = map[string]string{}

func init() {
	for _, c := range sinkCategories {
		for _, sink := range c.sinks {
			if _, dup := jsDangerousSinkMap[sink]; !dup {
				jsDangerousSinkMap[sink] = c.typ
			}
		}
	}
}

// genericSinks are sink names that are ordinary words in parameter names
// (productId, aboutContent, close-button...). They only count when they are
// the whole name, never as one word of it.
var genericSinks = map[string]bool{
	"name": true, "title": true, "content": true, "value": true, "data": true,
	"close": true, "open": true, "run": true, "load": true, "link": true,
	"assign": true, "replace": true, "reload": true, "write": true, "writeln": true,
	"document": true, "parse": true, "response": true, "payload": true, "config": true,
	"options": true, "params": true, "compile": true, "function": true, "module": true,
	"plugin": true, "component": true, "require": true, "import": true, "render": true,
	"react": true, "vue": true, "angular": true, "jsx": true, "action": true, "api": true,
	"route": true, "stringify": true, "json": true, "navigate": true, "background": true,
	"pug": true, "ejs": true,
	// server-side classes: ordinary words that only mean something alone
	"system": true, "process": true, "proc": true, "order": true, "where": true,
	"table": true, "select": true, "page": true, "next": true, "return": true,
	"continue": true, "out": true, "target": true, "host": true, "site": true,
	"server": true, "test": true, "dev": true, "admin": true, "mode": true,
	"beta": true, "internal": true, "forward": true, "column": true, "columns": true,
}

// wordOnlySinks match the whole name or one of its words, but never as a
// prefix or suffix of a concatenated name, where they would hit unrelated
// words: "ping" in shipping, "file" in profile, "feed" in feedback.
var wordOnlySinks = map[string]bool{
	"ping": true, "file": true, "feed": true, "doc": true, "sort": true, "query": true,
	"cli": true, "dir": true, "trace": true, "shell": true,
}

// sinksByLength holds the sink names usable as a prefix or suffix, longest
// first, for deterministic matching.
var sinksByLength []string

func init() {
	for sink := range jsDangerousSinkMap {
		if !genericSinks[sink] && !wordOnlySinks[sink] {
			sinksByLength = append(sinksByLength, sink)
		}
	}
	sort.Slice(sinksByLength, func(i, j int) bool {
		if len(sinksByLength[i]) != len(sinksByLength[j]) {
			return len(sinksByLength[i]) > len(sinksByLength[j])
		}
		return sinksByLength[i] < sinksByLength[j]
	})
}

// IsSusParameter reports whether a parameter name suggests a vulnerability
// class (command/SQL injection, file inclusion, SSRF, open redirect, debug
// switches) or a JavaScript sink, and which. It matches the whole name, its
// words (redirect_url, redirectUrl, callback-uri) and, for concatenated
// names, sinks at the start (4+ chars, e.g. callbackfn) or end (3+ chars,
// e.g. returnurl). Generic words (name, page, host...) only match the whole
// name; word-only sinks (file, ping...) never match as a prefix/suffix.
func IsSusParameter(param string) (bool, string) {
	lower := strings.ToLower(param)
	if vulnType, ok := jsDangerousSinkMap[lower]; ok {
		return true, vulnType
	}
	// return_to, redirect-uri, file.name: the name with its separators
	// removed can be a sink itself even when no single word is.
	if joined := strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r == '.' {
			return -1
		}
		return r
	}, lower); joined != lower {
		if vulnType, ok := jsDangerousSinkMap[joined]; ok {
			return true, vulnType
		}
	}
	words := splitWords(param)
	// Several words can match (redirect_url: REDIRECT and SSRF); the category
	// priority decides, not the word order.
	best, bestRank := "", len(sinkCategories)
	for _, word := range words {
		if vulnType, ok := jsDangerousSinkMap[word]; ok && !genericSinks[word] {
			if r := categoryRank(vulnType); r < bestRank {
				best, bestRank = vulnType, r
			}
		}
	}
	if best != "" {
		return true, best
	}
	for _, sink := range sinksByLength {
		if len(sink) >= len(lower) {
			continue
		}
		if (len(sink) >= 4 && strings.HasPrefix(lower, sink)) || (len(sink) >= 3 && strings.HasSuffix(lower, sink)) {
			return true, jsDangerousSinkMap[sink]
		}
	}
	return false, ""
}

func categoryRank(typ string) int {
	for i, c := range sinkCategories {
		if c.typ == typ {
			return i
		}
	}
	return len(sinkCategories)
}

// splitWords splits snake_case, kebab-case and camelCase names into lowercase
// words: "redirectURLValue" -> [redirect url value].
func splitWords(s string) []string {
	var words []string
	runes := []rune(s)
	start := -1
	flush := func(end int) {
		if start >= 0 && end > start {
			words = append(words, strings.ToLower(string(runes[start:end])))
		}
		start = -1
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush(i)
			continue
		}
		if start < 0 {
			start = i
			continue
		}
		prev := runes[i-1]
		lowerToUpper := unicode.IsUpper(r) && (unicode.IsLower(prev) || unicode.IsDigit(prev))
		acronymEnd := unicode.IsUpper(r) && unicode.IsUpper(prev) && i+1 < len(runes) && unicode.IsLower(runes[i+1])
		if lowerToUpper || acronymEnd {
			flush(i)
			start = i
		}
	}
	flush(len(runes))
	return words
}
