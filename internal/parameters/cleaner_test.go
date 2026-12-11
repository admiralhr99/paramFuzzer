package parameters

import (
	"reflect"
	"testing"
)

func TestIsSusParameter(t *testing.T) {
	cases := []struct {
		name string
		sus  bool
		typ  string
	}{
		{"innerHTML", true, "JS_DOM_MANIP"},
		{"redirect_url", true, "REDIRECT"},
		{"redirectUrl", true, "REDIRECT"},
		{"redirect_uri", true, "REDIRECT"},
		{"callback-uri", true, "SSRF"},
		{"returnurl", true, "SSRF"},
		{"imgsrc", true, "JS_SCRIPT_INJ"},
		{"callbackFn", true, "SSRF"},
		{"onclick", true, "JS_EVENT"},
		// server-side classes the README advertises
		{"cmd", true, "CMDI"},
		{"exec", true, "CMDI"},
		{"system", true, "CMDI"},
		{"query", true, "SQLI"},
		{"sql", true, "SQLI"},
		{"statement", true, "SQLI"},
		{"sort_by", true, "SQLI"},
		{"file", true, "LFI"},
		{"uploadFile", true, "LFI"},
		{"file_path", true, "LFI"},
		{"include", true, "LFI"},
		{"page", true, "LFI"},
		{"url", true, "SSRF"},
		{"endpoint", true, "SSRF"},
		{"next", true, "REDIRECT"},
		{"return_to", true, "REDIRECT"},
		{"href", true, "JS_NAVIGATION"},
		{"data", true, "JS_JSON"},
		{"flex-column", false, ""},
		{"column", true, "SQLI"},
		{"debug", true, "DEBUG"},
		{"template_name", true, "JS_TEMPLATE"},
		// generic words only count as the whole name
		{"id", false, ""},
		{"name", false, ""},
		{"title", false, ""},
		{"productId", false, ""},
		{"aboutContent", false, ""},
		{"close-button", false, ""},
		{"username", false, ""},
		{"pageSize", false, ""},
		{"hostname", false, ""},
		// word-only sinks don't match inside unrelated words
		{"shipping", false, ""},
		{"profile", false, ""},
		{"feedback", false, ""},
		{"protocol", false, ""},
		// substring matching used to flag all of these
		{"width", false, ""},
		{"hidden", false, ""},
		{"video", false, ""},
		{"on", false, ""},
		{"st", false, ""},
		{"rl", false, ""},
	}
	for _, c := range cases {
		sus, typ := IsSusParameter(c.name)
		if sus != c.sus || (c.sus && typ != c.typ) {
			t.Errorf("IsSusParameter(%q) = %v, %q; want %v, %q", c.name, sus, typ, c.sus, c.typ)
		}
	}
	// Deterministic across calls (map iteration order used to change the type)
	for i := 0; i < 50; i++ {
		if _, typ := IsSusParameter("myredirecturl"); typ != "SSRF" {
			t.Fatalf("non-deterministic type %q", typ)
		}
	}
}

func TestSplitWords(t *testing.T) {
	cases := map[string][]string{
		"redirectURLValue": {"redirect", "url", "value"},
		"user_id":          {"user", "id"},
		"X-Api-Key":        {"x", "api", "key"},
		"page2Size":        {"page2", "size"},
	}
	for in, want := range cases {
		if got := splitWords(in); !reflect.DeepEqual(got, want) {
			t.Errorf("splitWords(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestCleanParameter(t *testing.T) {
	keep := []string{"q", "__proto__", "user_id", "X-Api-Key", "a1"}
	drop := []string{"i--", "data-", "1abc", "has space", "a.b", ""}
	for _, p := range keep {
		if got := CleanParameter(p); len(got) != 1 || got[0] != p {
			t.Errorf("CleanParameter(%q) = %v, want kept", p, got)
		}
	}
	for _, p := range drop {
		if got := CleanParameter(p); len(got) != 0 {
			t.Errorf("CleanParameter(%q) = %v, want dropped", p, got)
		}
	}
	if got := CleanParameter("sort=price"); !reflect.DeepEqual(got, []string{"sort", "price"}) {
		t.Errorf("= splitting: %v", got)
	}
	for in, want := range map[string]string{"items[]": "items", "user[name]": "user", "obj[b][c]": "obj"} {
		if got := CleanParameter(in); len(got) != 1 || got[0] != want {
			t.Errorf("CleanParameter(%q) = %v, want %q", in, got, want)
		}
	}
	if got := CleanParameter("vehicle"); len(got) != 1 {
		t.Error("leftover target-specific stop word still filtered")
	}
}
