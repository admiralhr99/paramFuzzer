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
		{"redirect_url", true, "JS_NAVIGATION"},
		{"redirectUrl", true, "JS_NAVIGATION"},
		{"callback-uri", true, "JS_URL"},
		{"returnurl", true, "JS_URL"},
		{"imgsrc", true, "JS_SCRIPT_INJ"},
		{"callbackFn", true, "JS_URL"},
		{"onclick", true, "JS_EVENT"},
		// generic sink words only count as the whole name
		{"id", true, "JS_ATTRIBUTE"},
		{"productId", false, ""},
		{"aboutContent", false, ""},
		{"close-button", false, ""},
		{"username", false, ""},
		{"file_path", true, "JS_URL"},
		{"template_name", true, "JS_TEMPLATE"},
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
		if _, typ := IsSusParameter("myredirecturl"); typ != "JS_URL" {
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
	if got := CleanParameter("vehicle"); len(got) != 1 {
		t.Error("leftover target-specific stop word still filtered")
	}
}
