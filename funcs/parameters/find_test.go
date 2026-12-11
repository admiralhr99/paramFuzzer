package parameters

import (
	"sort"
	"strings"
	"testing"
)

const sampleHTML = `<html><head><meta name="csrf-token" content="abc123"></head><body>
<a href="/search?q=shoes&amp;category=men&amp;sort_by=price">Search</a>
<a href="/item?item_id=5&page=2">Item</a>
<form action="/login?next_url=/home&lang=en" method="POST">
  <input type="text" name="username" id="user-field">
  <input type="password" name="password">
  <label for="remember_me">Remember</label>
</form>
<script>
  let { userId, sessionKey } = window.cfg;
  fetch("/api/v1/orders/{orderId}/items?includeArchived=true&limit=10", { headers: { "X-Api-Key": key } });
  var redirectUrl = new URLSearchParams(location.search).get("returnTo");
  localStorage.setItem("authToken", t);
  router.get("/users/:accountId/profile", h);
</script></body></html>`

func set(list []string) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, v := range list {
		m[v] = true
	}
	return m
}

func TestFindHTML(t *testing.T) {
	got := set(Find("https://shop.example/?ref=home", sampleHTML, "text/html; charset=utf-8"))
	for _, want := range []string{
		"ref", "category", "sort_by", "item_id", "page", "next_url", "lang",
		"username", "password", "user-field", "remember_me", "userId", "sessionKey",
		"orderId", "includeArchived", "limit", "X-Api-Key", "returnTo", "authToken",
		"accountId", "redirectUrl",
	} {
		if !got[want] {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"i--", "data-", "123abc"} {
		if got[bad] {
			t.Errorf("unexpected %q", bad)
		}
	}
}

func TestFindJavaScriptSkipsMarkupRules(t *testing.T) {
	js := `var tpl = '<input name="fromMarkup">'; function go(alphaArg, betaArg) {}`
	for _, ct := range []string{"application/javascript; charset=utf-8", "text/javascript", "application/x-javascript"} {
		got := set(Find("https://x.example/app.js", js, ct))
		if got["fromMarkup"] {
			t.Errorf("%s: markup rule applied to JavaScript", ct)
		}
		if !got["alphaArg"] || !got["betaArg"] {
			t.Errorf("%s: function parameters missing: %v", ct, got)
		}
	}
	if !set(Find("https://x.example/", js, "text/html"))["fromMarkup"] {
		t.Error("markup rule not applied to HTML")
	}
}

func TestFunctionCallsOnOneLine(t *testing.T) {
	// Minified bundles are one line; every call must be seen, not just the last.
	body := `a.get("firstKey");b.set("secondKey",1);c.call("thirdKey")`
	got := set(Find("", body, "application/javascript"))
	for _, want := range []string{"firstKey", "secondKey", "thirdKey"} {
		if !got[want] {
			t.Errorf("missing %q from one-line bundle", want)
		}
	}
}

func TestNestedObjectsEveryOccurrence(t *testing.T) {
	body := `JSON.stringify({ alphaKey: 1 }); x(); JSON.stringify({ "betaKey": 2 });`
	keys := set(nestedObjectKeys(body))
	if !keys["alphaKey"] || !keys["betaKey"] {
		t.Fatalf("nested keys = %v", keys)
	}
}

func TestQueryKeys(t *testing.T) {
	if got := strings.Join(queryKeys("a=1&amp;b=2&c&=x"), ","); got != "a,b,c" {
		t.Fatalf("queryKeys = %q", got)
	}
}

func TestBodyKeys(t *testing.T) {
	cases := map[string]string{
		`{"user":{"email":"a","roles":[{"roleId":1}]},"page":2}`: "email,page,roleId,roles,user",
		`username=bob&password=x&remember`:                       "password,remember,username",
		``:                                                       "",
		`[{"itemId":1},{"qty":2}]`:                               "itemId,qty",
	}
	for body, want := range cases {
		keys := BodyKeys(body)
		sort.Strings(keys)
		if got := strings.Join(keys, ","); got != want {
			t.Errorf("BodyKeys(%q) = %q, want %q", body, got, want)
		}
	}
}

func TestFindJSONSkipsMarkupRules(t *testing.T) {
	// What Chrome renders around a JSON response in headless mode.
	body := `<html><head><meta name="color-scheme" content="light dark"></head><body><pre>{"orderId":1}</pre><div class="json-formatter-container"></div></body></html>`
	got := set(Find("https://x.test/api", body, "application/json; charset=utf-8"))
	if got["color-scheme"] || got["json-formatter-container"] {
		t.Errorf("markup noise from JSON response: %v", got)
	}
	if !got["orderId"] {
		t.Errorf("JSON key missing: %v", got)
	}
}

func TestFindUnwrapsBrowserViewer(t *testing.T) {
	for _, body := range []string{
		`<html><head><meta name="color-scheme" content="light dark"><meta charset="utf-8"></head><body><pre>{"orderId":1,"note":"&lt;b&gt;x&lt;/b&gt;"}</pre><div class="json-formatter-container"></div></body></html>`,
		`<html><head><meta name="color-scheme" content="light dark"></head><body><pre style="word-wrap: break-word; white-space: pre-wrap;">{"orderId":1,"note":"&lt;b&gt;x&lt;/b&gt;"}</pre></body></html>`,
	} {
		got := set(Find("https://x.test/api", body, "text/html"))
		if got["color-scheme"] || got["json-formatter-container"] {
			t.Errorf("viewer markup reported: %v", got)
		}
		if !got["orderId"] || !got["note"] {
			t.Errorf("JSON keys missing: %v", got)
		}
	}
}

func TestUnquotedObjectKeysMinified(t *testing.T) {
	// Real minified SPA patterns: object literals passed to a call.
	body := `this.save({ProductId:m,BasketId:t,quantity:u});http.post(` + "`" + `/rest/basket/${t}/checkout` + "`" + `,{couponData:i,orderDetails:o});register({UserId:x,answer:a})`
	got := set(Find("https://x.test/main.js", body, "application/javascript"))
	for _, want := range []string{"ProductId", "BasketId", "quantity", "couponData", "orderDetails", "UserId", "answer"} {
		if !got[want] {
			t.Errorf("missed unquoted object key %q", want)
		}
	}
	// A ternary must not produce the else-branch identifier as a key.
	tern := set(Find("", `var x = cond?alpha:beta;`, "application/javascript"))
	if tern["beta"] {
		t.Error("ternary else-branch wrongly extracted as a key")
	}
}
