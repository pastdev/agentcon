package jsfilter

import (
	"net/http"
	"strings"
	"testing"

	"github.com/pastdev/agentcon/internal/bouncer/chain"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDenyOptions(t *testing.T) {
	type testCase struct {
		// call is the deny(...) expression the filter returns.
		call string
		want chain.Denial
		// err is text of the filter error when deny() throws.
		err string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		f := load(t, `
import { defineFilter, deny } from "bouncer";
export default defineFilter({ onRequest(req, next) { return `+tc.call+`; } });`, Options{})
		resp, err := chain.Build([]chain.Filter{f}, upstream("ok"))(req(t, "GET", "https://x/", nil))
		require.NoError(t, err)
		require.NotNil(t, resp.Denial)
		if tc.err != "" {
			assert.Contains(t, resp.Denial.Reason, "filter error")
			assert.Contains(t, resp.Denial.Reason, tc.err)
			return
		}
		want := tc.want
		want.By = f.Name()
		assert.Equal(t, &want, resp.Denial)
		assert.Equal(t, want.Status, resp.Status)
	}

	t.Run("reason only", func(t *testing.T) {
		tester(t, testCase{call: `deny("no")`, want: chain.Denial{Reason: "no", Status: 403}})
	})
	t.Run("status", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { status: 428 })`, want: chain.Denial{Reason: "no", Status: 428}})
	})
	t.Run("out of range status is ignored", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { status: 200 })`, want: chain.Denial{Reason: "no", Status: 403}})
	})
	t.Run("type title and extensions", func(t *testing.T) {
		tester(t, testCase{
			call: `deny("needs approval", { status: 428, type: "https://example.com/problems/approval",
  title: "Approval available", extensions: { retry_header: "X-Ask", reasons: ["a", 1, true, null], nested: { deep: [{ k: "v" }] } } })`,
			want: chain.Denial{Reason: "needs approval", Status: 428, Type: "https://example.com/problems/approval",
				Title: "Approval available", Extensions: map[string]any{
					"retry_header": "X-Ask", "reasons": []any{"a", int64(1), true, nil},
					"nested": map[string]any{"deep": []any{map[string]any{"k": "v"}}},
				}},
		})
	})
	t.Run("urn type", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { type: "urn:example:denied" })`,
			want: chain.Denial{Reason: "no", Status: 403, Type: "urn:example:denied"}})
	})
	t.Run("about blank type", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { type: "about:blank" })`,
			want: chain.Denial{Reason: "no", Status: 403, Type: "about:blank"}})
	})
	t.Run("empty extensions", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: {} })`, want: chain.Denial{Reason: "no", Status: 403}})
	})

	t.Run("relative type throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { type: "/problems/x" })`, err: "not an absolute URI"})
	})
	t.Run("non-string type throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { type: 5 })`, err: "type must be a string"})
	})
	t.Run("title without type throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { title: "T" })`, err: "title needs a type"})
	})
	t.Run("title with about blank throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { type: "about:blank", title: "T" })`, err: "title needs a type"})
	})
	t.Run("long title throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { type: "urn:x:y", title: "` + strings.Repeat("t", 201) + `" })`,
			err: "longer than 200"})
	})
	for _, name := range []string{"type", "title", "status", "detail", "instance"} {
		t.Run("reserved extension "+name+" throws", func(t *testing.T) {
			tester(t, testCase{call: `deny("no", { extensions: { ` + name + `: 1 } })`, err: "standard member"})
		})
	}
	t.Run("denied_by extension throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: { denied_by: "me" } })`, err: "set by Bouncer"})
	})
	t.Run("short extension name throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: { ab: 1 } })`, err: "shorter than 3"})
	})
	t.Run("dashed extension name throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: { "retry-header": 1 } })`, err: "letter, digit, or underscore"})
	})
	t.Run("array extensions throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: [1] })`, err: "plain object"})
	})
	t.Run("function value throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: { hook: () => 1 } })`, err: "function is not JSON"})
	})
	t.Run("nested undefined throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: { list: [undefined] } })`, err: "undefined is not JSON"})
	})
	t.Run("nan throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: { num: NaN } })`, err: "NaN is not JSON"})
	})
	t.Run("date throws", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: { when: new Date(0) } })`, err: "Date is not JSON"})
	})
	t.Run("cycle throws", func(t *testing.T) {
		tester(t, testCase{call: `(() => { const a = { b: {} }; a.b.a = a; return deny("no", { extensions: { loop: a } }); })()`,
			err: "cycle is not JSON"})
	})
	t.Run("oversized extensions throw", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: { big: "x".repeat(8200) } })`, err: "over the 8192 byte limit"})
	})
	// {"big":"..."} is the string plus 10 bytes.
	t.Run("extensions exactly at the limit pass", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: { big: "x".repeat(8182) } })`,
			want: chain.Denial{Reason: "no", Status: 403, Extensions: map[string]any{"big": strings.Repeat("x", 8182)}}})
	})
	t.Run("extensions one byte over the limit throw", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: { big: "x".repeat(8183) } })`, err: "over the 8192 byte limit"})
	})
	t.Run("escaping counts toward the limit", func(t *testing.T) {
		// Under the walk's lower bound, but each < encodes as \u003c.
		tester(t, testCase{call: `deny("no", { extensions: { big: "<".repeat(3000) } })`, err: "bytes as JSON, over the 8192 byte limit"})
	})
	t.Run("small shared reference passes", func(t *testing.T) {
		tester(t, testCase{call: `(() => { const s = { k: "v" }; return deny("no", { extensions: { pair: { a: s, b: s } } }); })()`,
			want: chain.Denial{Reason: "no", Status: 403, Extensions: map[string]any{
				"pair": map[string]any{"a": map[string]any{"k": "v"}, "b": map[string]any{"k": "v"}},
			}}})
	})
	t.Run("shared string over the limit throws", func(t *testing.T) {
		tester(t, testCase{call: `(() => { const s = "x".repeat(1024); return deny("no", { extensions: { list: Array(10).fill(s) } }); })()`,
			err: "over the 8192 byte limit"})
	})
	t.Run("doubling graph stops at the limit", func(t *testing.T) {
		// 41 objects that expand to about 2^41 copies as JSON.
		tester(t, testCase{call: `(() => { let o = {}; for (let i = 0; i < 40; i++) o = { a: o, b: o };
  return deny("no", { extensions: { graph: o } }); })()`, err: "over the 8192 byte limit"})
	})
	t.Run("long sparse array stops before allocating", func(t *testing.T) {
		tester(t, testCase{call: `deny("no", { extensions: { list: new Array(1e9) } })`, err: "over the 8192 byte limit"})
	})
}

// TestDenyReused checks that a decision made once at module top level gives
// each request its own denial.
func TestDenyReused(t *testing.T) {
	f := load(t, `
import { defineFilter, deny } from "bouncer";
const NO = deny("no", { status: 451, type: "urn:x:y", extensions: { code: "abc" } });
export default defineFilter({ onRequest(req, next) { return NO; } });`, Options{})
	h := chain.Build([]chain.Filter{f}, upstream("ok"))
	first, err := h(req(t, "GET", "https://x/", nil))
	require.NoError(t, err)
	first.Denial.Reason = "changed"
	second, err := h(req(t, "GET", "https://x/", nil))
	require.NoError(t, err)
	require.NotNil(t, second.Denial)
	assert.Equal(t, "no", second.Denial.Reason)
	assert.Equal(t, 451, second.Status)
	assert.Equal(t, map[string]any{"code": "abc"}, second.Denial.Extensions)
}

// TestDeniedFields checks what onResponse sees when a later filter denied.
func TestDeniedFields(t *testing.T) {
	outer := load(t, `
import { defineFilter, respond } from "bouncer";
export default defineFilter({
  onRequest(req, next) { return next(req); },
  onResponse(res) {
    const d = res.denied;
    try { d.extensions.retry_header = "changed"; } catch {}
    const mutated = d.extensions.retry_header !== "X-Ask" || !Object.isFrozen(d) || !Object.isFrozen(d.extensions);
    return respond(200, JSON.stringify({ ...d, mutated }));
  },
});`, Options{})
	inner := load(t, `
import { defineFilter, deny } from "bouncer";
export default defineFilter({ onRequest() {
  return deny("needs approval", { status: 428, type: "urn:x:approval", title: "Approval", extensions: { retry_header: "X-Ask" } });
} });`, Options{})
	resp, err := chain.Build([]chain.Filter{outer, inner}, upstream("ok"))(req(t, "GET", "https://x/", nil))
	require.NoError(t, err)
	require.Nil(t, resp.Denial)
	require.Equal(t, http.StatusOK, resp.Status)
	b, err := resp.Body.ReadAll()
	require.NoError(t, err)
	assert.JSONEq(t, `{"by":"`+inner.Name()+`","reason":"needs approval","status":428,"type":"urn:x:approval",
		"title":"Approval","extensions":{"retry_header":"X-Ask"},"mutated":false}`, string(b))
}

// TestDeniedDefaults checks the fields a plain denial shows a filter.
func TestDeniedDefaults(t *testing.T) {
	outer := load(t, `
import { defineFilter, respond } from "bouncer";
export default defineFilter({
  onRequest(req, next) { return next(req); },
  onResponse(res) { return respond(200, JSON.stringify(res.denied)); },
});`, Options{})
	inner := load(t, `
import { defineFilter, deny } from "bouncer";
export default defineFilter({ onRequest() { return deny("no"); } });`, Options{})
	resp, err := chain.Build([]chain.Filter{outer, inner}, upstream("ok"))(req(t, "GET", "https://x/", nil))
	require.NoError(t, err)
	b, err := resp.Body.ReadAll()
	require.NoError(t, err)
	assert.JSONEq(t, `{"by":"`+inner.Name()+`","reason":"no","status":403,"type":"about:blank",
		"title":"Request denied","extensions":{}}`, string(b))
}
