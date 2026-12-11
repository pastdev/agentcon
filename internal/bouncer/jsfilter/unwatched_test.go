package jsfilter

import (
	"context"
	"net/http"
	"testing"

	"github.com/pastdev/agentcon/internal/bouncer/chain"
	"github.com/pastdev/agentcon/internal/bouncer/kv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unwatchedApprover answers like the daemon with nobody watching: an
// opted-in ask that did not ask to wait fails fast, and any other ask is
// approved.
type unwatchedApprover struct {
	got []chain.AskRequest
}

func (a *unwatchedApprover) Ask(_ context.Context, r chain.AskRequest) (bool, error) {
	a.got = append(a.got, r)
	if r.Unwatched == chain.UnwatchedRetry && !r.Await {
		return false, chain.ErrApprovalRequired
	}
	return true, nil
}

type unwatchedClaims struct {
	got []chain.ClaimRequest
}

func (c *unwatchedClaims) RequestClaim(_ context.Context, r chain.ClaimRequest) (bool, error) {
	c.got = append(c.got, r)
	if r.Unwatched == chain.UnwatchedRetry && !r.Await {
		return false, chain.ErrApprovalRequired
	}
	return true, nil
}

func TestUnwatched(t *testing.T) {
	type testCase struct {
		src       string
		ssh       bool
		await     bool
		store     *kv.Store
		wantAllow bool
		// wantApproval is the prompt of the expected approval-required
		// denial.
		wantApproval string
		wantClaim    bool
		wantDenial   string
		wantErr      string
		// wantAsk is the Unwatched mode the approver saw, if any.
		wantAsk string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		ap := &unwatchedApprover{}
		cl := &unwatchedClaims{}
		f := load(t, tc.src, Options{Env: &chain.Env{Approver: ap, Claims: cl}, KV: tc.store})
		r := req(t, "PUT", "https://api.example.com/merge", nil)
		if tc.ssh {
			r = &chain.Request{Ctx: context.Background(), Transport: chain.TransportSSH, Session: &chain.Session{ID: "s1"},
				SSH: &chain.SSHInfo{Host: "h", Kind: "exec", Command: "x"}}
		}
		r.AwaitApproval = tc.await
		resp, err := chain.Build([]chain.Filter{f}, upstream("ok"))(r)
		require.NoError(t, err)
		switch {
		case tc.wantApproval != "":
			require.NotNil(t, resp.Denial, "expected approval required")
			assert.Equal(t, http.StatusPreconditionRequired, resp.Status)
			p := resp.Denial.Problem()
			assert.Equal(t, chain.ApprovalRequiredType, p.Type)
			assert.Equal(t, "Operator approval required", p.Title)
			assert.Equal(t, f.Name(), p.Extensions["denied_by"])
			assert.Equal(t, chain.AwaitHeader, p.Extensions["retry_header"])
			assert.Equal(t, "1", p.Extensions["retry_value"])
			assert.Equal(t, tc.wantApproval, p.Extensions["prompt"])
			assert.Contains(t, p.Detail, tc.wantApproval+" No operator is watching")
			if tc.wantClaim {
				assert.Equal(t, "claim", p.Extensions["prompt_kind"])
				assert.Equal(t, map[string]string{"type": "repository", "value": "g/p"}, p.Extensions["claim"])
			} else {
				assert.Equal(t, "confirm", p.Extensions["prompt_kind"])
			}
		case tc.wantDenial != "":
			require.NotNil(t, resp.Denial)
			assert.Equal(t, tc.wantDenial, resp.Denial.Reason)
		case tc.wantErr != "":
			require.NotNil(t, resp.Denial)
			assert.Contains(t, resp.Denial.Reason, tc.wantErr)
		default:
			assert.Nil(t, resp.Denial, "%+v", resp.Denial)
		}
		if tc.wantAsk != "" {
			require.Len(t, ap.got, 1)
			assert.Equal(t, tc.wantAsk, ap.got[0].Unwatched)
			assert.Equal(t, tc.await, ap.got[0].Await)
		}
	}
	askRetry := `import { defineFilter, ask, deny } from "bouncer";
export default defineFilter({
  async onRequest(req, next) {
    if (await ask("Merge it?", { unwatched: "retry" })) return next(req);
    return deny("merge refused");
  },
  async onSSH(req, next) {
    if (await ask("Run it?", { unwatched: "retry" })) return next(req);
    return deny("refused");
  },
});`

	t.Run("opted-in ask fails fast", func(t *testing.T) {
		tester(t, testCase{src: askRetry, wantApproval: "Merge it?", wantAsk: chain.UnwatchedRetry})
	})
	t.Run("await header waits", func(t *testing.T) {
		tester(t, testCase{src: askRetry, await: true, wantAllow: true, wantAsk: chain.UnwatchedRetry})
	})
	t.Run("default ask waits", func(t *testing.T) {
		tester(t, testCase{src: `import { defineFilter, ask, deny } from "bouncer";
export default defineFilter({ async onRequest(req, next) { return (await ask("Merge it?")) ? next(req) : deny("no"); } });`,
			wantAllow: true, wantAsk: chain.UnwatchedWait})
	})
	t.Run("ssh always waits", func(t *testing.T) {
		tester(t, testCase{src: askRetry, ssh: true, wantAllow: true, wantAsk: chain.UnwatchedWait})
	})
	t.Run("try catch cannot intercept it", func(t *testing.T) {
		tester(t, testCase{src: `import { defineFilter, ask, deny } from "bouncer";
export default defineFilter({
  async onRequest(req, next) {
    try { await ask("Merge it?", { unwatched: "retry" }); } catch (e) { return deny("caught"); } finally { return deny("finally"); }
  },
});`, wantApproval: "Merge it?"})
	})
	t.Run("ask after an await still ends the request", func(t *testing.T) {
		tester(t, testCase{src: `import { defineFilter, ask, deny } from "bouncer";
export default defineFilter({
  async onRequest(req, next) {
    await Promise.resolve();
    const ok = await ask("Merge it?", { unwatched: "retry" });
    return ok ? next(req) : deny("refused");
  },
});`, wantApproval: "Merge it?"})
	})
	t.Run("kv writes before the ask stay", func(t *testing.T) {
		store, err := kv.Open(t.TempDir() + "/kv.json")
		require.NoError(t, err)
		tester(t, testCase{store: store, src: `import { defineFilter, ask, deny, kv } from "bouncer";
export default defineFilter({
  async onRequest(req, next) {
    await kv.set("seen", "yes");
    if (await ask("Merge it?", { unwatched: "retry" })) return next(req);
    return deny("refused");
  },
});`, wantApproval: "Merge it?"})
		f := load(t, `import { defineFilter, deny, kv } from "bouncer";
export default defineFilter({ async onRequest(req, next) { return deny(String(await kv.get("seen"))); } });`, Options{KV: store})
		resp, err := chain.Build([]chain.Filter{f}, upstream("ok"))(req(t, "GET", "https://x/", nil))
		require.NoError(t, err)
		require.NotNil(t, resp.Denial)
		assert.Equal(t, "yes", resp.Denial.Reason)
	})
	t.Run("the filter keeps working after an approval interrupt", func(t *testing.T) {
		ap := &unwatchedApprover{}
		f := load(t, askRetry, Options{Env: &chain.Env{Approver: ap}})
		h := chain.Build([]chain.Filter{f}, upstream("ok"))
		first, err := h(req(t, "PUT", "https://api.example.com/merge", nil))
		require.NoError(t, err)
		require.Equal(t, http.StatusPreconditionRequired, first.Status)
		r := req(t, "PUT", "https://api.example.com/merge", nil)
		r.AwaitApproval = true
		second, err := h(r)
		require.NoError(t, err)
		assert.Nil(t, second.Denial)
	})
	t.Run("opted-in claim fails fast", func(t *testing.T) {
		tester(t, testCase{src: `import { defineFilter, requestClaim, deny } from "bouncer";
export default defineFilter({
  async onRequest(req, next) {
    if (await requestClaim("repository", "g/p", "Use g/p?", { unwatched: "retry" })) return next(req);
    return deny("out of scope");
  },
});`, wantApproval: "Use g/p?", wantClaim: true})
	})
	t.Run("claim without a prompt describes the claim", func(t *testing.T) {
		tester(t, testCase{src: `import { defineFilter, requestClaim, deny } from "bouncer";
export default defineFilter({
  async onRequest(req, next) {
    if (await requestClaim("repository", "g/p", undefined, { unwatched: "retry" })) return next(req);
    return deny("out of scope");
  },
});`, wantApproval: "Add claim repository=g/p?", wantClaim: true})
	})
	t.Run("invalid unwatched throws", func(t *testing.T) {
		tester(t, testCase{src: `import { defineFilter, ask, deny } from "bouncer";
export default defineFilter({ async onRequest(req, next) { return (await ask("x", { unwatched: "later" })) ? next(req) : deny("no"); } });`,
			wantErr: `ask: unwatched must be "wait" or "retry"`})
	})
}

// TestUnwatchedAfterForward checks that a prompt after the request was
// forwarded only fails fast when a retry cannot repeat a write.
func TestUnwatchedAfterForward(t *testing.T) {
	type testCase struct {
		src      string
		method   string
		wantFast bool
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		ap := &unwatchedApprover{}
		f := load(t, tc.src, Options{Env: &chain.Env{Approver: ap}})
		forwarded := 0
		terminal := func(*chain.Request) (*chain.Response, error) {
			forwarded++
			return &chain.Response{Status: 200, Header: http.Header{}, Body: chain.BytesBody([]byte("ok"))}, nil
		}
		resp, err := chain.Build([]chain.Filter{f}, terminal)(req(t, tc.method, "https://api.example.com/x", nil))
		require.NoError(t, err)
		assert.Equal(t, 1, forwarded)
		require.Len(t, ap.got, 1)
		if tc.wantFast {
			assert.Equal(t, http.StatusPreconditionRequired, resp.Status)
			assert.Equal(t, chain.UnwatchedRetry, ap.got[0].Unwatched)
			return
		}
		assert.Nil(t, resp.Denial, "the prompt waited and was approved")
		assert.Equal(t, chain.UnwatchedWait, ap.got[0].Unwatched)
	}
	afterNext := `import { defineFilter, ask, deny } from "bouncer";
export default defineFilter({
  async onRequest(req, next) {
    const res = await next(req);
    return (await ask("Keep it?", { unwatched: "retry" })) ? res : deny("refused");
  },
});`
	inResponse := `import { defineFilter, ask, deny } from "bouncer";
export default defineFilter({
  async onResponse(res, req) {
    if (!(await ask("Show it?", { unwatched: "retry" }))) return deny("withheld");
  },
});`

	t.Run("a POST forwarded before the ask waits", func(t *testing.T) {
		tester(t, testCase{src: afterNext, method: "POST"})
	})
	t.Run("a GET forwarded before the ask fails fast", func(t *testing.T) {
		tester(t, testCase{src: afterNext, method: "GET", wantFast: true})
	})
	t.Run("onResponse after a DELETE waits", func(t *testing.T) {
		tester(t, testCase{src: inResponse, method: "DELETE"})
	})
	t.Run("onResponse after a GET fails fast", func(t *testing.T) {
		tester(t, testCase{src: inResponse, method: "GET", wantFast: true})
	})
}
