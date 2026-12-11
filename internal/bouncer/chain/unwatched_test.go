package chain

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unwatchedApprover fails an opted-in ask that did not ask to wait, as
// the daemon does with nobody watching, and approves any other.
type unwatchedApprover struct{ got []AskRequest }

func (a *unwatchedApprover) Ask(_ context.Context, r AskRequest) (bool, error) {
	a.got = append(a.got, r)
	if r.Unwatched == UnwatchedRetry && !r.Await {
		return false, ErrApprovalRequired
	}
	return true, nil
}

func TestRuleUnwatched(t *testing.T) {
	type testCase struct {
		unwatched  string
		await      bool
		wantStatus int
		wantMode   string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		rule := "          - action: ask\n            prompt: merge?\n            methods: [PUT]\n"
		if tc.unwatched != "" {
			rule += "            unwatched: " + tc.unwatched + "\n"
		}
		svc := loadRules(t, "\n        rules:\n"+rule)
		ap := &unwatchedApprover{}
		req := httpReq(t, "PUT", "https://gitlab.com/x", nil)
		req.AwaitApproval = tc.await
		resp, err := Build([]Filter{NewRules(svc, &Env{Approver: ap})}, upstreamOK)(req)
		require.NoError(t, err)
		require.Len(t, ap.got, 1)
		assert.Equal(t, tc.wantMode, ap.got[0].Unwatched)
		assert.Equal(t, tc.await, ap.got[0].Await)
		if tc.wantStatus != http.StatusPreconditionRequired {
			assert.Nil(t, resp.Denial)
			return
		}
		require.NotNil(t, resp.Denial)
		assert.Equal(t, http.StatusPreconditionRequired, resp.Status)
		p := resp.Denial.Problem()
		assert.Equal(t, ApprovalRequiredType, p.Type)
		assert.Equal(t, "Operator approval required", p.Title)
		assert.Equal(t, http.StatusPreconditionRequired, p.Status)
		assert.Equal(t, "merge? No operator is watching for prompts. Retry with X-Bouncer-Await-Approval: 1 to wait for an answer.", p.Detail)
		assert.Equal(t, map[string]any{
			"denied_by": resp.Denial.By, "retry_header": AwaitHeader, "retry_value": "1", "prompt_kind": "confirm", "prompt": "merge?",
		}, p.Extensions)
		assert.Contains(t, resp.Denial.By, "rules[0]")
	}

	t.Run("retry fails fast", func(t *testing.T) {
		tester(t, testCase{unwatched: "retry", wantMode: UnwatchedRetry, wantStatus: http.StatusPreconditionRequired})
	})
	t.Run("retry with await waits", func(t *testing.T) {
		tester(t, testCase{unwatched: "retry", await: true, wantMode: UnwatchedRetry})
	})
	t.Run("wait waits", func(t *testing.T) {
		tester(t, testCase{unwatched: "wait", wantMode: UnwatchedWait})
	})
	t.Run("unset waits", func(t *testing.T) {
		tester(t, testCase{wantMode: UnwatchedWait})
	})
}

func TestTakeAwait(t *testing.T) {
	type testCase struct {
		values []string
		want   bool
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		h := http.Header{"Other": {"x"}}
		for _, v := range tc.values {
			h.Add(AwaitHeader, v)
		}
		assert.Equal(t, tc.want, TakeAwait(h))
		assert.Empty(t, h.Values(AwaitHeader), "the header is always stripped")
		assert.Equal(t, "x", h.Get("Other"))
	}

	t.Run("one", func(t *testing.T) { tester(t, testCase{values: []string{"1"}, want: true}) })
	t.Run("absent", func(t *testing.T) { tester(t, testCase{}) })
	t.Run("other value", func(t *testing.T) { tester(t, testCase{values: []string{"true"}}) })
	t.Run("empty", func(t *testing.T) { tester(t, testCase{values: []string{""}}) })
	t.Run("repeated", func(t *testing.T) { tester(t, testCase{values: []string{"1", "1"}}) })
	t.Run("nil header", func(t *testing.T) { assert.False(t, TakeAwait(nil)) })
}

func TestRequestUnwatched(t *testing.T) {
	http := &Request{Transport: TransportHTTP}
	ssh := &Request{Transport: TransportSSH}
	assert.Equal(t, UnwatchedRetry, http.Unwatched(UnwatchedRetry))
	assert.Equal(t, UnwatchedWait, http.Unwatched(UnwatchedWait))
	assert.Equal(t, UnwatchedWait, http.Unwatched(""))
	assert.Equal(t, UnwatchedWait, ssh.Unwatched(UnwatchedRetry), "SSH always waits")
}

func TestForwarded(t *testing.T) {
	type testCase struct {
		method string
		want   string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		root := &Request{Transport: TransportHTTP, Method: http.MethodGet}
		mid := &Request{Transport: TransportHTTP, Method: http.MethodGet, Parent: root}
		leaf := &Request{Transport: TransportHTTP, Method: tc.method, Parent: mid}
		leaf.Forwarded()
		for name, r := range map[string]*Request{"root": root, "mid": mid, "leaf": leaf} {
			assert.Equal(t, tc.want, r.Unwatched(UnwatchedRetry), name)
		}
	}

	t.Run("a forwarded write commits every ancestor", func(t *testing.T) { tester(t, testCase{method: http.MethodPost, want: UnwatchedWait}) })
	t.Run("a forwarded read commits nothing", func(t *testing.T) { tester(t, testCase{method: http.MethodGet, want: UnwatchedRetry}) })
	t.Run("ssh is never marked", func(t *testing.T) {
		r := &Request{Transport: TransportSSH, Method: ""}
		r.Forwarded()
		assert.False(t, r.committed.Load())
	})
}

func TestBuildCommits(t *testing.T) {
	type testCase struct {
		method string
		want   string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		req := httpReq(t, tc.method, "https://x/", nil)
		var during string
		inner := filterFunc(func(r *Request, next Handler) (*Response, error) {
			during = r.Unwatched(UnwatchedRetry)
			return next(r)
		})
		_, err := Build([]Filter{inner}, upstreamOK)(req)
		require.NoError(t, err)
		assert.Equal(t, UnwatchedRetry, during, "nothing was forwarded yet")
		assert.Equal(t, tc.want, req.Unwatched(UnwatchedRetry))
	}

	t.Run("POST", func(t *testing.T) { tester(t, testCase{method: "POST", want: UnwatchedWait}) })
	t.Run("PUT", func(t *testing.T) { tester(t, testCase{method: "PUT", want: UnwatchedWait}) })
	t.Run("GET", func(t *testing.T) { tester(t, testCase{method: "GET", want: UnwatchedRetry}) })
	t.Run("HEAD", func(t *testing.T) { tester(t, testCase{method: "HEAD", want: UnwatchedRetry}) })
}
