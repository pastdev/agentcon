package subreq

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pastdev/agentcon/internal/bouncer/audit"
	"github.com/pastdev/agentcon/internal/bouncer/chain"
	"github.com/pastdev/agentcon/internal/bouncer/policy"
	"github.com/pastdev/agentcon/pkg/bouncer/claims"
	"github.com/pastdev/agentcon/pkg/bouncer/config"
)

// seen is one request a fake upstream or tunnel received.
type seen struct {
	via        string
	method     string
	url        string
	header     http.Header
	body       string
	subrequest *chain.SubrequestInfo
	claims     claims.Set
}

// filterFunc is a Go chain filter for tests.
type filterFunc func(req *chain.Request, next chain.Handler) (*chain.Response, error)

func (filterFunc) Name() string { return "test-filter" }

func (f filterFunc) Handle(req *chain.Request, next chain.Handler) (*chain.Response, error) {
	return f(req, next)
}

// answer is a fake upstream response keyed by URL.
type answer struct {
	status   int
	location string
	body     string
	err      error
	block    bool
}

type env struct {
	router  *Router
	seen    []seen
	audit   []audit.Entry
	answers map[string]answer
	live    bool
}

func newEnv(unmatched string, filters ...chain.Filter) *env {
	e := &env{answers: map[string]answer{}, live: true}
	prof := &policy.Profile{
		Name:      "p",
		Unmatched: unmatched,
		HTTP: []*policy.Service{{
			Config:  &config.Service{Name: "github", Hosts: []string{"github.com", "api.github.com"}, Credentials: []string{"pat"}},
			Filters: filters,
		}},
	}
	respond := func(via string, req *chain.Request) *chain.Response {
		body, _ := req.Body.ReadAll()
		e.seen = append(e.seen, seen{via: via, method: req.Method, url: req.URL.String(), header: req.Header.Clone(),
			body: string(body), subrequest: req.Subrequest, claims: req.Session.Claims})
		a, ok := e.answers[req.URL.String()]
		if !ok {
			a = answer{status: http.StatusOK, body: "ok"}
		}
		if a.block {
			<-req.Ctx.Done()
			return &chain.Response{Status: http.StatusBadGateway, UpstreamErr: req.Ctx.Err()}
		}
		if a.err != nil {
			return &chain.Response{Status: http.StatusBadGateway, UpstreamErr: a.err}
		}
		h := http.Header{}
		if a.location != "" {
			h.Set("Location", a.location)
		}
		return &chain.Response{Status: a.status, Header: h, Body: chain.BytesBody([]byte(a.body))}
	}
	e.router = &Router{
		Session: func(s *chain.Session) (*chain.Session, bool) {
			if !e.live {
				return nil, false
			}
			c := s.Clone()
			c.Claims = claims.Set{"repository": {"github.com/o/r"}}
			return c, true
		},
		Profile: func(name string) (*policy.Profile, bool) { return prof, name == "p" },
		Terminal: func(*policy.Service, int64) chain.Handler {
			return func(req *chain.Request) (*chain.Response, error) { return respond("service", req), nil }
		},
		Tunnel: func(_ *policy.Profile, req *chain.Request) (*chain.Response, error) {
			return respond("tunnel", req), nil
		},
		Audit: func(a audit.Entry) { e.audit = append(e.audit, a) },
	}
	return e
}

func parent(depth int) *chain.Request {
	u, _ := url.Parse("https://github.com/o/r.git/git-receive-pack")
	p := &chain.Request{Ctx: context.Background(), Transport: chain.TransportHTTP, Method: http.MethodPost, URL: u,
		Header: http.Header{}, Body: chain.BytesBody(nil), Session: &chain.Session{ID: "s1", Profile: "p", Claims: claims.Set{}}}
	if depth > 0 {
		p.Subrequest = &chain.SubrequestInfo{Filter: "outer", Depth: depth, Parent: "GET x"}
	}
	return p
}

func TestDo(t *testing.T) {
	type testCase struct {
		env       *env
		parent    *chain.Request
		spec      chain.SubrequestSpec
		wantErr   string
		wantURL   string
		status    int
		denied    string
		seen      []seen
		auditN    int
		auditDeny bool
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		p := tc.parent
		if p == nil {
			p = parent(0)
		}
		resp, u, err := tc.env.router.Do(p, chain.SubrequestCaller{Filter: "probe"}, tc.spec)
		if tc.wantErr != "" {
			require.ErrorContains(t, err, tc.wantErr)
			return
		}
		require.NoError(t, err)
		if tc.wantURL != "" {
			assert.Equal(t, tc.wantURL, u.String())
		}
		if tc.status != 0 {
			assert.Equal(t, tc.status, resp.Status)
		}
		if tc.denied != "" {
			require.NotNil(t, resp.Denial)
			assert.Contains(t, resp.Denial.Reason, tc.denied)
		} else {
			assert.Nil(t, resp.Denial)
		}
		if tc.seen != nil {
			require.Len(t, tc.env.seen, len(tc.seen))
			for i, want := range tc.seen {
				got := tc.env.seen[i]
				assert.Equal(t, want.via, got.via, "hop %d via", i)
				assert.Equal(t, want.method, got.method, "hop %d method", i)
				assert.Equal(t, want.url, got.url, "hop %d url", i)
				assert.Equal(t, want.body, got.body, "hop %d body", i)
				for k := range want.header {
					assert.Equal(t, want.header.Get(k), got.header.Get(k), "hop %d header %s", i, k)
				}
			}
		}
		if tc.auditN != 0 {
			require.Len(t, tc.env.audit, tc.auditN)
			for _, a := range tc.env.audit {
				require.NotNil(t, a.Subrequest)
				assert.Equal(t, "probe", a.Subrequest.Filter)
			}
		}
		if tc.auditDeny {
			require.NotEmpty(t, tc.env.audit)
			assert.Equal(t, audit.DecisionDeny, tc.env.audit[len(tc.env.audit)-1].Decision)
		}
	}

	for _, await := range []bool{false, true} {
		t.Run(fmt.Sprintf("a subrequest takes its parent's await=%v and strips the header", await), func(t *testing.T) {
			var sawReq *chain.Request
			e := newEnv(config.UnmatchedDeny, filterFunc(func(req *chain.Request, next chain.Handler) (*chain.Response, error) {
				sawReq = req
				return next(req)
			}))
			p := parent(0)
			p.AwaitApproval = await
			tester(t, testCase{
				env:    e,
				parent: p,
				// A filter cannot opt in for its parent.
				spec:   chain.SubrequestSpec{URL: "https://api.github.com/repos/o/r", Header: http.Header{chain.AwaitHeader: {"1"}}},
				status: http.StatusOK,
				auditN: 1,
			})
			require.NotNil(t, sawReq)
			assert.Equal(t, await, sawReq.AwaitApproval)
			assert.Empty(t, sawReq.Header.Values(chain.AwaitHeader), "filters never see the header")
			require.Len(t, e.seen, 1)
			assert.Empty(t, e.seen[0].header.Values(chain.AwaitHeader), "the upstream never sees the header")
		})
	}
	t.Run("a subrequest waits when its parent must", func(t *testing.T) {
		type parentCase struct {
			name string
			make func() *chain.Request
			want bool
		}
		committed := parent(0)
		committed.Forwarded()
		ssh := &chain.Request{Ctx: context.Background(), Transport: chain.TransportSSH, Session: parent(0).Session,
			SSH: &chain.SSHInfo{Host: "github.com", Kind: "git", Command: "git-receive-pack 'o/r.git'"}}
		for _, pc := range []parentCase{
			{"plain http", func() *chain.Request { return parent(0) }, false},
			{"ssh", func() *chain.Request { return ssh }, true},
			{"committed http", func() *chain.Request { return committed }, true},
		} {
			var sawReq *chain.Request
			e := newEnv(config.UnmatchedDeny, filterFunc(func(req *chain.Request, next chain.Handler) (*chain.Response, error) {
				sawReq = req
				return next(req)
			}))
			_, _, err := e.router.Do(pc.make(), chain.SubrequestCaller{Filter: "probe"}, chain.SubrequestSpec{URL: "https://api.github.com/repos/o/r"})
			require.NoError(t, err, pc.name)
			require.NotNil(t, sawReq, pc.name)
			assert.Equal(t, pc.want, sawReq.AwaitApproval, pc.name)
			assert.Equal(t, pc.want, sawReq.MustWait(), pc.name)
			// The flag carries one level further down.
			var grandchild *chain.Request
			e2 := newEnv(config.UnmatchedDeny, filterFunc(func(req *chain.Request, next chain.Handler) (*chain.Response, error) {
				grandchild = req
				return next(req)
			}))
			_, _, err = e2.router.Do(sawReq, chain.SubrequestCaller{Filter: "probe"}, chain.SubrequestSpec{URL: "https://api.github.com/repos/o/r"})
			require.NoError(t, err, pc.name)
			assert.Equal(t, pc.want, grandchild.AwaitApproval, pc.name+" grandchild")
		}
	})
	t.Run("a write two levels down commits every ancestor", func(t *testing.T) {
		// original -> GET subrequest -> a filter on it sends a POST.
		var e *env
		var mid *chain.Request
		nested := filterFunc(func(req *chain.Request, next chain.Handler) (*chain.Response, error) {
			if req.Method == http.MethodGet && req.Subrequest != nil && req.Subrequest.Depth == 1 {
				mid = req
				resp, _, err := e.router.Do(req, chain.SubrequestCaller{Filter: "inner"},
					chain.SubrequestSpec{URL: "https://api.github.com/repos/o/r/issues", Method: http.MethodPost})
				if err != nil {
					return nil, err
				}
				closeBody(resp)
			}
			return next(req)
		})
		e = newEnv(config.UnmatchedDeny, nested)
		original := parent(0)
		original.Method = http.MethodGet
		_, _, err := e.router.Do(original, chain.SubrequestCaller{Filter: "outer"}, chain.SubrequestSpec{URL: "https://api.github.com/repos/o/r"})
		require.NoError(t, err)
		require.NotNil(t, mid)
		var posted bool
		for _, s := range e.seen {
			posted = posted || s.method == http.MethodPost
		}
		require.True(t, posted, "the POST reached the upstream")
		assert.Equal(t, chain.UnwatchedWait, original.Unwatched(chain.UnwatchedRetry), "the original request must not invite a retry")
		assert.Equal(t, chain.UnwatchedWait, mid.Unwatched(chain.UnwatchedRetry), "nor the GET between them")
	})
	t.Run("a redirect after a forwarded write waits", func(t *testing.T) {
		// POST -> 303 -> GET, with a check on each hop.
		type hop struct {
			method string
			wait   bool
		}
		var hops []hop
		record := filterFunc(func(req *chain.Request, next chain.Handler) (*chain.Response, error) {
			hops = append(hops, hop{req.Method, req.AwaitApproval})
			return next(req)
		})
		e := newEnv(config.UnmatchedDeny, record)
		e.answers["https://api.github.com/repos/o/r/merge"] = answer{status: http.StatusSeeOther, location: "https://api.github.com/repos/o/r/result"}
		p := parent(0)
		p.Method = http.MethodGet
		resp, _, err := e.router.Do(p, chain.SubrequestCaller{Filter: "probe"}, chain.SubrequestSpec{URL: "https://api.github.com/repos/o/r/merge", Method: http.MethodPost})
		require.NoError(t, err)
		closeBody(resp)
		assert.Equal(t, []hop{{http.MethodPost, false}, {http.MethodGet, true}}, hops,
			"the first write may fail fast, and the hop after it must wait")
		assert.True(t, p.MustWait())
	})
	t.Run("a write that fails fast before forwarding commits nothing", func(t *testing.T) {
		refuse := filterFunc(func(*chain.Request, chain.Handler) (*chain.Response, error) {
			return chain.ApprovalRequired("f", "Merge?", nil), nil
		})
		e := newEnv(config.UnmatchedDeny, refuse)
		p := parent(0)
		p.Method = http.MethodGet
		resp, _, err := e.router.Do(p, chain.SubrequestCaller{Filter: "probe"}, chain.SubrequestSpec{URL: "https://api.github.com/repos/o/r", Method: http.MethodPost})
		require.NoError(t, err)
		assert.Equal(t, http.StatusPreconditionRequired, resp.Status)
		assert.Equal(t, chain.UnwatchedRetry, p.Unwatched(chain.UnwatchedRetry))
	})
	t.Run("a tunneled write commits its parent", func(t *testing.T) {
		e := newEnv(config.UnmatchedTunnel)
		p := parent(0)
		p.Method = http.MethodGet
		_, _, err := e.router.Do(p, chain.SubrequestCaller{Filter: "probe"}, chain.SubrequestSpec{URL: "https://example.com/hook", Method: http.MethodPost})
		require.NoError(t, err)
		require.Len(t, e.seen, 1)
		assert.Equal(t, "tunnel", e.seen[0].via)
		assert.Equal(t, chain.UnwatchedWait, p.Unwatched(chain.UnwatchedRetry))
	})
	t.Run("the first write subrequest can still fail fast", func(t *testing.T) {
		var sawReq *chain.Request
		e := newEnv(config.UnmatchedDeny, filterFunc(func(req *chain.Request, next chain.Handler) (*chain.Response, error) {
			sawReq = req
			return next(req)
		}))
		p := parent(0)
		_, _, err := e.router.Do(p, chain.SubrequestCaller{Filter: "probe"}, chain.SubrequestSpec{URL: "https://api.github.com/repos/o/r", Method: http.MethodPost})
		require.NoError(t, err)
		assert.False(t, sawReq.AwaitApproval, "nothing was sent when the child prompts")
		assert.True(t, p.MustWait(), "the parent waits after sending it")
	})
	for method, want := range map[string]string{http.MethodGet: chain.UnwatchedRetry, http.MethodPost: chain.UnwatchedWait} {
		t.Run("a "+method+" subrequest commits its parent when it would repeat a write", func(t *testing.T) {
			e := newEnv(config.UnmatchedDeny)
			p := parent(0)
			tester(t, testCase{env: e, parent: p, spec: chain.SubrequestSpec{URL: "https://api.github.com/repos/o/r", Method: method},
				status: http.StatusOK, auditN: 1})
			assert.Equal(t, want, p.Unwatched(chain.UnwatchedRetry))
		})
	}
	t.Run("an intercepted host runs the service chain", func(t *testing.T) {
		var sawReq *chain.Request
		e := newEnv(config.UnmatchedDeny, filterFunc(func(req *chain.Request, next chain.Handler) (*chain.Response, error) {
			sawReq = req
			return next(req)
		}))
		tester(t, testCase{
			env:     e,
			spec:    chain.SubrequestSpec{URL: "https://api.github.com:443/repos/o/r/rules/branches/main#x", Header: http.Header{"Accept": {"application/json"}}},
			wantURL: "https://api.github.com/repos/o/r/rules/branches/main",
			status:  http.StatusOK,
			seen:    []seen{{via: "service", method: http.MethodGet, url: "https://api.github.com/repos/o/r/rules/branches/main", header: http.Header{"Accept": {"application/json"}}}},
			auditN:  1,
		})
		require.NotNil(t, sawReq)
		assert.Equal(t, "github", sawReq.Service)
		assert.Equal(t, &chain.SubrequestInfo{Filter: "probe", Depth: 1, Parent: "POST github.com/o/r.git/git-receive-pack"}, sawReq.Subrequest)
		assert.Equal(t, claims.Set{"repository": {"github.com/o/r"}}, sawReq.Session.Claims, "a subrequest reads the session's live claims")
		assert.Equal(t, "github", e.audit[0].Service)
		assert.Equal(t, audit.DecisionAllow, e.audit[0].Decision)
	})
	t.Run("a service filter can deny a subrequest", func(t *testing.T) {
		tester(t, testCase{
			env: newEnv(config.UnmatchedDeny, filterFunc(func(*chain.Request, chain.Handler) (*chain.Response, error) {
				return chain.Deny("guard", "no"), nil
			})),
			spec:      chain.SubrequestSpec{URL: "https://api.github.com/x"},
			denied:    "no",
			auditDeny: true,
		})
	})
	t.Run("an empty path becomes slash", func(t *testing.T) {
		tester(t, testCase{
			env:  newEnv(config.UnmatchedDeny),
			spec: chain.SubrequestSpec{URL: "https://api.github.com"},
			seen: []seen{{via: "service", method: http.MethodGet, url: "https://api.github.com/"}},
		})
	})
	t.Run("a dot segment is denied like an agent request", func(t *testing.T) {
		tester(t, testCase{
			env:    newEnv(config.UnmatchedDeny),
			spec:   chain.SubrequestSpec{URL: "https://api.github.com/a/%2e%2e/b"},
			status: http.StatusBadRequest,
			denied: "dot segment",
		})
	})
	t.Run("an unmatched host is denied under unmatched deny", func(t *testing.T) {
		tester(t, testCase{
			env:       newEnv(config.UnmatchedDeny),
			spec:      chain.SubrequestSpec{URL: "https://hooks.example.com/x"},
			status:    http.StatusForbidden,
			denied:    "host not allowed by profile p",
			auditDeny: true,
		})
	})
	t.Run("an unmatched host is tunneled under unmatched tunnel", func(t *testing.T) {
		e := newEnv(config.UnmatchedTunnel)
		tester(t, testCase{
			env:  e,
			spec: chain.SubrequestSpec{URL: "https://hooks.example.com/x", Method: http.MethodPost, Body: []byte("hi")},
			seen: []seen{{via: "tunnel", method: http.MethodPost, url: "https://hooks.example.com/x", body: "hi"}},
		})
		assert.Equal(t, audit.DecisionTunnel, e.audit[0].Decision)
	})
	t.Run("depth past the cap rejects", func(t *testing.T) {
		tester(t, testCase{
			env:     newEnv(config.UnmatchedDeny),
			parent:  parent(chain.MaxSubrequestDepth),
			spec:    chain.SubrequestSpec{URL: "https://api.github.com/x"},
			wantErr: "subrequest: depth 5 exceeds limit 4",
		})
	})
	t.Run("depth grows from the parent", func(t *testing.T) {
		var got *chain.SubrequestInfo
		tester(t, testCase{
			env: newEnv(config.UnmatchedDeny, filterFunc(func(req *chain.Request, next chain.Handler) (*chain.Response, error) {
				got = req.Subrequest
				return next(req)
			})),
			parent: parent(3),
			spec:   chain.SubrequestSpec{URL: "https://api.github.com/x"},
		})
		require.NotNil(t, got)
		assert.Equal(t, 4, got.Depth)
	})
	t.Run("redirects are followed through the chain", func(t *testing.T) {
		e := newEnv(config.UnmatchedTunnel)
		e.answers["https://api.github.com/repos/old/r"] = answer{status: http.StatusMovedPermanently, location: "/repositories/1"}
		e.answers["https://api.github.com/repositories/1"] = answer{status: http.StatusTemporaryRedirect, location: "https://objects.example.com/blob"}
		tester(t, testCase{
			env: e,
			spec: chain.SubrequestSpec{URL: "https://api.github.com/repos/old/r",
				Header: http.Header{"Authorization": {"Bearer x"}, "Accept": {"a/b"}}},
			wantURL: "https://objects.example.com/blob",
			status:  http.StatusOK,
			seen: []seen{
				{via: "service", method: http.MethodGet, url: "https://api.github.com/repos/old/r", header: http.Header{"Authorization": {"Bearer x"}}},
				{via: "service", method: http.MethodGet, url: "https://api.github.com/repositories/1", header: http.Header{"Authorization": {"Bearer x"}}},
				{via: "tunnel", method: http.MethodGet, url: "https://objects.example.com/blob", header: http.Header{"Authorization": nil, "Accept": {"a/b"}}},
			},
			auditN: 3,
		})
	})
	t.Run("303 after a POST becomes a GET without a body", func(t *testing.T) {
		e := newEnv(config.UnmatchedDeny)
		e.answers["https://api.github.com/a"] = answer{status: http.StatusSeeOther, location: "/b"}
		tester(t, testCase{
			env:  e,
			spec: chain.SubrequestSpec{URL: "https://api.github.com/a", Method: http.MethodPost, Body: []byte("x")},
			seen: []seen{
				{via: "service", method: http.MethodPost, url: "https://api.github.com/a", body: "x"},
				{via: "service", method: http.MethodGet, url: "https://api.github.com/b"},
			},
		})
	})
	t.Run("308 resends the method and body", func(t *testing.T) {
		e := newEnv(config.UnmatchedDeny)
		e.answers["https://api.github.com/a"] = answer{status: http.StatusPermanentRedirect, location: "/b"}
		tester(t, testCase{
			env:  e,
			spec: chain.SubrequestSpec{URL: "https://api.github.com/a", Method: http.MethodPut, Body: []byte("x")},
			seen: []seen{
				{via: "service", method: http.MethodPut, url: "https://api.github.com/a", body: "x"},
				{via: "service", method: http.MethodPut, url: "https://api.github.com/b", body: "x"},
			},
		})
	})
	t.Run("manual returns the redirect", func(t *testing.T) {
		e := newEnv(config.UnmatchedDeny)
		e.answers["https://api.github.com/a"] = answer{status: http.StatusFound, location: "/b"}
		tester(t, testCase{
			env:     e,
			spec:    chain.SubrequestSpec{URL: "https://api.github.com/a", Manual: true},
			wantURL: "https://api.github.com/a",
			status:  http.StatusFound,
			seen:    []seen{{via: "service", method: http.MethodGet, url: "https://api.github.com/a"}},
		})
	})
	t.Run("too many redirects rejects", func(t *testing.T) {
		e := newEnv(config.UnmatchedDeny)
		e.answers["https://api.github.com/loop"] = answer{status: http.StatusFound, location: "/loop"}
		tester(t, testCase{
			env:     e,
			spec:    chain.SubrequestSpec{URL: "https://api.github.com/loop"},
			wantErr: "subrequest: stopped after 5 redirects",
		})
		assert.Len(t, e.seen, chain.MaxSubrequestRedirects+1)
	})
	t.Run("a redirect to another scheme rejects", func(t *testing.T) {
		e := newEnv(config.UnmatchedDeny)
		e.answers["https://api.github.com/a"] = answer{status: http.StatusFound, location: "ftp://x/y"}
		tester(t, testCase{
			env:     e,
			spec:    chain.SubrequestSpec{URL: "https://api.github.com/a"},
			wantErr: `redirect to unsupported scheme "ftp"`,
		})
	})
	t.Run("an upstream failure rejects", func(t *testing.T) {
		e := newEnv(config.UnmatchedDeny)
		e.answers["https://api.github.com/a"] = answer{err: errors.New("connection refused")}
		tester(t, testCase{
			env:     e,
			spec:    chain.SubrequestSpec{URL: "https://api.github.com/a"},
			wantErr: "connection refused",
			auditN:  1,
		})
		assert.Equal(t, audit.DecisionError, e.audit[0].Decision)
	})
	t.Run("a timeout rejects", func(t *testing.T) {
		e := newEnv(config.UnmatchedDeny)
		e.answers["https://api.github.com/slow"] = answer{block: true}
		start := time.Now()
		tester(t, testCase{
			env:     e,
			spec:    chain.SubrequestSpec{URL: "https://api.github.com/slow", Timeout: 50 * time.Millisecond},
			wantErr: "deadline exceeded",
		})
		assert.Less(t, time.Since(start), 5*time.Second)
	})
	t.Run("a cancelled parent rejects", func(t *testing.T) {
		e := newEnv(config.UnmatchedDeny)
		e.answers["https://api.github.com/slow"] = answer{block: true}
		p := parent(0)
		ctx, cancel := context.WithCancel(context.Background())
		p.Ctx = ctx
		cancel()
		tester(t, testCase{
			env:     e,
			parent:  p,
			spec:    chain.SubrequestSpec{URL: "https://api.github.com/slow"},
			wantErr: "context canceled",
		})
	})
	t.Run("an ended session rejects", func(t *testing.T) {
		e := newEnv(config.UnmatchedDeny)
		e.live = false
		tester(t, testCase{
			env:     e,
			spec:    chain.SubrequestSpec{URL: "https://api.github.com/a"},
			wantErr: "session is no longer valid",
		})
	})
	t.Run("invalid input rejects", func(t *testing.T) {
		for _, c := range []struct {
			spec chain.SubrequestSpec
			want string
		}{
			{chain.SubrequestSpec{URL: "/relative"}, "must be http or https"},
			{chain.SubrequestSpec{URL: "ftp://x/y"}, "must be http or https"},
			{chain.SubrequestSpec{URL: "https://u:p@api.github.com/"}, "must not carry user info"}, //nolint:gosec // not a credential
			{chain.SubrequestSpec{URL: "https://api.github.com/", Method: "get"}, "non-canonical method"},
			{chain.SubrequestSpec{URL: "https://api.github.com/", Method: "CONNECT"}, "method CONNECT is not allowed"},
		} {
			tester(t, testCase{env: newEnv(config.UnmatchedDeny), spec: c.spec, wantErr: c.want})
		}
	})
	t.Run("hop headers are dropped", func(t *testing.T) {
		e := newEnv(config.UnmatchedDeny)
		tester(t, testCase{
			env:  e,
			spec: chain.SubrequestSpec{URL: "https://api.github.com/a", Header: http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}}},
		})
		assert.Empty(t, e.seen[0].header.Get("Upgrade"))
		assert.Empty(t, e.seen[0].header.Get("Connection"))
	})
}

func TestReleaseOnClose(t *testing.T) {
	t.Run("closing a streamed body cancels the context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		pr, pw := io.Pipe()
		resp := releaseOnClose(&chain.Response{Status: 200, Body: chain.NewBody(pr)}, cancel)
		go func() {
			_, _ = pw.Write([]byte("data"))
			_ = pw.Close()
		}()
		b, err := resp.Body.ReadAll()
		require.NoError(t, err)
		assert.Equal(t, "data", string(b))
		require.NoError(t, ctx.Err(), "the context lives until the body is closed")
		require.NoError(t, resp.Body.Close())
		assert.Error(t, ctx.Err())
	})
	t.Run("a body in memory cancels at once", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		releaseOnClose(&chain.Response{Status: 200, Body: chain.BytesBody([]byte("x"))}, cancel)
		assert.Error(t, ctx.Err())
	})
}
