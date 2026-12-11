package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/pastdev/agentcon/pkg/bouncer/problem"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestProblemResponses checks that every kind of error Bouncer writes is a
// problem with the right status, title, and denier.
func TestProblemResponses(t *testing.T) {
	type testCase struct {
		profile string
		// do sends the request and returns the response.
		do         func(e *env) (*http.Response, error)
		wantStatus int
		wantTitle  string
		// wantBy is the denied_by extension and header. Empty means
		// neither is set.
		wantBy     string
		wantDetail string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		profile := tc.profile
		if profile == "" {
			profile = scopedProfile
		}
		e := setup(t, profile)
		resp, err := tc.do(e)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, tc.wantStatus, resp.StatusCode, string(body))
		p, ok := problem.Parse(resp.Header.Get("Content-Type"), body)
		require.True(t, ok, "not a problem: %s %s", resp.Header.Get("Content-Type"), body)
		assert.Equal(t, problem.Blank, p.Type)
		assert.Equal(t, tc.wantStatus, p.Status)
		assert.Equal(t, tc.wantTitle, p.Title)
		assert.Contains(t, p.Detail, tc.wantDetail)
		assert.NotContains(t, p.Detail, "agent-bouncer:")
		assert.Equal(t, tc.wantBy, resp.Header.Get("X-Bouncer-Denied-By"))
		if tc.wantBy == "" {
			assert.NotContains(t, p.Extensions, "denied_by")
		} else {
			assert.Equal(t, tc.wantBy, p.Extensions["denied_by"])
		}
	}
	direct := func(path string) func(e *env) (*http.Response, error) {
		return func(e *env) (*http.Response, error) {
			return http.Get(e.proxy.URL + path) //nolint:noctx // test request
		}
	}
	via := func(method, rawURL string) func(e *env) (*http.Response, error) {
		return func(e *env) (*http.Response, error) {
			req, err := http.NewRequest(method, strings.ReplaceAll(rawURL, "PORT", e.port), nil)
			if err != nil {
				return nil, fmt.Errorf("new request: %w", err)
			}
			return e.client.Do(req)
		}
	}

	t.Run("rule denial", func(t *testing.T) {
		tester(t, testCase{
			profile:    strings.Replace(scopedProfile, "unmatched: tunnel", "unmatched: deny", 1),
			do:         via("GET", "https://localhost:PORT/api/v4/projects/group%2Fother"),
			wantStatus: http.StatusForbidden, wantTitle: "Request denied", wantBy: "rules:api default",
			wantDetail: "no rule allows GET",
		})
	})
	t.Run("bad request path", func(t *testing.T) {
		tester(t, testCase{
			do:         via("GET", "https://localhost:PORT/api/v4/projects/group%2Fproj/../../other"),
			wantStatus: http.StatusBadRequest, wantTitle: "Bad request", wantBy: "bouncer",
		})
	})
	t.Run("plain request to the proxy port", func(t *testing.T) {
		tester(t, testCase{
			do:         direct("/"),
			wantStatus: http.StatusNotFound, wantTitle: "Not a proxy request", wantBy: "bouncer",
			wantDetail: "set HTTPS_PROXY",
		})
	})
	t.Run("reverse path with an unknown token", func(t *testing.T) {
		tester(t, testCase{
			do:         direct("/s/nope/localhost/x"),
			wantStatus: http.StatusUnauthorized, wantTitle: "Session required", wantBy: "bouncer",
			wantDetail: "unknown session token",
		})
	})
	t.Run("reverse path to an unconfigured host", func(t *testing.T) {
		tester(t, testCase{
			do:         direct("/s/tok123/example.invalid/x"),
			wantStatus: http.StatusForbidden, wantTitle: "Destination not allowed", wantBy: "bouncer",
			wantDetail: "example.invalid is not a configured service",
		})
	})
	t.Run("absolute form without a session", func(t *testing.T) {
		tester(t, testCase{
			do: func(e *env) (*http.Response, error) {
				u, err := url.Parse(e.proxy.URL)
				if err != nil {
					return nil, fmt.Errorf("proxy url: %w", err)
				}
				c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
				return c.Get("http://example.invalid/") //nolint:noctx // test request
			},
			wantStatus: http.StatusProxyAuthRequired, wantTitle: "Session required", wantBy: "bouncer",
			wantDetail: "missing or unknown session token",
		})
	})
	t.Run("absolute form to a host outside the profile", func(t *testing.T) {
		tester(t, testCase{
			profile:    strings.Replace(scopedProfile, "unmatched: tunnel", "unmatched: deny", 1),
			do:         via("GET", "http://example.invalid/"),
			wantStatus: http.StatusForbidden, wantTitle: "Destination not allowed", wantBy: "bouncer",
			wantDetail: "host not allowed by profile p",
		})
	})
	t.Run("absolute form tunnel to a private address", func(t *testing.T) {
		tester(t, testCase{
			do:         via("GET", "http://127.0.0.1:1/"),
			wantStatus: http.StatusForbidden, wantTitle: "Destination not allowed", wantBy: "bouncer",
		})
	})
	t.Run("refused protocol upgrade", func(t *testing.T) {
		tester(t, testCase{
			do: func(e *env) (*http.Response, error) {
				req, err := http.NewRequest("GET", "https://localhost:"+e.port+"/upgrade", nil)
				if err != nil {
					return nil, fmt.Errorf("new request: %w", err)
				}
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "echo")
				return e.client.Do(req)
			},
			wantStatus: http.StatusForbidden, wantTitle: "Request denied", wantBy: "bouncer",
			wantDetail: "allow_upgrade",
		})
	})
}

func TestSynthetic(t *testing.T) {
	type testCase struct {
		status int
		wantBy string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		resp := synthetic(tc.status, "Some title", "some detail")
		require.Nil(t, resp.Denial, "a synthetic response is not a denial")
		b, err := resp.Body.ReadAll()
		require.NoError(t, err)
		p, ok := problem.Parse(resp.Header.Get("Content-Type"), b)
		require.True(t, ok, string(b))
		assert.Equal(t, problem.Problem{Type: problem.Blank, Title: "Some title", Status: tc.status, Detail: "some detail",
			Extensions: p.Extensions}, p)
		assert.Equal(t, tc.wantBy, resp.Header.Get("X-Bouncer-Denied-By"))
		if tc.wantBy == "" {
			assert.Nil(t, p.Extensions)
			return
		}
		raw, _ := json.Marshal(p.Extensions)
		assert.JSONEq(t, `{"denied_by":"`+tc.wantBy+`"}`, string(raw))
	}

	t.Run("refusal names bouncer", func(t *testing.T) { tester(t, testCase{status: http.StatusForbidden, wantBy: "bouncer"}) })
	t.Run("upstream error names no one", func(t *testing.T) { tester(t, testCase{status: http.StatusBadGateway}) })
}
