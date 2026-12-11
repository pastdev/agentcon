package daemon

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pastdev/agentcon/pkg/bouncer/mgmt"
	"github.com/pastdev/agentcon/pkg/bouncer/problem"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWatchers(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	w := newWatchers()
	w.now = func() time.Time { return now }

	assert.False(t, w.present(), "none at start")
	w.touch("a")
	assert.Equal(t, 1, w.count())
	now = now.Add(WatcherLease - time.Millisecond)
	assert.True(t, w.present(), "still within the lease")
	w.touch("a")
	now = now.Add(WatcherLease - time.Millisecond)
	assert.True(t, w.present(), "a poll extends the lease")
	now = now.Add(time.Millisecond)
	assert.False(t, w.present(), "lapsed 5s after the last poll")

	w.touch("a")
	w.touch("b")
	assert.Equal(t, 2, w.count())
	w.release("a")
	assert.Equal(t, 1, w.count(), "release ends a lease at once")
	w.release("b")

	done := w.addLocal()
	assert.True(t, w.present(), "a local prompter counts")
	done()
	done()
	assert.False(t, w.present(), "a released local prompter stops counting, once")
}

func TestWatcherControl(t *testing.T) {
	type testCase struct {
		config     string
		watcher    string
		wantStatus int
		// wantWatchers is the status count after the poll.
		wantWatchers int
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		dir := t.TempDir()
		cfg := filepath.Join(dir, "config.yaml")
		require.NoError(t, os.WriteFile(cfg, []byte("default_profile: p\nprofiles:\n  p: {}\n"+tc.config), 0o600))
		state := filepath.Join(dir, "state")
		d, err := New(Options{ConfigPath: cfg, StateDir: state})
		require.NoError(t, err)
		token, err := os.ReadFile(AdminTokenPath(state))
		require.NoError(t, err)
		srv := httptest.NewServer(d.Control())
		t.Cleanup(srv.Close)
		c := mgmt.New(srv.URL, strings.TrimSpace(string(token)))

		_, err = c.WatchPrompts(t.Context(), tc.watcher)
		if tc.wantStatus != 0 {
			var se *mgmt.StatusError
			require.ErrorAs(t, err, &se)
			assert.Equal(t, tc.wantStatus, se.Code)
		} else {
			require.NoError(t, err)
		}
		st, err := c.Status(t.Context())
		require.NoError(t, err)
		assert.Equal(t, tc.wantWatchers, st.Watchers)
		assert.Equal(t, tc.wantWatchers > 0, d.watchers.present())
		if tc.wantWatchers == 0 {
			return
		}
		require.NoError(t, c.ReleaseWatcher(t.Context(), tc.watcher))
		st, err = c.Status(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 0, st.Watchers, "release ends the lease")
	}

	t.Run("a poll registers a lease", func(t *testing.T) {
		tester(t, testCase{watcher: "abc123", wantWatchers: 1})
	})
	t.Run("cli false refuses the lease", func(t *testing.T) {
		tester(t, testCase{config: "prompts: {cli: false}\n", watcher: "abc123", wantStatus: http.StatusForbidden})
	})
	t.Run("an invalid id is refused", func(t *testing.T) {
		tester(t, testCase{watcher: "a/b", wantStatus: http.StatusBadRequest})
	})
	t.Run("a plain list registers nothing", func(t *testing.T) {
		tester(t, testCase{watcher: "", wantWatchers: 0})
	})
}

func TestWatcherControlProblem(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte("default_profile: p\nprofiles:\n  p: {}\nprompts: {cli: false}\n"), 0o600))
	state := filepath.Join(dir, "state")
	d, err := New(Options{ConfigPath: cfg, StateDir: state})
	require.NoError(t, err)
	token, err := os.ReadFile(AdminTokenPath(state))
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/_bouncer/prompts?watcher=abc", nil)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	d.Control().ServeHTTP(rec, req)
	p, ok := problem.Parse(rec.Header().Get("Content-Type"), rec.Body.Bytes())
	require.True(t, ok, rec.Body.String())
	assert.Equal(t, http.StatusForbidden, p.Status)
	assert.Contains(t, p.Detail, "prompts.cli: false")
}
