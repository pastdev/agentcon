package host

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pastdev/agentcon/internal/bouncer/prompter"
	"github.com/pastdev/agentcon/pkg/bouncer/mgmt"
	"github.com/pastdev/agentcon/pkg/bouncer/prompt"
)

// pipeTerminal is a pipe whose raw mode does nothing.
type pipeTerminal struct {
	*io.PipeReader
}

func (pipeTerminal) Raw() (func(), error) { return func() {}, nil }

type watchSettled struct {
	conn    int
	id      string
	created time.Time
	answer  prompt.Answer
	decline bool
}

// watchServer is the daemon behind every fakePromptClient. Each Connect
// returns a new connection numbered from 1.
type watchServer struct {
	mu    sync.Mutex
	list  []prompt.Pending
	conns int
	got   []watchSettled
	// stale, when set, is listed instead of list, like a poll that has not
	// caught up with the daemon.
	stale   []prompt.Pending
	listErr map[int]error
	setErr  map[int]error
	connErr []error
	// refuse fails every Connect while set.
	refuse bool
	// watchIDs counts the polls under each watcher id.
	watchIDs map[string]int
	// released lists the watcher ids released, in order.
	released []string
}

func (s *watchServer) setList(list ...prompt.Pending) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = list
}

func (s *watchServer) settled() []watchSettled {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]watchSettled(nil), s.got...)
}

func (s *watchServer) connect(context.Context) (PromptClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refuse {
		return nil, errors.New("no sidecar")
	}
	if len(s.connErr) > 0 {
		err := s.connErr[0]
		s.connErr = s.connErr[1:]
		if err != nil {
			return nil, err
		}
	}
	s.conns++
	return &fakePromptClient{s: s, conn: s.conns}, nil
}

type fakePromptClient struct {
	s    *watchServer
	conn int
}

func (c *fakePromptClient) ReleaseWatcher(_ context.Context, id string) error {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	c.s.released = append(c.s.released, id)
	return nil
}

func (c *fakePromptClient) WatchPrompts(_ context.Context, id string) ([]prompt.Pending, error) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if c.s.watchIDs == nil {
		c.s.watchIDs = map[string]int{}
	}
	c.s.watchIDs[id]++
	err := c.s.listErr[c.conn]
	if err != nil {
		return nil, err
	}
	if c.s.stale != nil {
		return append([]prompt.Pending(nil), c.s.stale...), nil
	}
	return append([]prompt.Pending(nil), c.s.list...), nil
}

// settle records st and, like the daemon, refuses it with a 404 unless a
// listed prompt has its id and creation time.
func (c *fakePromptClient) settle(st watchSettled) error {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	st.conn = c.conn
	c.s.got = append(c.s.got, st)
	err := c.s.setErr[c.conn]
	if err != nil {
		return err
	}
	ref := prompt.Ref{ID: st.id, Created: st.created}
	for i, p := range c.s.list {
		if ref.Matches(p) {
			c.s.list = append(c.s.list[:i], c.s.list[i+1:]...)
			return nil
		}
	}
	return &mgmt.StatusError{Code: http.StatusNotFound, Message: "no such pending prompt"}
}

func (c *fakePromptClient) AnswerPending(_ context.Context, p prompt.Pending, a prompt.Answer) error {
	return c.settle(watchSettled{id: p.ID, created: p.Created, answer: a})
}

func (c *fakePromptClient) DeclinePending(_ context.Context, p prompt.Pending) error {
	return c.settle(watchSettled{id: p.ID, created: p.Created, decline: true})
}

func TestWatch(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	p1 := prompt.Pending{ID: "a1", Kind: prompt.KindConfirm, Source: "filter:f", Message: "push", Created: now, Expires: now.Add(time.Minute)}
	p2 := prompt.Pending{ID: "b2", Kind: prompt.KindText, Source: "bitwarden:v", Message: "code", Created: now.Add(time.Second), Expires: now}

	// step acts on the scenario: keys to type, a server change, or output
	// to wait for.
	type step struct {
		keys   string
		change func(*watchServer)
		wait   string
		// cancel ends the watch context.
		cancel bool
	}
	type testCase struct {
		server    *watchServer
		steps     []step
		wantErr   string
		wantConns int
		wantSettl []watchSettled
		wantOrder []string
		// wantReleased is whether the lease is released on exit.
		wantReleased bool
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		r, w := io.Pipe()
		var out lockedBuffer
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- watch(ctx, pipeTerminal{r}, WatchOptions{Out: &out, Connect: tc.server.connect, Interval: 5 * time.Millisecond},
				watchClock{now: func() time.Time { return now }, reconnectFirst: time.Millisecond, reconnectMax: 2 * time.Millisecond}, prompter.Style{})
		}()
		t.Cleanup(func() {
			cancel()
			_ = w.Close()
		})
		for _, st := range tc.steps {
			switch {
			case st.keys != "":
				_, err := io.WriteString(w, st.keys)
				require.NoError(t, err)
			case st.change != nil:
				st.change(tc.server)
			case st.cancel:
				cancel()
			case st.wait != "":
				require.Eventually(t, func() bool { return strings.Contains(out.String(), st.wait) },
					2*time.Second, 2*time.Millisecond, "never saw %q in %q", st.wait, out.String())
			}
		}
		var err error
		select {
		case err = <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("watch did not end: %q", out.String())
		}
		if tc.wantErr != "" {
			require.EqualError(t, err, tc.wantErr)
			assert.Empty(t, out.String())
		} else {
			require.NoError(t, err)
		}
		got := out.String()
		assert.Equal(t, tc.wantSettl, tc.server.settled())
		tc.server.mu.Lock()
		ids := tc.server.watchIDs
		released := tc.server.released
		tc.server.mu.Unlock()
		if len(ids) > 0 {
			require.Len(t, ids, 1, "every poll, across reconnects, uses one watcher id")
			for id := range ids {
				assert.Regexp(t, `^[0-9a-f]{16}$`, id)
				if tc.wantReleased {
					assert.Equal(t, []string{id}, released)
				}
			}
		}
		if tc.wantConns != 0 {
			tc.server.mu.Lock()
			assert.Equal(t, tc.wantConns, tc.server.conns)
			tc.server.mu.Unlock()
		}
		at := 0
		for _, want := range tc.wantOrder {
			i := strings.Index(got[at:], want)
			require.GreaterOrEqual(t, i, 0, "%q out of order in %q", want, got)
			at += i + len(want)
		}
	}

	t.Run("answers prompts as they arrive", func(t *testing.T) {
		tester(t, testCase{
			server: &watchServer{},
			steps: []step{
				{wait: "watching"}, {change: func(s *watchServer) { s.setList(p1) }},
				{wait: "=== APPROVAL [a1]"}, {keys: "y\r"}, {wait: "✔   filter:f          push"}, {keys: "\x03"},
			},
			wantSettl:    []watchSettled{{conn: 1, id: "a1", created: now, answer: prompt.Answer{Allow: true}}},
			wantOrder:    []string{"bouncer: watching for prompts (Ctrl-C exits)", "✔   filter:f          push", "bouncer: stopped watching"},
			wantReleased: true,
		})
	})
	t.Run("ctrl-c leaves the showing prompt pending", func(t *testing.T) {
		tester(t, testCase{
			server:    &watchServer{list: []prompt.Pending{p1}},
			steps:     []step{{wait: "[a1]"}, {keys: "y\x03"}},
			wantOrder: []string{"…   filter:f          push", "bouncer: stopped watching"},
		})
	})
	t.Run("vanished prompts are labeled by expiry", func(t *testing.T) {
		tester(t, testCase{
			server: &watchServer{list: []prompt.Pending{p1}},
			steps: []step{
				{wait: "[a1]"}, {change: func(s *watchServer) { s.setList() }}, {wait: "↗   filter:f          push"},
				{change: func(s *watchServer) { s.setList(p2) }}, {wait: "=== INPUT [b2]"},
				{change: func(s *watchServer) { s.setList() }}, {wait: "◷   bitwarden:v       code"}, {keys: "\x04"},
			},
		})
	})
	t.Run("a queued prompt that vanishes is reported after the showing one", func(t *testing.T) {
		tester(t, testCase{
			server: &watchServer{list: []prompt.Pending{p1, p2}},
			steps: []step{
				{wait: "[a1]"}, {change: func(s *watchServer) { s.setList(p1) }},
				// Let a poll notice before answering.
				{change: func(*watchServer) { time.Sleep(30 * time.Millisecond) }},
				{keys: "n\r"}, {wait: "◷·  bitwarden:v"}, {keys: "\x03"},
			},
			wantSettl: []watchSettled{{conn: 1, id: "a1", created: now, answer: prompt.Answer{}}},
			wantOrder: []string{"✘   filter:f          push", "◷·  bitwarden:v       code"},
		})
	})
	t.Run("not found on answer is settled elsewhere", func(t *testing.T) {
		tester(t, testCase{
			server:    &watchServer{list: []prompt.Pending{p1}, setErr: map[int]error{1: &mgmt.StatusError{Code: http.StatusNotFound, Message: "gone"}}},
			steps:     []step{{wait: "[a1]"}, {keys: "y\r"}, {wait: "↗   filter:f          push"}, {keys: "\x03"}},
			wantSettl: []watchSettled{{conn: 1, id: "a1", created: now, answer: prompt.Answer{Allow: true}}},
		})
	})
	t.Run("a refused answer is reported without reconnecting", func(t *testing.T) {
		tester(t, testCase{
			server:    &watchServer{list: []prompt.Pending{p1}, setErr: map[int]error{1: &mgmt.StatusError{Code: http.StatusForbidden, Message: "prompts.cli: false"}}},
			steps:     []step{{wait: "[a1]"}, {keys: "y\r"}, {wait: "!   filter:f          push (not settled: prompts.cli: false)"}, {keys: "\x03"}},
			wantSettl: []watchSettled{{conn: 1, id: "a1", created: now, answer: prompt.Answer{Allow: true}}},
		})
	})
	t.Run("a failed poll reconnects and shows the prompt again", func(t *testing.T) {
		tester(t, testCase{
			server: &watchServer{list: []prompt.Pending{p1}, connErr: []error{nil, errors.New("no sidecar")}},
			steps: []step{
				{wait: "[a1]"}, {keys: "y"},
				{change: func(s *watchServer) {
					s.mu.Lock()
					s.listErr = map[int]error{1: errors.New("connection refused")}
					s.mu.Unlock()
				}},
				{wait: "bouncer: reconnected\r\n\r\n=== APPROVAL [a1]"}, {keys: "s\r"}, {wait: "✔*  filter:f          push"}, {keys: "\x03"},
			},
			wantSettl: []watchSettled{{conn: 2, id: "a1", created: now, answer: prompt.Answer{Allow: true, Remember: true}}},
			wantOrder: []string{
				"…   filter:f          push (dropped while disconnected)", "bouncer: disconnected (list prompts: connection refused), reconnecting",
				"bouncer: reconnected", "=== APPROVAL [a1]", "✔*  filter:f          push",
			},
		})
	})
	t.Run("an answer that never arrives reconnects", func(t *testing.T) {
		tester(t, testCase{
			server: &watchServer{list: []prompt.Pending{p1}, setErr: map[int]error{1: errors.New("connection reset")}},
			steps: []step{
				{wait: "[a1]"}, {keys: "y\r"}, {wait: "bouncer: reconnected\r\n\r\n=== APPROVAL [a1]"},
				{keys: "n\r"}, {wait: "✘   filter:f          push"}, {keys: "\x03"},
			},
			wantSettl: []watchSettled{
				{conn: 1, id: "a1", created: now, answer: prompt.Answer{Allow: true}},
				{conn: 2, id: "a1", created: now, answer: prompt.Answer{}},
			},
			wantOrder: []string{"!   filter:f          push (not settled: connection reset)", "bouncer: disconnected (connection reset), reconnecting", "✘   filter:f          push"},
		})
	})
	// The daemon reuses an id once its prompt settles. Here a1 is answered
	// elsewhere and a new a1 is raised while the old one is on screen.
	replaced := p1
	replaced.Created = now.Add(5 * time.Second)
	replaced.Message = "delete"
	t.Run("a replacement with the shown id drops the typed input", func(t *testing.T) {
		tester(t, testCase{
			server: &watchServer{list: []prompt.Pending{p1}},
			steps: []step{
				{wait: "=== APPROVAL [a1]"}, {keys: "y"},
				{change: func(s *watchServer) { s.setList(replaced) }},
				{wait: "↗   filter:f          push"}, {wait: "=== APPROVAL [a1]"}, {wait: "delete"},
				{keys: "n\r"}, {wait: "✘   filter:f          delete"}, {keys: "\x03"},
			},
			wantSettl: []watchSettled{{conn: 1, id: "a1", created: replaced.Created, answer: prompt.Answer{}}},
			wantOrder: []string{"push", "> y", "↗   filter:f          push", "delete", "> n", "✘   filter:f          delete"},
		})
	})
	t.Run("an answer that races a replacement is refused", func(t *testing.T) {
		tester(t, testCase{
			server: &watchServer{list: []prompt.Pending{p1}},
			steps: []step{
				{wait: "=== APPROVAL [a1]"},
				// Polls keep listing the old a1 while the daemon has the new one.
				{change: func(s *watchServer) {
					s.mu.Lock()
					s.stale = []prompt.Pending{p1}
					s.list = []prompt.Pending{replaced}
					s.mu.Unlock()
				}},
				{keys: "y\r"}, {wait: "↗   filter:f          push"},
				{change: func(s *watchServer) {
					s.mu.Lock()
					s.stale = nil
					s.mu.Unlock()
				}},
				{wait: "delete"}, {keys: "\x03"},
			},
			wantSettl: []watchSettled{{conn: 1, id: "a1", created: now, answer: prompt.Answer{Allow: true}}},
			wantOrder: []string{"push", "↗   filter:f          push", "=== APPROVAL [a1]", "delete", "…   filter:f          delete"},
		})
	})
	t.Run("exiting while waiting to reconnect", func(t *testing.T) {
		tester(t, testCase{
			server: &watchServer{list: []prompt.Pending{p1}},
			steps: []step{
				{wait: "[a1]"},
				{change: func(s *watchServer) {
					s.mu.Lock()
					s.refuse = true
					s.listErr = map[int]error{1: errors.New("connection refused")}
					s.mu.Unlock()
				}},
				{wait: "bouncer: disconnected"}, {cancel: true},
			},
			wantOrder: []string{"bouncer: disconnected (list prompts: connection refused), reconnecting", "bouncer: stopped watching"},
		})
	})
	t.Run("a failed first connect is returned", func(t *testing.T) {
		tester(t, testCase{
			server:  &watchServer{connErr: []error{errors.New("no running bouncer")}},
			wantErr: "connect bouncer: no running bouncer",
		})
	})
	t.Run("a failed first poll is returned", func(t *testing.T) {
		tester(t, testCase{
			server:    &watchServer{list: []prompt.Pending{p1}, listErr: map[int]error{1: errors.New("401 unauthorized")}},
			wantErr:   "list prompts: 401 unauthorized",
			wantConns: 1,
		})
	})
}

func TestWatchNeedsTerminal(t *testing.T) {
	err := Watch(context.Background(), WatchOptions{})
	require.ErrorIs(t, err, ErrNotTerminal)
}

// TestWatchInterval checks that an interval too slow to renew the lease is
// refused before connecting.
func TestWatchInterval(t *testing.T) {
	type testCase struct {
		interval time.Duration
		wantErr  string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		connected := false
		r, w := io.Pipe()
		t.Cleanup(func() { _ = w.Close() })
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := watch(ctx, pipeTerminal{r}, WatchOptions{Interval: tc.interval, Connect: func(context.Context) (PromptClient, error) {
			connected = true
			return nil, errors.New("stop here")
		}}, watchClock{now: time.Now}, prompter.Style{})
		if tc.wantErr != "" {
			require.EqualError(t, err, tc.wantErr)
			assert.False(t, connected, "refused before connecting")
			return
		}
		require.EqualError(t, err, "connect bouncer: stop here")
	}

	t.Run("default", func(t *testing.T) { tester(t, testCase{}) })
	t.Run("half the lease", func(t *testing.T) { tester(t, testCase{interval: mgmt.WatcherLease / 2}) })
	t.Run("longer than half the lease", func(t *testing.T) {
		tester(t, testCase{interval: 3 * time.Second, wantErr: "watch interval 3s is longer than half the 5s watcher lease"})
	})
	t.Run("longer than the lease", func(t *testing.T) {
		tester(t, testCase{interval: 10 * time.Second, wantErr: "watch interval 10s is longer than half the 5s watcher lease"})
	})
}
