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
	answer  prompt.Answer
	decline bool
}

// watchServer is the daemon behind every fakePromptClient. Each Connect
// returns a new connection numbered from 1.
type watchServer struct {
	mu      sync.Mutex
	list    []prompt.Pending
	conns   int
	got     []watchSettled
	listErr map[int]error
	setErr  map[int]error
	connErr []error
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

func (c *fakePromptClient) Prompts(context.Context) ([]prompt.Pending, error) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	err := c.s.listErr[c.conn]
	if err != nil {
		return nil, err
	}
	return append([]prompt.Pending(nil), c.s.list...), nil
}

func (c *fakePromptClient) settle(st watchSettled) error {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	st.conn = c.conn
	c.s.got = append(c.s.got, st)
	err := c.s.setErr[c.conn]
	if err == nil {
		for i, p := range c.s.list {
			if p.ID == st.id {
				c.s.list = append(c.s.list[:i], c.s.list[i+1:]...)
				break
			}
		}
	}
	return err
}

func (c *fakePromptClient) AnswerPrompt(_ context.Context, id string, a prompt.Answer) error {
	return c.settle(watchSettled{id: id, answer: a})
}

func (c *fakePromptClient) DeclinePrompt(_ context.Context, id string) error {
	return c.settle(watchSettled{id: id, decline: true})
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
	}
	type testCase struct {
		server    *watchServer
		steps     []step
		wantErr   string
		wantSettl []watchSettled
		wantOrder []string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		r, w := io.Pipe()
		var out lockedBuffer
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- watch(ctx, pipeTerminal{r}, WatchOptions{Out: &out, Connect: tc.server.connect, Interval: 5 * time.Millisecond},
				watchClock{now: func() time.Time { return now }, reconnectFirst: time.Millisecond, reconnectMax: 2 * time.Millisecond})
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
		} else {
			require.NoError(t, err)
		}
		got := out.String()
		assert.Equal(t, tc.wantSettl, tc.server.settled())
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
				{wait: "approval needed [a1]"}, {keys: "y\r"}, {wait: "[a1] allowed"}, {keys: "\x03"},
			},
			wantSettl: []watchSettled{{conn: 1, id: "a1", answer: prompt.Answer{Allow: true}}},
			wantOrder: []string{"bouncer: watching for prompts (Ctrl-C exits)", "[a1] allowed", "bouncer: stopped watching"},
		})
	})
	t.Run("ctrl-c leaves the showing prompt pending", func(t *testing.T) {
		tester(t, testCase{
			server:    &watchServer{list: []prompt.Pending{p1}},
			steps:     []step{{wait: "[a1]"}, {keys: "y\x03"}},
			wantOrder: []string{"[a1] left pending", "bouncer: stopped watching"},
		})
	})
	t.Run("vanished prompts are labeled by expiry", func(t *testing.T) {
		tester(t, testCase{
			server: &watchServer{list: []prompt.Pending{p1}},
			steps: []step{
				{wait: "[a1]"}, {change: func(s *watchServer) { s.setList() }}, {wait: "[a1] settled elsewhere"},
				{change: func(s *watchServer) { s.setList(p2) }}, {wait: "input needed [b2]"},
				{change: func(s *watchServer) { s.setList() }}, {wait: "[b2] expired"}, {keys: "\x04"},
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
				{keys: "n\r"}, {wait: "before it was shown"}, {keys: "\x03"},
			},
			wantSettl: []watchSettled{{conn: 1, id: "a1", answer: prompt.Answer{}}},
			wantOrder: []string{"[a1] denied", "[b2] expired before it was shown (bitwarden:v: code)"},
		})
	})
	t.Run("not found on answer is settled elsewhere", func(t *testing.T) {
		tester(t, testCase{
			server:    &watchServer{list: []prompt.Pending{p1}, setErr: map[int]error{1: &mgmt.StatusError{Code: http.StatusNotFound, Message: "gone"}}},
			steps:     []step{{wait: "[a1]"}, {keys: "y\r"}, {wait: "[a1] settled elsewhere"}, {keys: "\x03"}},
			wantSettl: []watchSettled{{conn: 1, id: "a1", answer: prompt.Answer{Allow: true}}},
		})
	})
	t.Run("a refused answer is reported without reconnecting", func(t *testing.T) {
		tester(t, testCase{
			server:    &watchServer{list: []prompt.Pending{p1}, setErr: map[int]error{1: &mgmt.StatusError{Code: http.StatusForbidden, Message: "prompts.cli: false"}}},
			steps:     []step{{wait: "[a1]"}, {keys: "y\r"}, {wait: "[a1] not settled: prompts.cli: false"}, {keys: "\x03"}},
			wantSettl: []watchSettled{{conn: 1, id: "a1", answer: prompt.Answer{Allow: true}}},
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
				{wait: "bouncer: reconnected"}, {wait: "approval needed [a1]"}, {keys: "s\r"}, {wait: "[a1] allowed"}, {keys: "\x03"},
			},
			wantSettl: []watchSettled{{conn: 2, id: "a1", answer: prompt.Answer{Allow: true, Remember: true}}},
			wantOrder: []string{
				"[a1] dropped", "bouncer: disconnected (list prompts: connection refused), reconnecting",
				"bouncer: reconnected", "approval needed [a1]", "[a1] allowed",
			},
		})
	})
	t.Run("an answer that never arrives reconnects", func(t *testing.T) {
		tester(t, testCase{
			server: &watchServer{list: []prompt.Pending{p1}, setErr: map[int]error{1: errors.New("connection reset")}},
			steps: []step{
				{wait: "[a1]"}, {keys: "y\r"}, {wait: "bouncer: reconnected"}, {wait: "approval needed [a1]"},
				{keys: "n\r"}, {wait: "[a1] denied"}, {keys: "\x03"},
			},
			wantSettl: []watchSettled{
				{conn: 1, id: "a1", answer: prompt.Answer{Allow: true}},
				{conn: 2, id: "a1", answer: prompt.Answer{}},
			},
			wantOrder: []string{"[a1] not settled: connection reset", "bouncer: disconnected (connection reset), reconnecting", "[a1] denied"},
		})
	})
	t.Run("a failed first connect is returned", func(t *testing.T) {
		tester(t, testCase{
			server:  &watchServer{connErr: []error{errors.New("no running bouncer")}},
			wantErr: "connect bouncer: no running bouncer",
		})
	})
}

func TestWatchNeedsTerminal(t *testing.T) {
	err := Watch(context.Background(), WatchOptions{})
	require.ErrorIs(t, err, ErrNotTerminal)
}
