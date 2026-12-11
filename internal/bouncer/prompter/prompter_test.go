package prompter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pastdev/agentcon/pkg/bouncer/prompt"
)

// fakeTerminal is a pipe that records raw mode.
type fakeTerminal struct {
	*io.PipeReader
	mu       sync.Mutex
	raw      int
	switches int
}

func (f *fakeTerminal) Raw() (func(), error) {
	f.mu.Lock()
	f.raw++
	f.switches++
	f.mu.Unlock()
	return func() {
		f.mu.Lock()
		f.raw--
		f.mu.Unlock()
	}, nil
}

func (f *fakeTerminal) isRaw() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.raw > 0
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p) //nolint:wrapcheck // thin adapter: return the buffer's result as-is
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type settled struct {
	id      string
	created time.Time
	answer  prompt.Answer
	decline bool
}

// fakeSettler records settlements and fails those listed in errs.
type fakeSettler struct {
	mu   sync.Mutex
	got  []settled
	errs map[string]error
}

func (f *fakeSettler) record(s settled) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, s)
	return f.errs[s.id]
}

func (f *fakeSettler) Answer(_ context.Context, p prompt.Pending, a prompt.Answer) error {
	return f.record(settled{id: p.ID, created: p.Created, answer: a})
}

func (f *fakeSettler) Decline(_ context.Context, p prompt.Pending) error {
	return f.record(settled{id: p.ID, created: p.Created, decline: true})
}

func (f *fakeSettler) settled() []settled {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]settled(nil), f.got...)
}

var now = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func pending(id string, kind prompt.Kind) prompt.Pending {
	return prompt.Pending{ID: id, Kind: kind, Source: "filter:f", Message: "msg " + id, Expires: now.Add(42 * time.Second)}
}

// step is one action in a scenario: an event to send, keys to type, or
// output to wait for.
type step struct {
	event *Event
	keys  string
	wait  string
	pause time.Duration
	// burst, with keys, types keys every 10ms for this long in the
	// background while later steps run.
	burst time.Duration
	// bursting checks that a background burst is still typing.
	bursting bool
	// burstDone waits for a background burst to finish.
	burstDone bool
}

func send(ev Event) step     { return step{event: &ev} }
func typed(keys string) step { return step{keys: keys} }
func wait(s string) step     { return step{wait: s} }

func pause(d time.Duration) step { return step{pause: d} }

func burst(keys string, d time.Duration) step { return step{keys: keys, burst: d} }

func TestRun(t *testing.T) {
	type testCase struct {
		opts      Options
		errs      map[string]error
		steps     []step
		wantDone  bool
		wantSettl []settled
		wantOut   []string
		hideOut   []string
		// wantOrder lists output fragments that appear in this order.
		wantOrder []string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		r, w := io.Pipe()
		tty := &fakeTerminal{PipeReader: r}
		var out lockedBuffer
		s := &fakeSettler{errs: tc.errs}
		events := make(chan Event)
		tc.opts.Now = func() time.Time { return now }
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- Run(ctx, tty, &out, events, s, tc.opts) }()
		t.Cleanup(func() {
			cancel()
			_ = w.Close()
			assert.NoError(t, <-done)
		})
		var bursting sync.WaitGroup
		burstEnd := time.Time{}
		t.Cleanup(bursting.Wait)
		for _, st := range tc.steps {
			switch {
			case st.burst > 0:
				burstEnd = time.Now().Add(st.burst)
				bursting.Go(func() {
					for time.Now().Before(burstEnd) {
						_, _ = io.WriteString(w, st.keys)
						time.Sleep(10 * time.Millisecond)
					}
				})
			case st.burstDone:
				bursting.Wait()
			case st.bursting:
				require.True(t, time.Now().Before(burstEnd), "the burst ended first: %q", out.String())
			case st.event != nil:
				select {
				case events <- *st.event:
				case err := <-done:
					t.Fatalf("Run ended early (%v): %q", err, out.String())
				}
			case st.keys != "":
				_, err := io.WriteString(w, st.keys)
				require.NoError(t, err)
			case st.pause > 0:
				time.Sleep(st.pause)
			case st.wait != "":
				require.Eventually(t, func() bool { return strings.Contains(out.String(), st.wait) },
					2*time.Second, 5*time.Millisecond, "never saw %q in %q", st.wait, out.String())
			}
		}
		if tc.wantDone {
			select {
			case err := <-done:
				require.NoError(t, err)
				done <- nil
			case <-time.After(2 * time.Second):
				t.Fatalf("Run did not end: %q", out.String())
			}
			assert.False(t, tty.isRaw(), "terminal left in raw mode")
		}
		got := out.String()
		assert.Equal(t, tc.wantSettl, s.settled())
		for _, want := range tc.wantOut {
			assert.Contains(t, got, want)
		}
		for _, hide := range tc.hideOut {
			assert.NotContains(t, got, hide)
		}
		at := 0
		for _, want := range tc.wantOrder {
			i := strings.Index(got[at:], want)
			require.GreaterOrEqual(t, i, 0, "%q out of order in %q", want, got)
			at += i + len(want)
		}
		assert.NotContains(t, strings.ReplaceAll(got, "\r\n", ""), "\n", "a line without a carriage return")
	}

	a, b, c := pending("a1", prompt.KindConfirm), pending("b2", prompt.KindText), pending("c3", prompt.KindSecret)

	t.Run("shows prompts in arrival order", func(t *testing.T) {
		tester(t, testCase{
			steps: []step{
				send(Event{Type: EventPending, Pending: a}), send(Event{Type: EventPending, Pending: b}),
				wait("=== APPROVAL [a1]"), typed("y\r"), wait("=== INPUT [b2]"), typed(" 42 \r"), wait("✎   filter:f          msg b2"),
			},
			wantSettl: []settled{{id: "a1", answer: prompt.Answer{Allow: true}}, {id: "b2", answer: prompt.Answer{Value: "42"}}},
			wantOrder: []string{"=== APPROVAL [a1]", "source=filter:f  +1 queued\r\n  msg a1\r\n  [0:42]", "✔   filter:f          msg a1", "=== INPUT [b2]", "✎   filter:f          msg b2"},
		})
	})
	t.Run("a duplicate pending event is ignored", func(t *testing.T) {
		tester(t, testCase{
			steps: []step{
				send(Event{Type: EventPending, Pending: a}), send(Event{Type: EventPending, Pending: a}),
				wait("[a1]"), typed("n\r"), wait("✘   filter:f          msg a1"),
			},
			wantSettl: []settled{{id: "a1", answer: prompt.Answer{}}},
		})
	})
	t.Run("secret is not echoed and keeps spaces", func(t *testing.T) {
		tester(t, testCase{
			steps:     []step{send(Event{Type: EventPending, Pending: c}), wait("[c3]"), typed(" hunter2\r"), wait("✎   filter:f          msg c3")},
			wantSettl: []settled{{id: "c3", answer: prompt.Answer{Value: " hunter2"}}},
			hideOut:   []string{"hunter2"},
		})
	})
	t.Run("empty text declines", func(t *testing.T) {
		tester(t, testCase{
			steps:     []step{send(Event{Type: EventPending, Pending: b}), wait("[b2]"), typed("  \r"), wait("✘   filter:f          msg b2")},
			wantSettl: []settled{{id: "b2", decline: true}},
		})
	})
	full := pending("e5", prompt.KindSecret)
	full.SessionLabel, full.Profile = "dev", "default"
	full.Detail, full.Origin = "GET https://vault.example/v1/x", "subrequest of git push"
	t.Run("a secret prompt shows its request context and the decline hint", func(t *testing.T) {
		tester(t, testCase{
			steps:     []step{send(Event{Type: EventPending, Pending: full}), wait("declines > "), typed("\r"), wait("✘   ● dev/default     msg e5")},
			wantSettl: []settled{{id: "e5", decline: true}},
			wantOrder: []string{
				"=== INPUT [e5] session=● dev profile=default source=filter:f", "msg e5",
				"request: GET https://vault.example/v1/x", "origin: subrequest of git push", "[0:42] empty or Ctrl-C declines > ",
			},
		})
	})
	t.Run("a secret prompt in a watch hints that ctrl-c leaves it pending", func(t *testing.T) {
		tester(t, testCase{
			opts:     Options{RawSession: true, ExitOnInterrupt: true},
			steps:    []step{send(Event{Type: EventPending, Pending: full}), wait("pending > "), typed("\x03")},
			wantDone: true,
			wantOrder: []string{
				"=== INPUT [e5] session=● dev profile=default", "request: GET", "origin: subrequest",
				"[0:42] empty declines, Ctrl-C leaves pending > ", "…   ● dev/default     msg e5",
			},
		})
	})
	t.Run("a text prompt skips context it does not have", func(t *testing.T) {
		tester(t, testCase{
			steps:     []step{send(Event{Type: EventPending, Pending: b}), wait("declines > "), typed("\r"), wait("✘   filter:f          msg b2")},
			wantSettl: []settled{{id: "b2", decline: true}},
			wantOut:   []string{"=== INPUT [b2] source=filter:f\r\n  msg b2\r\n  [0:42] empty or Ctrl-C declines > "},
			hideOut:   []string{"session=", "profile=", "request:", "origin:"},
		})
	})
	t.Run("a bad choice asks again", func(t *testing.T) {
		tester(t, testCase{
			steps:     []step{send(Event{Type: EventPending, Pending: a}), wait("[a1]"), typed("x\rd\r"), wait("✘*  filter:f          msg a1")},
			wantSettl: []settled{{id: "a1", answer: prompt.Answer{Remember: true}}},
			wantOut:   []string{"> x\r\n  answer y, s, n or d\r\n  [0:42] y=allow"},
		})
	})
	t.Run("showing prompt settled elsewhere moves on", func(t *testing.T) {
		tester(t, testCase{
			steps: []step{
				send(Event{Type: EventPending, Pending: a}), send(Event{Type: EventPending, Pending: b}), wait("[a1]"), typed("y"),
				send(Event{Type: EventSettled, Pending: a, Verdict: "expired"}), wait("=== INPUT [b2]"),
			},
			wantOrder: []string{"◷   filter:f          msg a1", "=== INPUT [b2]"},
		})
	})
	t.Run("not found on settle is reported by expiry", func(t *testing.T) {
		expired := a
		expired.Expires = now
		tester(t, testCase{
			errs: map[string]error{"a1": prompt.ErrNotFound, "b2": prompt.ErrNotFound},
			steps: []step{
				send(Event{Type: EventPending, Pending: expired}), send(Event{Type: EventPending, Pending: b}),
				wait("[a1]"), typed("y\r"), wait("[b2]"), typed("x\r"), wait("↗   filter:f          msg b2"),
			},
			wantSettl: []settled{{id: "a1", answer: prompt.Answer{Allow: true}}, {id: "b2", answer: prompt.Answer{Value: "x"}}},
			wantOut:   []string{"◷   filter:f          msg a1"},
		})
	})
	t.Run("other settle errors are reported", func(t *testing.T) {
		tester(t, testCase{
			errs:      map[string]error{"a1": errors.New("prompts.cli: false")},
			steps:     []step{send(Event{Type: EventPending, Pending: a}), wait("[a1]"), typed("y\r"), wait("!   filter:f          msg a1 (not settled: prompts.cli: false)")},
			wantSettl: []settled{{id: "a1", answer: prompt.Answer{Allow: true}}},
		})
	})
	t.Run("unshown prompts are dropped quietly by default", func(t *testing.T) {
		tester(t, testCase{
			steps: []step{
				send(Event{Type: EventPending, Pending: a}), send(Event{Type: EventPending, Pending: b}), wait("[a1]"),
				send(Event{Type: EventSettled, Pending: b, Verdict: "expired"}), typed("y\r"), wait("✔   filter:f          msg a1"),
			},
			wantSettl: []settled{{id: "a1", answer: prompt.Answer{Allow: true}}},
			hideOut:   []string{"b2"},
		})
	})
	t.Run("unshown prompts are reported after the showing one", func(t *testing.T) {
		tester(t, testCase{
			opts: Options{ReportUnshown: true},
			steps: []step{
				send(Event{Type: EventPending, Pending: a}), send(Event{Type: EventPending, Pending: b}), wait("[a1]"),
				send(Event{Type: EventSettled, Pending: b, Verdict: "expired"}),
				send(Event{Type: EventNotice, Message: "bouncer: reconnected"}),
				typed("y\r"), wait("reconnected"),
			},
			wantSettl: []settled{{id: "a1", answer: prompt.Answer{Allow: true}}},
			wantOrder: []string{"✔   filter:f          msg a1", "◷·  filter:f          msg b2", "bouncer: reconnected"},
		})
	})
	t.Run("reset drops the showing prompt and the queue", func(t *testing.T) {
		done := make(chan struct{})
		tester(t, testCase{
			opts: Options{RawSession: true, ExitOnInterrupt: true},
			steps: []step{
				send(Event{Type: EventPending, Pending: a}), send(Event{Type: EventPending, Pending: b}), wait("[a1]"), typed("y"),
				send(Event{Type: EventReset, Message: "bouncer: disconnected", Done: done}), wait("disconnected"),
				send(Event{Type: EventPending, Pending: a}), wait("bouncer: disconnected\r\n\r\n=== APPROVAL [a1]"),
			},
			wantOrder: []string{"…   filter:f          msg a1 (dropped while disconnected)", "bouncer: disconnected", "=== APPROVAL [a1]"},
			hideOut:   []string{"[b2]"},
		})
		select {
		case <-done:
		default:
			t.Fatal("reset was not acknowledged")
		}
	})
	t.Run("a replacement with the shown id drops the typed input", func(t *testing.T) {
		old := a
		old.Created = now
		replacement := a
		replacement.Created = now.Add(time.Second)
		replacement.Message = "replacement"
		tester(t, testCase{
			steps: []step{
				send(Event{Type: EventPending, Pending: old}), wait("[a1]"), typed("y"), wait("> y"),
				send(Event{Type: EventPending, Pending: replacement}), wait("↺   filter:f          msg a1"), wait("replacement"),
				// The old prompt's settled event no longer matches anything.
				send(Event{Type: EventSettled, Pending: old, Verdict: "answered"}),
				typed("n\r"), wait("✘   filter:f          replacement"),
			},
			wantSettl: []settled{{id: "a1", created: replacement.Created, answer: prompt.Answer{}}},
			wantOrder: []string{"> y", "↺   filter:f          msg a1", "replacement", "> n", "✘   filter:f          replacement"},
			hideOut:   []string{"✎   filter:f          msg a1"},
		})
	})
	t.Run("a replacement of a queued prompt is reported", func(t *testing.T) {
		old := b
		old.Created = now
		replacement := b
		replacement.Created = now.Add(time.Second)
		tester(t, testCase{
			opts: Options{ReportUnshown: true},
			steps: []step{
				send(Event{Type: EventPending, Pending: a}), send(Event{Type: EventPending, Pending: old}), wait("[a1]"),
				send(Event{Type: EventPending, Pending: replacement}), typed("y\r"), wait("=== INPUT [b2]"),
			},
			wantSettl: []settled{{id: "a1", answer: prompt.Answer{Allow: true}}},
			wantOrder: []string{"✔   filter:f          msg a1", "↺   filter:f          msg b2", "=== INPUT [b2]"},
		})
	})
	d := pending("d4", prompt.KindConfirm)
	t.Run("input typed ahead never answers the next prompt", func(t *testing.T) {
		tester(t, testCase{
			steps: []step{
				send(Event{Type: EventPending, Pending: a}), send(Event{Type: EventPending, Pending: d}), wait("=== APPROVAL [a1]"),
				typed("y\ry\r"), wait("=== APPROVAL [d4]"), pause(200 * time.Millisecond),
			},
			wantSettl: []settled{{id: "a1", answer: prompt.Answer{Allow: true}}},
			hideOut:   []string{"✔   filter:f          msg d4"},
		})
	})
	t.Run("input buffered when the shown prompt is settled elsewhere never answers the next", func(t *testing.T) {
		tester(t, testCase{
			steps: []step{
				send(Event{Type: EventPending, Pending: a}), send(Event{Type: EventPending, Pending: d}), wait("=== APPROVAL [a1]"),
				send(Event{Type: EventSettled, Pending: a, Verdict: "settled elsewhere"}), typed("y\r"),
				wait("=== APPROVAL [d4]"), pause(200 * time.Millisecond),
			},
			hideOut: []string{"✔   filter:f          msg d4"},
		})
	})
	t.Run("a burst longer than any limit never answers the next prompt", func(t *testing.T) {
		tester(t, testCase{
			steps: []step{
				send(Event{Type: EventPending, Pending: a}), send(Event{Type: EventPending, Pending: d}), wait("=== APPROVAL [a1]"),
				burst("y\r", 800*time.Millisecond), wait("✔   filter:f          msg a1"), {bursting: true}, {burstDone: true},
				wait("=== APPROVAL [d4]"), typed("n\r"), wait("✘   filter:f          msg d4"),
			},
			wantSettl: []settled{{id: "a1", answer: prompt.Answer{Allow: true}}, {id: "d4", answer: prompt.Answer{}}},
			hideOut:   []string{"✔   filter:f          msg d4"},
		})
	})
	t.Run("events are handled while a burst holds the next prompt", func(t *testing.T) {
		tester(t, testCase{
			opts: Options{ReportUnshown: true},
			steps: []step{
				send(Event{Type: EventPending, Pending: a}), send(Event{Type: EventPending, Pending: d}), wait("=== APPROVAL [a1]"),
				typed("y\r"), wait("✔   filter:f          msg a1"), burst("x", 800*time.Millisecond),
				send(Event{Type: EventSettled, Pending: d, Verdict: "settled elsewhere"}),
				wait("↗   filter:f          msg d4"), {bursting: true},
			},
			wantSettl: []settled{{id: "a1", answer: prompt.Answer{Allow: true}}},
			hideOut:   []string{"=== APPROVAL [d4]"},
		})
	})
	t.Run("ctrl-c declines by default", func(t *testing.T) {
		tester(t, testCase{
			steps:     []step{send(Event{Type: EventPending, Pending: a}), wait("[a1]"), typed("y\x03"), wait("✘   filter:f          msg a1")},
			wantSettl: []settled{{id: "a1", decline: true}},
		})
	})
	t.Run("ctrl-c exits and leaves the prompt pending", func(t *testing.T) {
		tester(t, testCase{
			opts:     Options{RawSession: true, ExitOnInterrupt: true},
			steps:    []step{send(Event{Type: EventPending, Pending: a}), wait("[a1]"), typed("y\x03")},
			wantDone: true,
			wantOut:  []string{"…   filter:f          msg a1"},
		})
	})
	t.Run("ctrl-d after typing exits and leaves a confirm pending", func(t *testing.T) {
		tester(t, testCase{
			opts:     Options{RawSession: true, ExitOnInterrupt: true},
			steps:    []step{send(Event{Type: EventPending, Pending: a}), wait("[a1]"), typed("y"), wait("> y"), typed("\x04")},
			wantDone: true,
			wantOut:  []string{"…   filter:f          msg a1"},
			hideOut:  []string{"✔   filter:f          msg a1"},
		})
	})
	t.Run("ctrl-d after typing exits and leaves a secret pending", func(t *testing.T) {
		tester(t, testCase{
			opts:     Options{RawSession: true, ExitOnInterrupt: true},
			steps:    []step{send(Event{Type: EventPending, Pending: c}), wait("[c3]"), typed("hunter2\x04")},
			wantDone: true,
			wantOut:  []string{"…   filter:f          msg c3"},
			hideOut:  []string{"✎   filter:f          msg c3", "hunter2"},
		})
	})
	t.Run("ctrl-d exits while idle", func(t *testing.T) {
		tester(t, testCase{
			opts:     Options{RawSession: true, ExitOnInterrupt: true},
			steps:    []step{typed("x\x04")},
			wantDone: true,
		})
	})
}

func TestRunRawSession(t *testing.T) {
	r, w := io.Pipe()
	tty := &fakeTerminal{PipeReader: r}
	events := make(chan Event)
	done := make(chan error, 1)
	go func() {
		done <- Run(context.Background(), tty, io.Discard, events, &fakeSettler{}, Options{RawSession: true, ExitOnInterrupt: true})
	}()
	events <- Event{Type: EventPending, Pending: pending("a1", prompt.KindText)}
	_, err := io.WriteString(w, "x\r\x03")
	require.NoError(t, err)
	require.NoError(t, <-done)
	assert.Equal(t, 1, tty.switches, "raw mode switched per prompt")
	assert.False(t, tty.isRaw())
}
