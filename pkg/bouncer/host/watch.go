package host

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/pastdev/agentcon/internal/bouncer/prompter"
	"github.com/pastdev/agentcon/pkg/bouncer/mgmt"
	"github.com/pastdev/agentcon/pkg/bouncer/prompt"
	"github.com/pastdev/agentcon/pkg/term"
)

// DefaultWatchInterval is how often Watch polls when WatchOptions.Interval
// is zero.
const DefaultWatchInterval = time.Second

// watchCallTimeout bounds each poll and each answer.
const watchCallTimeout = 10 * time.Second

// watchClock is the time source and reconnect backoff, from first to max.
type watchClock struct {
	now            func() time.Time
	reconnectFirst time.Duration
	reconnectMax   time.Duration
}

// ErrNotTerminal is returned by Watch when its input is not an interactive
// terminal.
var ErrNotTerminal = errors.New("needs an interactive terminal")

// errDiscarded settles nothing: the answer was typed for a connection that
// has since dropped.
var errDiscarded = errors.New("disconnected, answer discarded")

// PendingAnswerer settles a prompt by its identity, its id and creation
// time, so an answer never settles a newer prompt that reused the id.
// *mgmt.Client implements it.
type PendingAnswerer interface {
	AnswerPending(ctx context.Context, p prompt.Pending, a prompt.Answer) error
	DeclinePending(ctx context.Context, p prompt.Pending) error
}

// PromptClient is the part of the management API that Watch uses.
// *mgmt.Client implements it.
type PromptClient interface {
	// WatchPrompts lists pending prompts and refreshes the watcher lease
	// for id, so opted-in requests prompt instead of failing fast.
	WatchPrompts(ctx context.Context, id string) ([]prompt.Pending, error)
	// ReleaseWatcher ends the lease for id.
	ReleaseWatcher(ctx context.Context, id string) error
	PendingAnswerer
}

// releaseTimeout bounds the lease release when Watch stops.
const releaseTimeout = 2 * time.Second

// WatchOptions configure Watch.
type WatchOptions struct {
	// In must be an interactive terminal.
	In *os.File
	// Out receives prompts and status lines. Nil discards them.
	Out io.Writer
	// Connect returns a management client. Watch calls it once at start
	// and again after each disconnect, so a host can rediscover a sidecar
	// that restarted with a new address or token. It must not write to the
	// terminal, which is in raw mode while Watch runs.
	Connect func(ctx context.Context) (PromptClient, error)
	// Interval is how often Watch polls. Zero means DefaultWatchInterval.
	// It may be at most half of mgmt.WatcherLease, since each poll renews
	// the watcher lease.
	Interval time.Duration
}

// Watch answers pending prompts at a terminal, one at a time, in arrival
// order, until ctx ends or the human types Ctrl-C or Ctrl-D. Stopping
// leaves the showing prompt pending rather than declining it.
//
// A failed first Connect or first poll is returned. After that start, a
// failed poll or a failed answer that never reached the daemon is a disconnect: Watch drops the
// showing prompt and anything typed for it, then calls Connect again with
// backoff. Prompts that expire or are settled elsewhere are reported.
//
// The terminal is raw for the whole watch and restored before Watch
// returns. A goroutine reading In may outlive Watch until the next
// keystroke, which it consumes.
func Watch(ctx context.Context, o WatchOptions) error {
	if o.In == nil || !term.IsTerminal(int(o.In.Fd())) {
		return ErrNotTerminal
	}
	// The style comes from the output, which is where Windows keeps the
	// console width and where ANSI support has to be switched on.
	style := prompter.StyleFor(o.Out, true)
	return watch(ctx, term.New(int(o.In.Fd())), o, watchClock{now: time.Now, reconnectFirst: time.Second, reconnectMax: 30 * time.Second}, style)
}

func watch(ctx context.Context, tty prompter.Terminal, o WatchOptions, clock watchClock, style prompter.Style) error {
	out := o.Out
	if out == nil {
		out = io.Discard
	}
	interval := o.Interval
	if interval == 0 {
		interval = DefaultWatchInterval
	}
	// Each poll renews the lease, so a slower poll would let it lapse
	// while the watcher is open.
	if interval > mgmt.WatcherLease/2 {
		return fmt.Errorf("watch interval %s is longer than half the %s watcher lease", interval, mgmt.WatcherLease)
	}
	c, err := o.Connect(ctx)
	if err != nil {
		return fmt.Errorf("connect bouncer: %w", err)
	}
	id := newWatcherID()
	first, err := list(ctx, c, id)
	if err != nil {
		return err
	}
	w := &watcher{
		id:       id,
		connect:  o.Connect,
		interval: interval,
		clock:    clock,
		events:   make(chan prompter.Event, 64),
		poke:     make(chan error, 1),
		client:   c,
		known:    map[string]prompt.Pending{},
	}
	_, _ = fmt.Fprintln(out, "bouncer: watching for prompts (Ctrl-C exits)")
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { w.poll(ctx, first) })
	err = prompter.Run(ctx, tty, out, w.events, w, prompter.Options{
		RawSession:      true,
		ExitOnInterrupt: true,
		ReportUnshown:   true,
		Now:             clock.now,
		Style:           style,
	})
	cancel()
	wg.Wait()
	w.release(ctx)
	if err != nil {
		return fmt.Errorf("watch prompts: %w", err)
	}
	_, _ = fmt.Fprintln(out, "bouncer: stopped watching")
	return nil
}

// watcher polls for prompts and settles them for prompter.Run.
type watcher struct {
	// id names this watcher's lease. It is the same across reconnects.
	id       string
	connect  func(ctx context.Context) (PromptClient, error)
	interval time.Duration
	clock    watchClock
	events   chan prompter.Event
	// poke asks the poller to reconnect after an answer failed to reach
	// the daemon.
	poke chan error

	mu sync.Mutex
	// client is nil while disconnected.
	client PromptClient
	// known holds the prompts the last poll listed on this connection.
	known map[string]prompt.Pending
}

func (w *watcher) send(ctx context.Context, ev prompter.Event) bool {
	select {
	case w.events <- ev:
		return true
	case <-ctx.Done():
		return false
	}
}

// poll applies first, the list from the start, then polls each interval
// and reconnects on failure.
func (w *watcher) poll(ctx context.Context, first []prompt.Pending) {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	err := w.apply(ctx, first)
	for ctx.Err() == nil {
		if err == nil {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			case err = <-w.poke:
			}
		}
		if err != nil && !w.reconnect(ctx, err) {
			// Canceled before a new client was installed.
			return
		}
		err = w.sync(ctx)
	}
}

// newWatcherID returns a random lease id. It only tells watchers apart.
func newWatcherID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// release ends the lease at once, so new requests stop prompting without
// waiting for it to lapse. A failure is ignored, since the lease lapses
// anyway.
func (w *watcher) release(ctx context.Context) {
	w.mu.Lock()
	c := w.client
	w.mu.Unlock()
	if c == nil {
		return
	}
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseTimeout)
	defer cancel()
	_ = c.ReleaseWatcher(callCtx, w.id)
}

// list fetches the pending prompts from c, refreshing the lease for id.
func list(ctx context.Context, c PromptClient, id string) ([]prompt.Pending, error) {
	callCtx, cancel := context.WithTimeout(ctx, watchCallTimeout)
	defer cancel()
	l, err := c.WatchPrompts(callCtx, id)
	if err != nil {
		return nil, fmt.Errorf("list prompts: %w", err)
	}
	return l, nil
}

// sync polls once and reports what changed since the last poll.
func (w *watcher) sync(ctx context.Context) error {
	w.mu.Lock()
	c := w.client
	w.mu.Unlock()
	l, err := list(ctx, c, w.id)
	if err != nil {
		return err
	}
	return w.apply(ctx, l)
}

// apply reports what changed in list since the last poll.
func (w *watcher) apply(ctx context.Context, list []prompt.Pending) error {
	now := w.clock.now()
	var events []prompter.Event
	w.mu.Lock()
	next := make(map[string]prompt.Pending, len(list))
	for _, p := range list {
		next[p.ID] = p
	}
	for id, old := range w.known {
		p, ok := next[id]
		if !ok || !p.Created.Equal(old.Created) {
			// Gone, or its id was reused by a newer prompt.
			events = append(events, prompter.Event{Type: prompter.EventSettled, Pending: old, Verdict: prompter.Vanished(old, now)})
		}
	}
	for _, p := range list {
		old, ok := w.known[p.ID]
		if !ok || !p.Created.Equal(old.Created) {
			events = append(events, prompter.Event{Type: prompter.EventPending, Pending: p})
		}
	}
	w.known = next
	w.mu.Unlock()
	for _, ev := range events {
		if !w.send(ctx, ev) {
			return ctx.Err() //nolint:wrapcheck // poll checks ctx.Err() itself and stops
		}
	}
	return nil
}

// reconnect drops the connection, waits until the prompter has dropped
// what it showed for it, and calls Connect with backoff until it works or
// ctx ends. It reports whether a new client is installed.
func (w *watcher) reconnect(ctx context.Context, cause error) bool {
	w.mu.Lock()
	w.client = nil
	w.known = map[string]prompt.Pending{}
	w.mu.Unlock()
	done := make(chan struct{})
	if !w.send(ctx, prompter.Event{
		Type:    prompter.EventReset,
		Message: fmt.Sprintf("bouncer: disconnected (%v), reconnecting", cause),
		Done:    done,
	}) {
		return false
	}
	select {
	case <-done:
	case <-ctx.Done():
		return false
	}
	delay := w.clock.reconnectFirst
	for {
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return false
		case <-t.C:
		}
		c, err := w.connect(ctx)
		if err == nil {
			w.mu.Lock()
			w.client = c
			w.mu.Unlock()
			// An answer that failed on the old connection asked for this
			// reconnect too.
			select {
			case stale := <-w.poke:
				_ = stale
			default:
			}
			w.send(ctx, prompter.Event{Type: prompter.EventNotice, Message: "bouncer: reconnected"})
			return true
		}
		delay = min(delay*2, w.clock.reconnectMax)
	}
}

func (w *watcher) Answer(ctx context.Context, p prompt.Pending, a prompt.Answer) error {
	return w.settle(ctx, p, func(ctx context.Context, c PromptClient) error {
		return c.AnswerPending(ctx, p, a)
	})
}

func (w *watcher) Decline(ctx context.Context, p prompt.Pending) error {
	return w.settle(ctx, p, func(ctx context.Context, c PromptClient) error {
		return c.DeclinePending(ctx, p)
	})
}

// settle sends an answer for p on the current connection. A prompt this
// connection no longer lists, or now lists as a newer prompt with the same
// id, is reported as not found. The daemon checks p's identity again when
// it settles. An answer that never reached the daemon starts a reconnect.
func (w *watcher) settle(ctx context.Context, p prompt.Pending, f func(context.Context, PromptClient) error) error {
	w.mu.Lock()
	c := w.client
	listed, ok := w.known[p.ID]
	w.mu.Unlock()
	if c == nil {
		return errDiscarded
	}
	if !ok || !p.Ref().Matches(listed) {
		return fmt.Errorf("prompt %s: %w", p.ID, prompt.ErrNotFound)
	}
	callCtx, cancel := context.WithTimeout(ctx, watchCallTimeout)
	defer cancel()
	err := f(callCtx, c)
	if err == nil {
		return nil
	}
	if errors.Is(err, mgmt.ErrNotFound) && !errors.Is(err, prompt.ErrNotFound) {
		return fmt.Errorf("%w: %w", prompt.ErrNotFound, err)
	}
	var status *mgmt.StatusError
	if !errors.As(err, &status) && ctx.Err() == nil {
		select {
		case w.poke <- err:
		default:
		}
	}
	return err
}
