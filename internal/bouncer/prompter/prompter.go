// Package prompter asks pending prompts at an interactive terminal, one at
// a time, in arrival order. The daemon feeds it broker events, and the host
// watcher feeds it the differences between management API polls.
package prompter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/pastdev/agentcon/internal/bouncer/approval"
	"github.com/pastdev/agentcon/pkg/bouncer/prompt"
	"github.com/pastdev/agentcon/pkg/term"
)

// Terminal is the input keystrokes are read from.
type Terminal interface {
	io.Reader
	// Raw switches to keystroke-at-a-time input without echo and returns a
	// func that restores the previous mode.
	Raw() (func(), error)
}

// EventType says what an Event reports.
type EventType int

const (
	// EventPending queues a prompt. A prompt already queued is ignored.
	EventPending EventType = iota
	// EventSettled removes a prompt that was settled without this
	// prompter, with Verdict saying how.
	EventSettled
	// EventReset drops the showing prompt and the queue, and prints
	// Message.
	EventReset
	// EventNotice prints Message, held while a prompt shows.
	EventNotice
)

// Event changes what the prompter shows.
type Event struct {
	Type    EventType
	Pending prompt.Pending
	// Verdict is how an EventSettled prompt ended, such as "allowed" or
	// "expired".
	Verdict string
	// Message is the line an EventReset or EventNotice prints.
	Message string
	// Done, when set, is closed once the event is handled.
	Done chan struct{}
}

// Settler answers or declines the showing prompt. An error that wraps
// prompt.ErrNotFound means the prompt was already settled or expired.
type Settler interface {
	Answer(ctx context.Context, id string, a prompt.Answer) error
	Decline(ctx context.Context, id string) error
}

// Options configure Run.
type Options struct {
	// RawSession keeps the terminal raw from start to finish. Otherwise it
	// is raw only while a prompt shows, so Ctrl-C stops the process as
	// usual in between.
	RawSession bool
	// ExitOnInterrupt makes Ctrl-C and Ctrl-D end Run and leave the
	// showing prompt pending. Otherwise they decline it. With RawSession,
	// they also end Run while no prompt shows.
	ExitOnInterrupt bool
	// ReportUnshown reports a queued prompt that was settled before it
	// showed.
	ReportUnshown bool
	// Now returns the current time. Nil means time.Now.
	Now func() time.Time
}

// Vanished names how a prompt that disappeared without an answer from
// here most likely ended.
func Vanished(p prompt.Pending, now time.Time) string {
	if !now.Before(p.Expires) {
		return prompt.OutcomeExpired
	}
	return "settled elsewhere"
}

// Run shows prompts from events until ctx ends, events or input closes,
// or, with ExitOnInterrupt, Ctrl-C or Ctrl-D. It restores the terminal
// before returning. Its only error is failing to make the terminal raw
// with RawSession.
func Run(ctx context.Context, in Terminal, out io.Writer, events <-chan Event, s Settler, o Options) error {
	if o.Now == nil {
		o.Now = time.Now
	}
	r := &runner{in: in, out: crlfWriter{out}, s: s, o: o, queued: map[string]bool{}, restore: func() {}}
	if o.RawSession {
		restore, err := in.Raw()
		if err != nil {
			return fmt.Errorf("raw terminal: %w", err)
		}
		defer restore()
	}
	defer r.cooked()
	keys := readKeys(ctx, in)
	for {
		select {
		case <-ctx.Done():
			r.leave()
			return nil
		case ev, ok := <-events:
			if !ok {
				r.leave()
				return nil
			}
			r.event(ev)
			if ev.Done != nil {
				close(ev.Done)
			}
		case b, ok := <-keys:
			if !ok {
				r.leave()
				return nil
			}
			if r.key(ctx, b) {
				return nil
			}
			if r.showing == nil && r.drain(keys) {
				return nil
			}
		}
	}
}

type runner struct {
	in      Terminal
	out     io.Writer
	s       Settler
	o       Options
	queue   []prompt.Pending
	queued  map[string]bool
	showing *prompt.Pending
	editor  *term.Editor
	held    []string
	restore func()
}

func (r *runner) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(r.out, format, args...)
}

// cooked leaves per-prompt raw mode. With RawSession it does nothing.
func (r *runner) cooked() {
	r.restore()
	r.restore = func() {}
}

// leave reports the showing prompt as left pending when Run ends.
func (r *runner) leave() {
	if r.showing != nil && r.o.ExitOnInterrupt {
		r.printf("\n  [%s] left pending\n", r.showing.ID)
		r.showing = nil
	}
}

// notice prints a line now, or holds it while a prompt shows.
func (r *runner) notice(line string) {
	if r.showing != nil {
		r.held = append(r.held, line)
		return
	}
	r.printf("%s\n", line)
}

func (r *runner) event(ev Event) {
	switch ev.Type {
	case EventPending:
		if r.queued[ev.Pending.ID] {
			return
		}
		r.queued[ev.Pending.ID] = true
		r.queue = append(r.queue, ev.Pending)
		if r.showing == nil {
			r.showNext()
		}
	case EventSettled:
		id := ev.Pending.ID
		if r.showing != nil && r.showing.ID == id {
			delete(r.queued, id)
			r.printf("\n  [%s] %s\n", id, ev.Verdict)
			r.showNext()
			return
		}
		for i, q := range r.queue {
			if q.ID != id {
				continue
			}
			r.queue = append(r.queue[:i], r.queue[i+1:]...)
			delete(r.queued, id)
			if r.o.ReportUnshown {
				d := approval.Display
				r.notice(fmt.Sprintf("  [%s] %s before it was shown (%s: %s)", id, ev.Verdict, d(q.Source, 60), d(q.Message, 80)))
			}
			return
		}
	case EventReset:
		if r.showing != nil {
			r.printf("\n  [%s] dropped\n", r.showing.ID)
			r.showing = nil
		}
		r.cooked()
		r.queue = nil
		r.queued = map[string]bool{}
		r.flushHeld()
		r.printf("%s\n", ev.Message)
	case EventNotice:
		r.notice(ev.Message)
	}
}

// key handles one keystroke and reports whether Run should end.
func (r *runner) key(ctx context.Context, b byte) bool {
	if r.showing == nil {
		return r.o.RawSession && r.o.ExitOnInterrupt && (b == 0x03 || b == 0x04)
	}
	line, done, err := r.editor.Key(b)
	switch {
	case err != nil:
		// Ctrl-C, or Ctrl-D on an empty line.
		if r.o.ExitOnInterrupt {
			r.leave()
			return true
		}
		r.decline(ctx, *r.showing)
	case done:
		r.submit(ctx, *r.showing, string(line))
	}
	return false
}

// submit answers the showing prompt from a finished line.
func (r *runner) submit(ctx context.Context, p prompt.Pending, line string) {
	switch p.Kind {
	case prompt.KindConfirm, prompt.KindClaim:
		a, ok := prompt.ParseChoice(p.Kind, line)
		if !ok {
			r.printf("\n  answer %s > ", choiceLetters(p.Kind))
			return
		}
		verdict := "denied"
		if a.Allow {
			verdict = "allowed"
		}
		r.finish(p, r.s.Answer(ctx, p.ID, a), verdict)
	case prompt.KindText, prompt.KindSecret:
		// A secret is used exactly as typed, spaces included.
		if p.Kind == prompt.KindText {
			line = strings.TrimSpace(line)
		}
		if line == "" {
			r.decline(ctx, p)
			return
		}
		r.finish(p, r.s.Answer(ctx, p.ID, prompt.Answer{Value: line}), prompt.OutcomeAnswered)
	}
}

func (r *runner) decline(ctx context.Context, p prompt.Pending) {
	r.finish(p, r.s.Decline(ctx, p.ID), prompt.OutcomeDeclined)
}

// finish reports how settling the showing prompt went and moves on.
func (r *runner) finish(p prompt.Pending, err error, verdict string) {
	switch {
	case err == nil:
	case errors.Is(err, prompt.ErrNotFound):
		verdict = Vanished(p, r.o.Now())
	default:
		verdict = fmt.Sprintf("not settled: %v", err)
	}
	delete(r.queued, p.ID)
	r.printf("\n  [%s] %s\n", p.ID, verdict)
	r.showNext()
}

func (r *runner) flushHeld() {
	for _, line := range r.held {
		r.printf("%s\n", line)
	}
	r.held = nil
}

// showNext shows the next queued prompt, if any.
func (r *runner) showNext() {
	r.cooked()
	r.showing = nil
	r.flushHeld()
	for len(r.queue) > 0 {
		p := r.queue[0]
		r.queue = r.queue[1:]
		show(r.out, p, r.o.Now())
		if !r.o.RawSession {
			restore, err := r.in.Raw()
			if err != nil {
				r.printf("\n  [%s] cannot read this terminal (%v); answer with `agentcon bouncer answer %s`\n", p.ID, err, p.ID)
				delete(r.queued, p.ID)
				continue
			}
			r.restore = restore
		}
		r.showing = &p
		echo := r.out
		if p.Kind == prompt.KindSecret {
			echo = nil
		}
		r.editor = term.NewEditor(echo)
		return
	}
}

// choiceLetters lists the letters a choice prompt accepts.
func choiceLetters(k prompt.Kind) string {
	if k == prompt.KindClaim {
		return "y, s or n"
	}
	return "y, s, n or d"
}

func show(out io.Writer, p prompt.Pending, now time.Time) {
	d := approval.Display
	expires := ""
	if !p.Expires.IsZero() {
		expires = fmt.Sprintf(" expires in %s", max(p.Expires.Sub(now), 0).Round(time.Second))
	}
	session := p.SessionLabel
	if session == "" {
		session = p.SessionID
	}
	switch p.Kind {
	case prompt.KindConfirm:
		_, _ = fmt.Fprintf(out, "\n=== approval needed [%s] session=%s profile=%s source=%s%s\n  %s\n  request: %s\n%s  %s > ",
			p.ID, d(session, 60), d(p.Profile, 60), d(p.Source, 60), expires, d(p.Message, 300), d(p.Detail, 300),
			approval.OriginLine(p, "  "), prompt.ConfirmChoices)
		return
	case prompt.KindClaim:
		_, _ = fmt.Fprintf(out, "\n=== claim requested [%s] session=%s profile=%s source=%s%s\n  %s\n  request: %s\n%s  %s > ",
			p.ID, d(session, 60), d(p.Profile, 60), d(p.Source, 60), expires, d(p.Message, 300), d(p.Detail, 300),
			approval.OriginLine(p, "  ")+approval.ClaimLines(p, "  "), prompt.ClaimChoices)
		return
	case prompt.KindText, prompt.KindSecret:
	}
	_, _ = fmt.Fprintf(out, "\n=== input needed [%s] source=%s%s\n  %s\n  empty or Ctrl-C declines > ",
		p.ID, d(p.Source, 60), expires, d(p.Message, 300))
}

// readKeys delivers keystrokes from in until it fails or ctx ends. A read
// in progress when ctx ends still consumes one keystroke.
func readKeys(ctx context.Context, in io.Reader) <-chan byte {
	keys := make(chan byte)
	go func() {
		defer close(keys)
		buf := make([]byte, 1)
		for {
			n, err := in.Read(buf)
			if n == 1 {
				select {
				case keys <- buf[0]:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return keys
}

// drain drops keystrokes already waiting, so a key typed while a prompt
// was being settled never answers the next one. Ctrl-C and Ctrl-D still
// count, and drain reports whether Run should end for one.
func (r *runner) drain(keys <-chan byte) bool {
	for {
		select {
		case b, ok := <-keys:
			if !ok {
				return false
			}
			if r.key(context.Background(), b) {
				return true
			}
		default:
			return false
		}
	}
}

// crlfWriter ends lines with a carriage return too. Raw mode turns off
// output processing, and a terminal may apply a mode switch to output
// still queued, so every line written here needs it.
type crlfWriter struct {
	w io.Writer
}

func (c crlfWriter) Write(p []byte) (int, error) {
	_, err := c.w.Write(bytes.ReplaceAll(p, []byte("\n"), []byte("\r\n")))
	if err != nil {
		return 0, fmt.Errorf("write terminal: %w", err)
	}
	return len(p), nil
}
