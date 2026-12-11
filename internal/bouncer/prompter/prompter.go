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

// Settler answers or declines the showing prompt. It must settle only
// that prompt, never a newer one that reused its id. An error that wraps
// prompt.ErrNotFound means the prompt was already settled or expired.
type Settler interface {
	Answer(ctx context.Context, p prompt.Pending, a prompt.Answer) error
	Decline(ctx context.Context, p prompt.Pending) error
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
	// Style says what the terminal can show.
	Style Style
	// Tick is how often the countdown and title refresh. Zero means a
	// second.
	Tick time.Duration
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
	if o.Tick == 0 {
		o.Tick = time.Second
	}
	r := &runner{in: in, out: crlfWriter{out}, s: s, o: o, queued: map[string]prompt.Pending{}, restore: func() {}}
	if o.RawSession {
		restore, err := in.Raw()
		if err != nil {
			return fmt.Errorf("raw terminal: %w", err)
		}
		defer restore()
	}
	defer r.cooked()
	defer r.stopTicker()
	if o.Style.Watch {
		// Push the shell's title so it comes back on every exit.
		r.printf("%s%s\n", titlePush, o.Style.legend(o.Style.width()))
		defer r.printf("%s", titlePop)
		r.updateTitle()
	}
	r.keys = readKeys(ctx, in)
	for {
		select {
		case <-r.tickC():
			r.drawInput()
			r.updateTitle()
		case <-r.quietC():
			r.quiet = nil
			r.present()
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
		case b, ok := <-r.keys:
			if !ok {
				r.leave()
				return nil
			}
			if r.key(ctx, b) {
				return nil
			}
		}
	}
}

type runner struct {
	in    Terminal
	out   io.Writer
	s     Settler
	o     Options
	queue []prompt.Pending
	// queued maps each id to the prompt queued or showing with it. A
	// prompt is identified by its id and creation time, since an id may
	// be reused once its prompt settles.
	queued  map[string]prompt.Pending
	showing *prompt.Pending
	editor  *term.Editor
	held    []string
	restore func()
	keys    <-chan byte
	// quiet, while set, holds the next prompt until no key has arrived
	// for typeaheadQuiet.
	quiet *time.Timer
	// ticker refreshes the countdown while a prompt shows.
	ticker *time.Ticker
	// down is set from a reset until the next event, while the watcher
	// reconnects.
	down bool
	// title is the last title set.
	title string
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
		r.printf("\n%s\n", r.history(*r.showing, outLeftPending, ""))
		r.showing = nil
	}
}

func (r *runner) history(p prompt.Pending, o outcome, note string) string {
	return r.o.Style.history(p, o, r.o.Now(), note)
}

func (r *runner) tickC() <-chan time.Time {
	if r.ticker == nil {
		return nil
	}
	return r.ticker.C
}

func (r *runner) stopTicker() {
	if r.ticker != nil {
		r.ticker.Stop()
		r.ticker = nil
	}
}

// drawInput redraws the input line of the showing prompt in place.
func (r *runner) drawInput() {
	if r.showing == nil || !r.o.Style.Redraw {
		return
	}
	p := *r.showing
	typed := ""
	if p.Kind != prompt.KindSecret {
		typed = string(r.editor.Line())
	}
	r.printf("%s%s", eraseLine, r.o.Style.inputLine(p, p.Expires.Sub(r.o.Now()), typed, r.o.ExitOnInterrupt, r.o.Style.width()))
}

// updateTitle sets the terminal title when it changed.
func (r *runner) updateTitle() {
	if !r.o.Style.Watch {
		return
	}
	n := len(r.queue)
	var left time.Duration
	if r.showing != nil {
		n++
		left = r.showing.Expires.Sub(r.o.Now())
	}
	t := r.o.Style.title(r.showing, n, left, r.down)
	if t != r.title {
		r.title = t
		r.printf("%s", setTitle(t))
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
	defer r.updateTitle()
	if ev.Type != EventReset {
		r.down = false
	}
	switch ev.Type {
	case EventPending:
		p := ev.Pending
		old, ok := r.queued[p.ID]
		if ok && old.Ref().Matches(p) {
			return
		}
		if ok {
			// The id was reused, so the old prompt is gone.
			r.remove(old, "replaced")
		}
		r.queued[p.ID] = p
		r.queue = append(r.queue, p)
		if r.showing == nil {
			r.showNext()
		}
	case EventSettled:
		r.remove(ev.Pending, ev.Verdict)
		if r.showing == nil {
			r.showNext()
		}
	case EventReset:
		r.down = true
		if r.showing != nil {
			r.printf("\n%s\n", r.history(*r.showing, outLeftPending, "dropped while disconnected"))
			r.showing = nil
			r.stopTicker()
		}
		r.cooked()
		r.queue = nil
		r.queued = map[string]prompt.Pending{}
		r.flushHeld()
		r.printf("%s\n", ev.Message)
	case EventNotice:
		r.notice(ev.Message)
	}
}

// remove drops p, if it is showing or queued, and reports verdict. Its
// typed input is dropped too. The caller shows the next prompt.
func (r *runner) remove(p prompt.Pending, verdict string) {
	ref := p.Ref()
	if r.showing != nil && ref.Matches(*r.showing) {
		delete(r.queued, p.ID)
		r.cooked()
		r.printf("\n%s\n", r.history(*r.showing, verdictOutcome(verdict, false), ""))
		r.showing = nil
		r.stopTicker()
		return
	}
	for i, q := range r.queue {
		if !ref.Matches(q) {
			continue
		}
		r.queue = append(r.queue[:i], r.queue[i+1:]...)
		delete(r.queued, p.ID)
		if r.o.ReportUnshown {
			r.notice(r.history(q, verdictOutcome(verdict, true), ""))
		}
		return
	}
}

// key handles one keystroke and reports whether Run should end.
func (r *runner) key(ctx context.Context, b byte) bool {
	if r.showing == nil {
		// Typed with no prompt showing. While a prompt waits to show, the
		// key restarts the wait, so it never answers that prompt.
		if r.quiet != nil {
			r.quiet.Reset(typeaheadQuiet)
		}
		return r.o.RawSession && r.o.ExitOnInterrupt && (b == 0x03 || b == 0x04)
	}
	if r.o.ExitOnInterrupt && (b == 0x03 || b == 0x04) {
		// Before the editor, which would submit a typed line on Ctrl-D.
		r.leave()
		return true
	}
	line, done, err := r.editor.Key(b)
	switch {
	case err != nil:
		// Ctrl-C, or Ctrl-D on an empty line.
		r.decline(ctx, *r.showing)
	case done:
		r.submit(ctx, *r.showing, string(line))
	default:
		r.drawInput()
	}
	return false
}

// submit answers the showing prompt from a finished line.
func (r *runner) submit(ctx context.Context, p prompt.Pending, line string) {
	switch p.Kind {
	case prompt.KindConfirm, prompt.KindClaim:
		a, ok := prompt.ParseChoice(p.Kind, line)
		if !ok {
			r.printf("\n  %s\n", r.o.Style.paint(sgrRed, "answer "+choiceLetters(p.Kind)))
			r.startInput(p)
			return
		}
		r.finish(p, r.s.Answer(ctx, p, a), answerOutcome(p.Kind, a))
	case prompt.KindText, prompt.KindSecret:
		// A secret is used exactly as typed, spaces included.
		if p.Kind == prompt.KindText {
			line = strings.TrimSpace(line)
		}
		if line == "" {
			r.decline(ctx, p)
			return
		}
		r.finish(p, r.s.Answer(ctx, p, prompt.Answer{Value: line}), outAnswered)
	}
}

func (r *runner) decline(ctx context.Context, p prompt.Pending) {
	r.finish(p, r.s.Decline(ctx, p), outDeclined)
}

// finish reports how settling the showing prompt went and moves on.
func (r *runner) finish(p prompt.Pending, err error, o outcome) {
	note := ""
	switch {
	case err == nil:
	case errors.Is(err, prompt.ErrNotFound):
		o = verdictOutcome(Vanished(p, r.o.Now()), false)
	default:
		o, note = outNotSettled, fmt.Sprintf("not settled: %v", err)
	}
	delete(r.queued, p.ID)
	r.printf("\n%s\n", r.history(p, o, note))
	r.stopTicker()
	r.showNext()
	r.updateTitle()
}

func (r *runner) flushHeld() {
	for _, line := range r.held {
		r.printf("%s\n", line)
	}
	r.held = nil
}

// showNext shows the next queued prompt, if any. It first discards keys
// typed for an earlier prompt, so they never answer this one.
func (r *runner) showNext() {
	r.cooked()
	r.showing = nil
	r.flushHeld()
	if len(r.queue) == 0 || r.quiet != nil {
		return
	}
	r.quiet = time.NewTimer(typeaheadQuiet)
}

// present shows the first queued prompt that can be read, once input has
// gone quiet.
func (r *runner) present() {
	for len(r.queue) > 0 {
		p := r.queue[0]
		r.queue = r.queue[1:]
		r.printf("%s", r.o.Style.header(p, len(r.queue)))
		if r.o.Style.Watch {
			r.printf("%s", bell)
		}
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
		r.startInput(p)
		r.updateTitle()
		return
	}
}

// startInput starts a fresh input line for the showing prompt. With
// Redraw, the line is redrawn on each key and tick. Otherwise it is
// printed once and the editor echoes keys after it.
func (r *runner) startInput(p prompt.Pending) {
	if r.o.Style.Redraw {
		r.editor = term.NewEditor(nil)
		r.drawInput()
		if r.ticker == nil {
			r.ticker = time.NewTicker(r.o.Tick)
		}
		return
	}
	echo := r.out
	if p.Kind == prompt.KindSecret {
		echo = nil
	}
	r.editor = term.NewEditor(echo)
	r.printf("%s", r.o.Style.inputLine(p, p.Expires.Sub(r.o.Now()), "", r.o.ExitOnInterrupt, 1<<30))
	if r.o.Style.Watch && r.ticker == nil {
		r.ticker = time.NewTicker(r.o.Tick)
	}
}

// choiceLetters lists the letters a choice prompt accepts.
func choiceLetters(k prompt.Kind) string {
	if k == prompt.KindClaim {
		return "y, s or n"
	}
	return "y, s, n or d"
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

// typeaheadQuiet is how long no key must arrive before the next prompt
// shows. Keys typed while it waits are dropped and restart the wait, so a
// paste or buffered burst of any length never answers it. Events are
// still handled meanwhile.
const typeaheadQuiet = 50 * time.Millisecond

// quietC fires when the next prompt may show. It is nil unless one waits.
func (r *runner) quietC() <-chan time.Time {
	if r.quiet == nil {
		return nil
	}
	return r.quiet.C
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
