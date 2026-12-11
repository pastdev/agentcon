package daemon

import (
	"context"
	"io"

	"github.com/pastdev/agentcon/internal/bouncer/prompter"
	"github.com/pastdev/agentcon/pkg/bouncer/prompt"
)

// Terminal is the input the terminal prompter reads keystrokes from.
type Terminal = prompter.Terminal

// RunTerminalPrompter asks pending prompts on an interactive terminal, one
// at a time, in arrival order, until ctx ends or input closes. Prompts
// settled elsewhere (the CLI) are dropped from the queue.
//
// While a prompt is showing, the terminal is in raw mode: keystrokes are
// echoed here (never for a secret), Enter answers, and Ctrl-C declines. The
// terminal is restored between prompts, so Ctrl-C otherwise stops the
// process as usual, and it is restored before this returns.
func (d *Daemon) RunTerminalPrompter(ctx context.Context, in Terminal, out io.Writer, style prompter.Style) {
	// The terminal shows prompts as they arrive, so it counts as a watcher
	// for as long as it runs.
	release := d.watchers.addLocal()
	defer release()
	sub, cancel := d.Prompts.Subscribe()
	defer cancel()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	events := make(chan prompter.Event)
	go forwardPrompts(ctx, d.Prompts.List(), sub, events)
	// The terminal also carries the daemon's log, so it never sets the
	// title or rings the bell.
	style.Watch = false
	_ = prompter.Run(ctx, in, out, events, brokerSettler{d.Prompts}, prompter.Options{Style: style})
}

// forwardPrompts sends the prompts listed after subscribing, then broker
// events. A prompt raised between subscribing and listing has a pending
// event too, which is dropped.
func forwardPrompts(ctx context.Context, listed []prompt.Pending, sub <-chan prompt.Event, events chan<- prompter.Event) {
	send := func(ev prompter.Event) bool {
		select {
		case events <- ev:
			return true
		case <-ctx.Done():
			return false
		}
	}
	seen := map[string]bool{}
	for _, p := range listed {
		seen[p.ID] = true
		if !send(prompter.Event{Type: prompter.EventPending, Pending: p}) {
			return
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-sub:
			var out prompter.Event
			switch ev.Type {
			case "pending":
				if seen[ev.Pending.ID] {
					continue
				}
				out = prompter.Event{Type: prompter.EventPending, Pending: ev.Pending}
			case "settled":
				delete(seen, ev.Pending.ID)
				out = prompter.Event{Type: prompter.EventSettled, Pending: ev.Pending, Verdict: verdict(ev)}
			default:
				continue
			}
			if !send(out) {
				return
			}
		}
	}
}

// brokerSettler settles prompts in process.
type brokerSettler struct {
	b *prompt.Broker
}

func (s brokerSettler) Answer(_ context.Context, p prompt.Pending, a prompt.Answer) error {
	return s.b.AnswerRef(p.Ref(), a) //nolint:wrapcheck // the prompter reports it next to the prompt id
}

func (s brokerSettler) Decline(_ context.Context, p prompt.Pending) error {
	return s.b.DeclineRef(p.Ref()) //nolint:wrapcheck // the prompter reports it next to the prompt id
}

func verdict(ev prompt.Event) string {
	if ev.Outcome != prompt.OutcomeAnswered {
		return ev.Outcome
	}
	if !ev.Pending.Kind.IsChoice() {
		return "answered"
	}
	if ev.Allowed {
		return "allowed"
	}
	return "denied"
}
