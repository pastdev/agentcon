package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/pastdev/agentcon/internal/bouncer/approval"
	"github.com/pastdev/agentcon/pkg/bouncer/prompt"
	"github.com/pastdev/agentcon/pkg/term"
)

// PromptAnswerer is the part of the control API that settles prompts.
type PromptAnswerer interface {
	AnswerPrompt(ctx context.Context, id string, a prompt.Answer) error
	DeclinePrompt(ctx context.Context, id string) error
}

// AnswerAtTerminal shows one pending prompt, reads the human's reply, and
// sends it. An empty value or Ctrl-C declines. When c is also a
// PendingAnswerer, the reply settles only p, never a newer prompt that
// reused its id.
func AnswerAtTerminal(ctx context.Context, c PromptAnswerer, in *os.File, out io.Writer, p prompt.Pending) error {
	a, readErr := readAnswer(ctx, in, out, p)
	declined := errors.Is(readErr, term.ErrInterrupted) || (readErr == nil && !p.Kind.IsChoice() && a.Value == "")
	if declined {
		err := declinePrompt(ctx, c, p)
		if err != nil {
			return fmt.Errorf("decline prompt %s: %w", p.ID, err)
		}
		_, _ = fmt.Fprintf(out, "  [%s] declined\n", p.ID)
		return nil
	}
	if readErr != nil {
		return readErr
	}
	err := answerPrompt(ctx, c, p, a)
	if err != nil {
		return fmt.Errorf("answer prompt %s: %w", p.ID, err)
	}
	return nil
}

func answerPrompt(ctx context.Context, c PromptAnswerer, p prompt.Pending, a prompt.Answer) error {
	pc, ok := c.(PendingAnswerer)
	if ok {
		return pc.AnswerPending(ctx, p, a) //nolint:wrapcheck // the caller wraps it with the prompt id
	}
	return c.AnswerPrompt(ctx, p.ID, a) //nolint:wrapcheck // the caller wraps it with the prompt id
}

func declinePrompt(ctx context.Context, c PromptAnswerer, p prompt.Pending) error {
	pc, ok := c.(PendingAnswerer)
	if ok {
		return pc.DeclinePending(ctx, p) //nolint:wrapcheck // the caller wraps it with the prompt id
	}
	return c.DeclinePrompt(ctx, p.ID) //nolint:wrapcheck // the caller wraps it with the prompt id
}

func readAnswer(ctx context.Context, in *os.File, out io.Writer, p prompt.Pending) (prompt.Answer, error) {
	fd := int(in.Fd())
	tty := term.IsTerminal(fd)
	// A terminal is read a keystroke at a time so Enter and Ctrl-C work the
	// same everywhere. Other input, such as a pipe, is read as lines.
	readLine := func(echo io.Writer) (string, error) {
		if !tty {
			b, err := term.ReadLine(ctx, in, nil)
			return string(b), err
		}
		b, err := term.New(fd).ReadLine(ctx, echo)
		_, _ = fmt.Fprintln(out)
		return string(b), err
	}

	d := approval.Display
	switch p.Kind {
	case prompt.KindSecret:
		if !tty {
			return prompt.Answer{}, fmt.Errorf("prompt %s: a secret needs an interactive terminal", p.ID)
		}
		_, _ = fmt.Fprintf(out, "%s [%s] (empty or Ctrl-C declines): ", d(p.Message, 300), d(p.Source, 60))
		// A secret is used exactly as typed, spaces included.
		v, err := readLine(nil)
		return prompt.Answer{Value: v}, err
	case prompt.KindText:
		_, _ = fmt.Fprintf(out, "%s [%s] (empty or Ctrl-C declines): ", d(p.Message, 300), d(p.Source, 60))
		v, err := readLine(out)
		return prompt.Answer{Value: strings.TrimSpace(v)}, err
	case prompt.KindConfirm, prompt.KindClaim:
		letters := "y, s, n or d"
		if p.Kind == prompt.KindConfirm {
			_, _ = fmt.Fprintf(out, "=== approval needed [%s] source=%s\n  %s\n  request: %s\n%s  %s > ",
				p.ID, d(p.Source, 60), d(p.Message, 300), d(p.Detail, 300), approval.OriginLine(p, "  "), prompt.ConfirmChoices)
		} else {
			letters = "y, s or n"
			_, _ = fmt.Fprintf(out, "=== claim requested [%s] source=%s\n  %s\n  request: %s\n%s  %s > ",
				p.ID, d(p.Source, 60), d(p.Message, 300), d(p.Detail, 300), approval.OriginLine(p, "  ")+approval.ClaimLines(p, "  "), prompt.ClaimChoices)
		}
		for {
			line, err := readLine(out)
			if err != nil {
				return prompt.Answer{}, err
			}
			a, ok := prompt.ParseChoice(p.Kind, line)
			if ok {
				return a, nil
			}
			_, _ = fmt.Fprintf(out, "  answer %s > ", letters)
		}
	}
	return prompt.Answer{}, fmt.Errorf("prompt %s: unknown kind %q", p.ID, p.Kind)
}
