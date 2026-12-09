package host

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pastdev/agentcon/pkg/bouncer/prompt"
)

type fakeAnswerer struct {
	answered *prompt.Answer
	declined bool
}

func (f *fakeAnswerer) AnswerPrompt(_ context.Context, _ string, a prompt.Answer) error {
	f.answered = &a
	return nil
}

func (f *fakeAnswerer) DeclinePrompt(context.Context, string) error {
	f.declined = true
	return nil
}

func TestAnswerAtTerminal(t *testing.T) {
	type testCase struct {
		kind         prompt.Kind
		input        string
		wantAnswer   *prompt.Answer
		wantDeclined bool
		wantErr      bool
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		r, w, err := os.Pipe()
		require.NoError(t, err)
		t.Cleanup(func() { _ = r.Close() })
		_, err = w.WriteString(tc.input)
		require.NoError(t, err)
		_ = w.Close()
		f := &fakeAnswerer{}
		err = AnswerAtTerminal(context.Background(), f, r, io.Discard, prompt.Pending{ID: "a1", Kind: tc.kind, Source: "test", Message: "?"})
		if tc.wantErr {
			require.Error(t, err)
			assert.Equal(t, &fakeAnswerer{}, f, "sent after an error")
			return
		}
		require.NoError(t, err)
		assert.Equal(t, &fakeAnswerer{answered: tc.wantAnswer, declined: tc.wantDeclined}, f)
	}

	t.Run("text", func(t *testing.T) {
		tester(t, testCase{kind: prompt.KindText, input: " 123456 \n", wantAnswer: &prompt.Answer{Value: "123456"}})
	})
	t.Run("empty text declines", func(t *testing.T) {
		tester(t, testCase{kind: prompt.KindText, input: "\n", wantDeclined: true})
	})
	t.Run("confirm for session", func(t *testing.T) {
		tester(t, testCase{kind: prompt.KindConfirm, input: "s\n", wantAnswer: &prompt.Answer{Allow: true, Remember: true}})
	})
	t.Run("confirm asks again after a bad answer", func(t *testing.T) {
		tester(t, testCase{kind: prompt.KindConfirm, input: "maybe\nn\n", wantAnswer: &prompt.Answer{}})
	})
	t.Run("confirm with closed input", func(t *testing.T) {
		tester(t, testCase{kind: prompt.KindConfirm, input: "", wantErr: true})
	})
	t.Run("claim once", func(t *testing.T) {
		tester(t, testCase{kind: prompt.KindClaim, input: "y\n", wantAnswer: &prompt.Answer{Allow: true}})
	})
	t.Run("claim refuses deny for session and asks again", func(t *testing.T) {
		tester(t, testCase{kind: prompt.KindClaim, input: "d\ns\n", wantAnswer: &prompt.Answer{Allow: true, Remember: true}})
	})
	t.Run("claim deny", func(t *testing.T) {
		tester(t, testCase{kind: prompt.KindClaim, input: "n\n", wantAnswer: &prompt.Answer{}})
	})
	t.Run("ctrl-c declines", func(t *testing.T) {
		tester(t, testCase{kind: prompt.KindConfirm, input: "\x03", wantDeclined: true})
	})
	t.Run("secret needs a terminal", func(t *testing.T) {
		tester(t, testCase{kind: prompt.KindSecret, input: "hunter2\n", wantErr: true})
	})
}

// fakePendingAnswerer settles by identity. Its by-id methods fail the
// test, since AnswerAtTerminal must prefer the identity ones.
type fakePendingAnswerer struct {
	t       *testing.T
	settled []prompt.Ref
}

func (f *fakePendingAnswerer) AnswerPrompt(context.Context, string, prompt.Answer) error {
	f.t.Error("answered by id alone")
	return nil
}

func (f *fakePendingAnswerer) DeclinePrompt(context.Context, string) error {
	f.t.Error("declined by id alone")
	return nil
}

func (f *fakePendingAnswerer) AnswerPending(_ context.Context, p prompt.Pending, _ prompt.Answer) error {
	f.settled = append(f.settled, p.Ref())
	return nil
}

func (f *fakePendingAnswerer) DeclinePending(_ context.Context, p prompt.Pending) error {
	f.settled = append(f.settled, p.Ref())
	return nil
}

func TestAnswerAtTerminalSettlesByIdentity(t *testing.T) {
	tester := func(t *testing.T, input string) {
		t.Helper()
		r, w, err := os.Pipe()
		require.NoError(t, err)
		t.Cleanup(func() { _ = r.Close() })
		_, err = w.WriteString(input)
		require.NoError(t, err)
		_ = w.Close()
		p := prompt.Pending{ID: "a1", Kind: prompt.KindConfirm, Created: time.Date(2026, 12, 9, 12, 0, 0, 1, time.UTC)}
		f := &fakePendingAnswerer{t: t}
		err = AnswerAtTerminal(context.Background(), f, r, io.Discard, p)
		require.NoError(t, err)
		assert.Equal(t, []prompt.Ref{p.Ref()}, f.settled)
	}

	t.Run("answer", func(t *testing.T) {
		tester(t, "y\n")
	})
	t.Run("decline", func(t *testing.T) {
		tester(t, "\x03")
	})
}
