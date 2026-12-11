package approval

import (
	"context"
	"testing"
	"time"

	"github.com/pastdev/agentcon/internal/bouncer/chain"
	"github.com/pastdev/agentcon/pkg/bouncer/claims"
	"github.com/pastdev/agentcon/pkg/bouncer/prompt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAskUnwatched(t *testing.T) {
	type testCase struct {
		watched   *bool
		unwatched string
		await     bool
		// remembered seeds a remembered session answer first.
		remembered bool
		// joinPending raises an identical ask first, which stays pending.
		joinPending bool
		wantFast    bool
	}
	no, yes := false, true
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		b := prompt.NewBroker(time.Minute)
		m := NewManager(b)
		if tc.watched != nil {
			w := *tc.watched
			m.Watched = func() bool { return w }
		}
		sess := &chain.Session{ID: "s1"}
		base := chain.AskRequest{Session: sess, Prompt: "merge?", Request: "PUT x"}
		if tc.remembered {
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = m.Ask(context.Background(), base)
			}()
			require.Eventually(t, func() bool { return len(b.List()) == 1 }, time.Second, time.Millisecond)
			require.NoError(t, b.Answer(b.List()[0].ID, prompt.Answer{Allow: true, Remember: true}))
			<-done
		}
		var joined chan bool
		if tc.joinPending {
			joined = make(chan bool, 1)
			first := base
			first.Await = true
			first.Unwatched = chain.UnwatchedRetry
			go func() {
				ok, _ := m.Ask(context.Background(), first)
				joined <- ok
			}()
			require.Eventually(t, func() bool { return len(b.List()) == 1 }, time.Second, time.Millisecond)
		}
		r := base
		r.Unwatched, r.Await = tc.unwatched, tc.await
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		result := make(chan error, 1)
		go func() {
			_, err := m.Ask(ctx, r)
			result <- err
		}()
		if tc.wantFast {
			select {
			case err := <-result:
				require.ErrorIs(t, err, chain.ErrApprovalRequired)
			case <-time.After(time.Second):
				t.Fatal("ask did not fail fast")
			}
			assert.Empty(t, b.List(), "a fail fast raised a prompt")
			return
		}
		if tc.remembered {
			require.NoError(t, <-result)
			return
		}
		// It prompts, or joins the pending prompt, and waits. A fail fast
		// would return at once.
		select {
		case err := <-result:
			t.Fatalf("ask returned without waiting: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		require.Len(t, b.List(), 1)
		require.NoError(t, b.Answer(b.List()[0].ID, prompt.Answer{Allow: true}))
		require.NoError(t, <-result)
		if joined != nil {
			assert.True(t, <-joined)
		}
	}

	t.Run("retry with nobody watching fails fast", func(t *testing.T) {
		tester(t, testCase{watched: &no, unwatched: chain.UnwatchedRetry, wantFast: true})
	})
	t.Run("retry with a watcher prompts", func(t *testing.T) {
		tester(t, testCase{watched: &yes, unwatched: chain.UnwatchedRetry})
	})
	t.Run("await prompts with nobody watching", func(t *testing.T) {
		tester(t, testCase{watched: &no, unwatched: chain.UnwatchedRetry, await: true})
	})
	t.Run("wait prompts with nobody watching", func(t *testing.T) {
		tester(t, testCase{watched: &no, unwatched: chain.UnwatchedWait})
	})
	t.Run("no watcher func prompts", func(t *testing.T) {
		tester(t, testCase{unwatched: chain.UnwatchedRetry})
	})
	t.Run("a remembered answer applies without a watcher", func(t *testing.T) {
		tester(t, testCase{watched: &no, unwatched: chain.UnwatchedRetry, remembered: true})
	})
	t.Run("an identical pending prompt is joined", func(t *testing.T) {
		tester(t, testCase{watched: &no, unwatched: chain.UnwatchedRetry, joinPending: true})
	})
}

func TestRequestClaimUnwatched(t *testing.T) {
	type testCase struct {
		watched   bool
		unwatched string
		await     bool
		held      bool
		wantFast  bool
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		b := prompt.NewBroker(time.Minute)
		start := claims.Set{}
		if tc.held {
			start = claims.Set{"repository": {"g/p"}}
		}
		c := NewClaims(b, newMemStore(map[string]claims.Set{"s1": start}))
		c.Watched = func() bool { return tc.watched }
		r := chain.ClaimRequest{Session: &chain.Session{ID: "s1"}, Claim: claims.Claim{Type: "repository", Value: "g/p"},
			Unwatched: tc.unwatched, Await: tc.await}
		result := make(chan error, 1)
		go func() {
			_, err := c.RequestClaim(context.Background(), r)
			result <- err
		}()
		if tc.wantFast {
			select {
			case err := <-result:
				require.ErrorIs(t, err, chain.ErrApprovalRequired)
			case <-time.After(time.Second):
				t.Fatal("claim request did not fail fast")
			}
			assert.Empty(t, b.List())
			return
		}
		if tc.held {
			require.NoError(t, <-result)
			assert.Empty(t, b.List())
			return
		}
		require.Eventually(t, func() bool { return len(b.List()) == 1 }, time.Second, time.Millisecond)
		require.NoError(t, b.Answer(b.List()[0].ID, prompt.Answer{Allow: true}))
		require.NoError(t, <-result)
	}

	t.Run("retry with nobody watching fails fast", func(t *testing.T) {
		tester(t, testCase{unwatched: chain.UnwatchedRetry, wantFast: true})
	})
	t.Run("retry with a watcher prompts", func(t *testing.T) {
		tester(t, testCase{watched: true, unwatched: chain.UnwatchedRetry})
	})
	t.Run("await prompts", func(t *testing.T) {
		tester(t, testCase{unwatched: chain.UnwatchedRetry, await: true})
	})
	t.Run("a held claim resolves without asking", func(t *testing.T) {
		tester(t, testCase{unwatched: chain.UnwatchedRetry, held: true})
	})
}
