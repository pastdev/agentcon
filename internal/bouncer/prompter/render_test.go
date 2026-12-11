package prompter

import (
	"context"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pastdev/agentcon/pkg/bouncer/claims"
	"github.com/pastdev/agentcon/pkg/bouncer/prompt"
)

func TestDetectStyle(t *testing.T) {
	type testCase struct {
		env  map[string]string
		want Style
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		got := DetectStyle(func(k string) string { return tc.env[k] }, nil, true)
		got.Width = nil
		assert.Equal(t, tc.want, got)
	}

	t.Run("utf-8 color terminal", func(t *testing.T) {
		tester(t, testCase{env: map[string]string{"TERM": "xterm-256color", "LANG": "en_US.UTF-8"},
			want: Style{Color: true, Redraw: true, Watch: true}})
	})
	t.Run("NO_COLOR keeps the redraw", func(t *testing.T) {
		tester(t, testCase{env: map[string]string{"NO_COLOR": "1", "LANG": "C.UTF-8"}, want: Style{Redraw: true, Watch: true}})
	})
	t.Run("dumb terminal", func(t *testing.T) {
		tester(t, testCase{env: map[string]string{"TERM": "dumb", "LANG": "en_US.utf8"}, want: Style{Watch: true}})
	})
	t.Run("LC_ALL wins and is not utf-8", func(t *testing.T) {
		tester(t, testCase{env: map[string]string{"LC_ALL": "C", "LANG": "en_US.UTF-8"}, want: Style{Color: true, ASCII: true, Redraw: true, Watch: true}})
	})
	t.Run("no locale is ascii", func(t *testing.T) {
		tester(t, testCase{env: map[string]string{}, want: Style{Color: true, ASCII: true, Redraw: true, Watch: true}})
	})
}

func TestWrap(t *testing.T) {
	type testCase struct {
		text string
		w    int
		want []string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		got := wrap(tc.text, tc.w, 3, "…")
		assert.Equal(t, tc.want, got)
		for _, l := range got {
			assert.LessOrEqual(t, textWidth(l), tc.w, "line %q", l)
		}
	}

	t.Run("fits", func(t *testing.T) { tester(t, testCase{text: "short", w: 10, want: []string{"short"}}) })
	t.Run("at spaces", func(t *testing.T) {
		tester(t, testCase{text: "alpha beta gamma delta", w: 11, want: []string{"alpha beta", "gamma delta"}})
	})
	t.Run("after a slash in a long value", func(t *testing.T) {
		tester(t, testCase{text: "repository=gitlab.example.com/platform/infra", w: 32,
			want: []string{"repository=gitlab.example.com/", "platform/infra"}})
	})
	t.Run("anywhere without a break", func(t *testing.T) {
		tester(t, testCase{text: "abcdefghij", w: 4, want: []string{"abcd", "efgh", "ij"}})
	})
	t.Run("capped at three lines", func(t *testing.T) {
		tester(t, testCase{text: "one two three four five six seven", w: 9, want: []string{"one two", "three", "four fiv…"}})
	})
	t.Run("wide characters count double", func(t *testing.T) {
		tester(t, testCase{text: "プロジェクト", w: 6, want: []string{"プロジ", "ェクト"}})
	})
}

func TestHistory(t *testing.T) {
	at := time.Date(2026, 12, 11, 14, 4, 30, 0, time.UTC)
	p := prompt.Pending{ID: "a1", Kind: prompt.KindConfirm, Source: "filter:github", SessionID: "s1", SessionLabel: "dev", Profile: "restricted",
		Message: `Allow force-push to refs/heads/main in pastdev/agentcon? It overwrites 3 commits (a1b2c3d, d4e5f6a, 0b1c2d3) that are not on the agent's branch, including the merge of pull request #53 "Stop the Bouncer prompt watcher when canceled during a reconnect."`}
	type testCase struct {
		style Style
		p     prompt.Pending
		o     outcome
		want  string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		assert.Equal(t, tc.want, tc.style.history(tc.p, tc.o, at, ""))
	}
	wide := Style{Width: func() int { return 100 }}

	t.Run("wraps under the detail column and caps at three lines", func(t *testing.T) {
		tester(t, testCase{style: wide, p: p, o: outDenied, want: "14:04:30 ✘   ● dev/restricted  Allow force-push to refs/heads/main in pastdev/agentcon? It\n" +
			"                               overwrites 3 commits (a1b2c3d, d4e5f6a, 0b1c2d3) that are not on the\n" +
			"                               agent's branch, including the merge of pull request #53 \"Stop the…"})
	})
	t.Run("stacks on a narrow terminal", func(t *testing.T) {
		short := p
		short.Message = "Merge pastdev/agentcon#55?"
		tester(t, testCase{style: Style{Width: func() int { return 64 }}, p: short, o: outAllowedSession,
			want: "14:04:30 ✔*  ● dev/restricted\n    Merge pastdev/agentcon#55?"})
	})
	t.Run("a claim added shows the claim", func(t *testing.T) {
		c := p
		c.Kind, c.Claim = prompt.KindClaim, &claims.Claim{Type: "repository", Value: "gitlab.example.com/g/p"}
		tester(t, testCase{style: wide, p: c, o: outClaimAdded, want: "14:04:30 ✔+  ● dev/restricted  repository=gitlab.example.com/g/p"})
	})
	t.Run("a long session is cut", func(t *testing.T) {
		c := p
		c.SessionLabel, c.Profile, c.Message = "release-bot", "ci-publisher", "Publish"
		tester(t, testCase{style: wide, p: c, o: outAllowedOnce, want: "14:04:30 ✔   ● release-bot/c…  Publish"})
	})
	t.Run("no session shows the source", func(t *testing.T) {
		c := prompt.Pending{ID: "b2", Kind: prompt.KindText, Source: "bitwarden:you@example.com", Message: "Verification code"}
		tester(t, testCase{style: wide, p: c, o: outAnswered, want: "14:04:30 ✎   bitwarden:you@e…  Verification code"})
	})
	t.Run("ascii codes", func(t *testing.T) {
		c := p
		c.Message = "Merge"
		tester(t, testCase{style: Style{ASCII: true}, p: c, o: outExpiredUnshown, want: "14:04:30 t.  * dev/restricted  Merge"})
	})
	t.Run("color dims an outcome decided elsewhere", func(t *testing.T) {
		c := p
		c.Message = "Merge"
		tester(t, testCase{style: Style{Color: true}, p: c, o: outElsewhere,
			want: "\x1b[2m14:04:30 ↗   \x1b[0m\x1b[2m● dev/restricted\x1b[0m  \x1b[2mMerge\x1b[0m"})
	})
}

func TestInputLine(t *testing.T) {
	p := prompt.Pending{ID: "a1", Kind: prompt.KindConfirm, Expires: now.Add(time.Minute)}
	type testCase struct {
		style Style
		p     prompt.Pending
		left  time.Duration
		typed string
		w     int
		want  string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		got := tc.style.inputLine(tc.p, tc.left, tc.typed, true, tc.w)
		assert.Equal(t, tc.want, got)
		if !tc.style.Color {
			assert.Less(t, textWidth(got), tc.w, "the input line fits one row")
		}
	}

	t.Run("full hint", func(t *testing.T) {
		tester(t, testCase{p: p, left: 102 * time.Second, typed: "y", w: 80, want: "  [1:42] y=allow s=allow session n=deny d=deny session > y"})
	})
	t.Run("short hint when narrow", func(t *testing.T) {
		tester(t, testCase{p: p, left: 9 * time.Second, typed: "y", w: 40, want: "  [0:09] y s n d > y"})
	})
	t.Run("long typed text scrolls", func(t *testing.T) {
		text := prompt.Pending{ID: "b2", Kind: prompt.KindText, Expires: now}
		tester(t, testCase{p: text, typed: strings.Repeat("x", 30) + "END", w: 30, want: "  [0:00] > …xxxxxxxxxxxxxxEND"})
	})
	t.Run("countdown color", func(t *testing.T) {
		tester(t, testCase{style: Style{Color: true}, p: p, left: 25 * time.Second, w: 80,
			want: "  \x1b[33m[0:25]\x1b[0m y=allow s=allow session n=deny d=deny session > "})
	})
	t.Run("no countdown without an expiry", func(t *testing.T) {
		tester(t, testCase{p: prompt.Pending{Kind: prompt.KindClaim}, w: 80, want: "  y=allow once s=add claim n=deny > "})
	})
}

func TestTitle(t *testing.T) {
	p := prompt.Pending{Kind: prompt.KindConfirm, Expires: now}
	assert.Equal(t, "bouncer: watching", Style{}.title(nil, 0, 0, false))
	assert.Equal(t, "⏳ 1:42 approve · bouncer", Style{}.title(&p, 1, 102*time.Second, false))
	assert.Equal(t, "(3) ⏳ 0:25 approve · bouncer", Style{}.title(&p, 3, 25*time.Second, false))
	assert.Equal(t, "(3) 0:25 approve - bouncer", Style{ASCII: true}.title(&p, 3, 25*time.Second, false))
	assert.Equal(t, "⚠ bouncer: reconnecting", Style{}.title(&p, 1, 0, true))
	claim := prompt.Pending{Kind: prompt.KindClaim}
	assert.Equal(t, "claim · bouncer", Style{}.title(&claim, 1, 0, false))
}

func TestSessionColor(t *testing.T) {
	first := sessionColor("s1")
	assert.Equal(t, first, sessionColor("s1"), "stable")
	assert.Equal(t, sgrDim, sessionColor("anonymous"))
	assert.NotContains(t, sessionColors, sgrRed)
	assert.NotContains(t, sessionColors, sgrBlue)
	seen := map[string]bool{}
	for _, id := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"} {
		seen[sessionColor(id)] = true
	}
	assert.Greater(t, len(seen), 1, "ids spread over the palette")
}

// TestRunWatchStyle drives a watch-styled Run: the title is pushed, set,
// and popped, the bell rings once, and the countdown redraws in place.
func TestRunWatchStyle(t *testing.T) {
	r, w := io.Pipe()
	tty := &fakeTerminal{PipeReader: r}
	var out lockedBuffer
	var mu sync.Mutex
	clock := now
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	events := make(chan Event)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, tty, &out, events, &fakeSettler{}, Options{
			RawSession: true, ExitOnInterrupt: true, Now: nowFn, Tick: 5 * time.Millisecond,
			Style: Style{Redraw: true, Watch: true, Width: func() int { return 100 }},
		})
	}()
	p := pending("a1", prompt.KindConfirm)
	events <- Event{Type: EventPending, Pending: p}
	waitFor := func(s string) {
		t.Helper()
		require.Eventually(t, func() bool { return strings.Contains(out.String(), s) }, 2*time.Second, 2*time.Millisecond,
			"never saw %q in %q", s, out.String())
	}
	waitFor(eraseLine + "  [0:42] y=allow")
	_, err := io.WriteString(w, "y")
	require.NoError(t, err)
	waitFor(eraseLine + "  [0:42] y=allow s=allow session n=deny d=deny session > y")
	mu.Lock()
	clock = clock.Add(17 * time.Second)
	mu.Unlock()
	waitFor(eraseLine + "  [0:25] y=allow s=allow session n=deny d=deny session > y")
	waitFor(setTitle("⏳ 0:25 approve · bouncer"))
	_, err = io.WriteString(w, "\x03")
	require.NoError(t, err)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatalf("Run did not end: %q", out.String())
	}
	got := out.String()
	assert.True(t, strings.HasPrefix(got, titlePush), "title pushed first: %q", got)
	assert.True(t, strings.HasSuffix(got, titlePop), "title popped last: %q", got)
	assert.Contains(t, got, "✔ allow  ✘ deny", "legend")
	assert.Contains(t, got, setTitle("bouncer: watching"))
	// A title sequence ends with BEL too.
	assert.Equal(t, 1, strings.Count(got, bell)-strings.Count(got, "\x1b]2;"), "one bell per prompt")
	assert.Contains(t, got, "…   filter:f          msg a1")
}

func TestStyleFor(t *testing.T) {
	type testCase struct {
		out  func(t *testing.T) io.Writer
		want Style
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		assert.Equal(t, tc.want, StyleFor(tc.out(t), true))
	}

	t.Run("a buffer is plain", func(t *testing.T) {
		tester(t, testCase{out: func(*testing.T) io.Writer { return &strings.Builder{} }, want: Style{ASCII: true}})
	})
	t.Run("a pipe is plain", func(t *testing.T) {
		tester(t, testCase{out: func(t *testing.T) io.Writer {
			t.Helper()
			r, w, err := os.Pipe()
			require.NoError(t, err)
			t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
			return w
		}, want: Style{ASCII: true}})
	})
	t.Run("nil is plain", func(t *testing.T) {
		tester(t, testCase{out: func(*testing.T) io.Writer { return nil }, want: Style{ASCII: true}})
	})
}
