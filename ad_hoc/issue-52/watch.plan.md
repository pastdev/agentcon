# Interactive watch mode for Bouncer prompts

Issue: https://github.com/pastdev/agentcon/issues/52 (Add an interactive watch mode for Bouncer prompts)

## Goal

`agentcon bouncer prompts --watch` answers pending prompts at one terminal as they arrive.
Short-lived prompts are no longer lost to a list, copy, and answer round trip.
Downstream hosts share the same watcher through `pkg/bouncer/host`.

## Decisions

### Shared host API

- `host.Watch(ctx, host.WatchOptions{In, Out, Connect, Interval})` is the shared API.
- `host.PromptClient` is `Prompts` plus the existing `PromptAnswerer`.
- `Connect` is called at start and after each disconnect, so a host can rediscover a sidecar that restarted with a new address or token.
  `Connect` must not write to the terminal.
- A failed first `Connect` returns its error.
- Watch lists prompts once right after the first `Connect`, before it prints its banner or starts the prompter.
  A failure there returns `list prompts: <reason>`, so a sidecar that refuses the client never starts a retry loop.
  The poller applies that first list.
- `AnswerAtTerminal` and `WaitReady` keep their current behavior.

### Disconnects

- After a successful start, a `Prompts` error, or a settle error other than not found, is a disconnect.
- On a disconnect, Watch prints a warning and clears the queue and any partial input.
  It retries `Connect` with backoff from 1s to 30s.
  Canceling while it waits to reconnect ends the watch without polling again.
- On success it prints `bouncer: reconnected`.
  Prompts still pending are shown again from the start.

### Shared prompter core

- A new `internal/bouncer/prompter` package holds the loop shared with the daemon.
  It owns the queue in arrival order, the key reader, the line editor, rendering, choice parsing, and verdicts.
- It reads `pending`, `settled`, and `reset` events from a channel and settles through a `Settler`.
- The daemon's `RunTerminalPrompter` becomes an adapter over broker events, and its behavior does not change.
  The daemon keeps raw mode per prompt, because its log lines would staircase in raw mode.
  It keeps Ctrl-C as decline, because its only other way out is stopping the server.
- Output in raw mode goes through a writer that turns `\n` into `\r\n`.
  That replaces the daemon's hand conversion of claim lines.

### Terminal and exit

- Watch keeps the terminal raw for the whole session and restores it on every exit.
  Ctrl-C is then always a keystroke, and typeahead never answers the next prompt.
- Keys typed while no prompt shows are discarded.
- Ctrl-C and Ctrl-D exit at any time without settling anything, and exit 0.
  A showing prompt is reported as `[id] left pending`.
  The prompter handles them before the line editor, so Ctrl-D never submits a typed line.
  This supersedes the issue's "Ctrl-C attempts to decline the displayed prompt".
  Declining is an action, since it refuses a confirm or fails a credential source at once.
  An explicit refusal is `n` or `d` on a confirm or claim, or an empty text or secret answer.
- `--watch` with a non-terminal stdin fails with `--watch needs an interactive terminal`.
- The command uses `signal.NotifyContext` for SIGTERM and SIGHUP, so the terminal is restored.
- Output stays line based.
  A full-screen layout was considered and rejected to keep code small.

Example session:

```
$ agentcon bouncer prompts --watch
bouncer: watching for prompts (Ctrl-C exits)

=== approval needed [k3f9] session=dev profile=default source=filter:github expires in 42s
  push to pastdev/agentcon
  request: POST https://api.github.com/repos/...
  y=allow s=allow session n=deny d=deny session > ^C
  [k3f9] left pending
bouncer: stopped watching
```

### Polling and reporting

- Watch polls every second, with no flag to change it.
- A prompt that vanishes is `expired` when `now >= Expires`, otherwise `settled elsewhere`.
  A settle that returns not found is reported the same way.
- A queued prompt that vanishes before it is shown is reported too, for example `[p2xq] expired before it was shown (filter:github: push to pastdev/agentcon)`.
- Lines raised while a prompt shows are held until that prompt is settled, so they never split the input line.
- A poll that raced an answer never shows the prompt again, because the watcher queues only prompts its last poll did not list.

### Prompt identity

The broker may reuse an id once its prompt settles.
An answer meant for the original must never settle the replacement.

- A prompt's identity is its id and its creation time, `prompt.Ref{ID, Created}`.
- The prompter matches the queue, the shown prompt, and settled events by identity, and `Settler` receives the whole `prompt.Pending`.
- A pending event with the shown prompt's id but a different creation time prints `[id] replaced`.
  It drops the typed input and queues the new prompt.
  This does not depend on the order of the poller's events.
- The broker checks identity when it settles, so no race remains between a client check and settlement.
  `Broker.AnswerRef` and `Broker.DeclineRef` compare `Created` under the broker lock and return `ErrNotFound` on a mismatch.
  `Answer` and `Decline` use a zero `Created`, which skips the check, so in-process callers are unchanged.
- The control API takes an optional `created` in the `POST /_bouncer/prompts/{id}` body and an optional `?created=` on `DELETE`.
  A mismatch is a 404.
  Clients that omit it keep working.
  An older sidecar ignores it, so a new watcher against an old sidecar loses the check.
- `mgmt.Client` adds `AnswerPending(ctx, p, a)` and `DeclinePending(ctx, p)`, which send `Created`.
  `host.PromptClient` requires them instead of `PromptAnswerer`.
  `AnswerAtTerminal` uses them when its client has them, so a single answer gets the check too.
- The watcher reports a mismatch like any not found answer, as settled elsewhere.
- On a disconnect, the watcher waits for the prompter to drop the showing prompt before it reconnects.
  An answer typed for the old connection is then refused with `disconnected, answer discarded` and never reaches the new one.
- A refused answer, such as `prompts.cli: false`, is reported as `[id] not settled: <reason>` without a reconnect.
- Prompt headers show session, profile, source, message, request detail, origin, and claim lines.
  They add `expires in 42s` at show time.
  The daemon prompter shares the renderer, so its headers gain the expiry too.
- Text and secret prompts show session, profile, request detail, and origin when they are set, and skip empty ones.
  Their hint follows the mode.
  Watch shows `empty declines, Ctrl-C leaves pending`, and the daemon keeps `empty or Ctrl-C declines`.
- The next prompt shows only after no key has arrived for 50ms.
  Keys typed meanwhile are dropped and restart the wait, with no upper limit, so a burst of any length never answers it.
  The wait does not block the loop, so events are still handled during it.
  Ctrl-C and Ctrl-D still count.
- `mgmt.Client` returns a `*mgmt.StatusError` for a refused request, and it matches a new `mgmt.ErrNotFound` on HTTP 404 through `errors.Is`.
  Its text is still the daemon's message.

### Docs

- `docs/bouncer.md#prompts` lists `--watch` among the ways to answer and describes its Ctrl-C behavior.
- `docs/bouncer.md#embedding` lists `host.Watch` and its `Connect` callback.

## Tests

- Prompter core: a fake terminal and an event channel cover ordering, a showing prompt settled elsewhere, held lines, reset, Ctrl-C under each raw mode, and secret echo.
- Daemon adapter: the existing daemon prompter tests keep passing.
- Watch: a fake `PromptClient` covers vanish labels, the settle race, not found on settle, disconnect then reconnect, a failed first connect, and a failed first poll.
- Prompt identity regressions:
  - Watch: a replacement with the shown prompt's id drops the typed input, and the next answer goes to the replacement with its creation time.
  - Watch: an answer sent after the replacement but before a poll sees it is refused by a fake server that checks `Created`, and is reported as settled elsewhere.
  - Broker: answer and decline refuse a ref whose creation time does not match.
  - Control API: a mismatched `created` is a 404 for answer and decline.
- Smoke: `watch_smoke.py` runs a real `bouncer serve` on loopback and drives `--watch` on a pty.
  It needs no credentials, so it runs in the agent container rather than as a handoff.
  It covers an answer, a prompt denied elsewhere while queued, a sidecar restart on a new port, and Ctrl-C.
