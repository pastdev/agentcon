# Watcher-aware request prompts

Issue: https://github.com/pastdev/agentcon/issues/54 (Make request-triggered Bouncer prompts watcher-aware)

## Goal

A request that needs operator approval returns at once with retry instructions when nobody is watching for prompts.
With a watcher registered, it prompts and waits on the first attempt.
The agent can explain the reason in its own UI and opt into waiting on a retry.
The watcher also gets easier to notice and read.

## Ordering

#51 (Return RFC 9457 problem details from Bouncer denials) lands first, as its own PR.
This work reuses its problem+json denial builder and its policy test assertions.

## Decisions

### Policy opt-in

- Each call opts in.
  `ask(prompt, { unwatched: "retry" })`, `requestClaim(type, value, prompt, { unwatched: "retry" })`, and a rule's `unwatched: retry` beside `action: ask`.
- The default is `wait`, which is today's behavior.
- A filter author opts in only where the client can read a response body.
  A git push over smart HTTP shows only the status, so it keeps waiting.
- On SSH, `retry` is ignored and the call waits, since SSH has no request header to opt back in.

When an opted-in call would raise a prompt, it raises one if any of these hold.

- A watcher is registered.
- The request, or the request that started its subrequest, sends `X-Bouncer-Await-Approval: 1`.
- An identical prompt is already pending, by the existing join key, so the request joins it.

Otherwise it fails fast without creating a pending prompt.

A retry must never repeat a write.
Once the request was forwarded with a method other than `GET`, `HEAD`, or `OPTIONS`, or a subrequest made for it at any depth was, an opted-in call waits instead of failing fast.
`Request.Forwarded` marks a write and every request above it through `Parent`, when `chain.Build` reaches its terminal or `subreq` tunnels it.
A write that fails fast before it is forwarded marks nothing.
Each subrequest hop, including each redirect, decides whether to wait from its parent's state at that hop.
After a `GET`, a call still fails fast, so a filter can ask in `onResponse` before showing a response.
A remembered session answer, or a claim the session holds, still resolves without asking, as today.

### Fail fast

- A rule returns the denial directly.
- A filter's `ask()` or `requestClaim()` ends the request through the goja interrupt path.
  The filter cannot catch it, and `ask()` never resolves.
  Writes to `kv` made before the call stay made.
- The response is a #51 problem.

```http
HTTP/1.1 428 Precondition Required
Content-Type: application/problem+json
X-Bouncer-Denied-By: github-write

{
  "type": "https://github.com/pastdev/agentcon/blob/master/docs/bouncer.md#approval-required",
  "title": "Operator approval required",
  "status": 428,
  "detail": "Merge pastdev/agentcon#56? No operator is watching for prompts. Retry with X-Bouncer-Await-Approval: 1 to wait for an answer.",
  "retry_header": "X-Bouncer-Await-Approval",
  "retry_value": "1",
  "prompt_kind": "confirm",
  "prompt": "Merge pastdev/agentcon#56?"
}
```

- A claim adds `claim: {type, value}`.
  A `requestClaim()` without a prompt uses `Add claim <type>=<value>?` as the prompt.
- The audit log records a denial whose reason is the problem's `detail`, with `problem_type` set to the approval-required type.
- No prompt is raised, so no desktop notification is sent.

### Retry header

- `X-Bouncer-Await-Approval: 1` opts one request into waiting.
  Only the exact value `1` counts, which leaves room for other values later.
- The wait is bounded by `prompts.timeout` or the call's own `timeout`, as today.
- Bouncer strips the header from every request before filters see it and before it goes upstream, whether or not a prompt happens.
- A subrequest takes the opt-in of the request that started it.
  It also waits when that request is SSH or already sent a write, at any depth, since its client cannot retry safely.
- Denied answers, timeouts, and policy denials keep their current results.

### Watcher lease

- A watcher's poll is its lease.
  `GET /_bouncer/prompts?watcher=<id>` registers or refreshes a 5s lease.
- `host.Watch` refuses an `Interval` over half of `mgmt.WatcherLease`, since polling is the only renewal.
- `<id>` is random and chosen by the client.
  It tells watchers apart and grants nothing.
- `DELETE /_bouncer/watchers/{id}` clears a lease on a clean exit.
  A crash or disconnect lets it lapse.
- Leases live in memory, so a restart starts with none, and the next poll registers again.
- Registration is refused when `prompts.cli: false`, because that watcher could not answer.
- An interactive `bouncer serve` with `prompts.terminal` counts as a watcher while its terminal prompter runs.
- `agentcon run` does not register, since it answers only while the sidecar starts.
- `GET /_bouncer/status` reports `watchers`, the count of live leases.
- `host.Watch` and `mgmt.Client` send the watcher id on each poll and delete the lease on exit.
  `host.PromptClient` replaces `Prompts` with `WatchPrompts(ctx, id)` and adds `ReleaseWatcher(ctx, id)`.
  `migration.md` covers that change for embedders.

### Policy tests

- A step's `watcher` field defaults to `true`, so existing tests keep their meaning.
- With `watcher: false`, opted-in calls fail fast unless the step's request sends the retry header.
  Calls that did not opt in still take `approve` and `claim_answer`.
- A fail fast is a deny with `expect_asked: false` or `expect_claim_requested: false`, plus #51's problem assertions.
- `expect_upstream_header` accepts `null` to assert that a header is absent.

```yaml
- request:
    method: PUT
    url: https://api.github.com/repos/pastdev/agentcon/pulls/56/merge
    headers: {X-Bouncer-Await-Approval: "1"}
  watcher: false
  approve: true
  expect: allow
  expect_asked: true
  expect_upstream_header: {X-Bouncer-Await-Approval: null}
```

### Watcher display

The output stays line based, with no alternate screen and no cursor movement above the input line.
The shared renderer in `internal/bouncer/prompter` serves both the watcher and the daemon prompter.

Prompt header:

```
 APPROVAL  [f0aa] session=● dev profile=default source=filter:github  +1 queued
  Merge pastdev/agentcon#56?
  request: PUT https://api.github.com/repos/pastdev/agentcon/pulls/56/merge
  [1:42] y=allow s=allow session n=deny d=deny session >
```

- An inverse badge names the kind.
  It is yellow `APPROVAL`, magenta `CLAIM`, or cyan `INPUT`.
- A hash of the session id picks its color from green, cyan, magenta, yellow, bright green, and bright cyan.
  The anonymous session is dim.
- The profile is blue, the source is plain, and the field labels are dim.
- `+N queued` is fixed when the prompt shows.
- `expires in` leaves the header, and the countdown replaces it.

Input line:

- A countdown starts the input line and is redrawn every second.
  It is green, yellow under 30s, and red under 10s.
- The redraw returns to the line start, erases it, and reprints the countdown, the choices, and the typed text.
  A secret's value is never echoed.
- The input line always fits on one row.
  Below a width threshold the hint shrinks to `y s n d >`, and long typed text scrolls sideways.

History, one entry per settled prompt:

```
✔ allow  ✘ deny  * for session  + claim added  ◷ expired  ↗ elsewhere  ✎ answered
14:02:11 ✔   ● ci/default      Merge pastdev/agentcon#55?
14:03:05 ✔+  ● ci/default      repository=gitlab.example.com/platform-engineering/
                               shared-infrastructure/terraform-modules/aws-networking-baseline
14:04:30 ✘   ● dev/restricted  Allow force-push to refs/heads/main in pastdev/agentcon? It
                               overwrites 3 commits (a1b2c3d, d4e5f6a, 0b1c2d3) that are not on the
                               agent's branch, including the merge of pull request #53 "Stop the…
14:06:31 ◷·  ● ci/default      Comment on issue pastdev/agentcon#12
14:07:02 ↗   ● dev/default     Create release v1.4.0 in pastdev/agentcon
```

- The columns are the time, a two-character code, the session and profile padded to 16 and cut with `…`, and the detail.
- A prompt with no session shows its source in that column.
- The detail is the message, or `type=value` for a claim added.
- It wraps at spaces, or after `/` inside a long value, indented to the detail column.
  It is capped at three lines, and the last ends with `…`.
- When fewer than 40 columns would be left for the detail, the detail moves to its own lines, indented 4.
- The legend prints once under the banner.
- Widths come from `x/term` on each print, and text width from `golang.org/x/text/width`.

| Code | ASCII | Outcome | Color |
| --- | --- | --- | --- |
| `✔ ` | `+ ` | allowed once | green |
| `✔*` | `+*` | allowed for session | green |
| `✔+` | `++` | claim added | green |
| `✘ ` | `- ` | denied, or declined | red |
| `✘*` | `-*` | denied for session | red |
| `◷ ` | `t ` | expired while shown | yellow |
| `◷·` | `t.` | expired before it was shown | yellow |
| `↗ ` | `> ` | settled elsewhere | dim line |
| `✎ ` | `= ` | text or secret answered, value never shown | dim line |
| `… ` | `. ` | left pending | dim line |
| `↺ ` | `~ ` | replaced | dim line |
| `⊘ ` | `/ ` | withdrawn by the asker | dim line |
| `! ` | `! ` | not settled, with the reason | red |

The ASCII codes, with `*` for `●`, are used when the locale is not UTF-8.

Terminal title and bell, for the watcher only:

| State | Title |
| --- | --- |
| Idle | `bouncer: watching` |
| Pending | `(3) ⏳ 1:42 approve · bouncer` |
| Disconnected | `⚠ bouncer: reconnecting` |

- The title is pushed with `CSI 22;0t` at start and popped with `CSI 23;0t` on every exit.
- The bell rings once when each prompt shows.
- The daemon prompter leaves the title and bell alone, because its terminal also carries its log.
- Color is skipped with `NO_COLOR` or `TERM=dumb`.
- The style comes from the terminal that receives the output, not stdin, since Windows keeps the console width on the output handle.
  On Windows, `term.EnableVT` turns on ANSI processing for that handle, and output that is not a terminal, or that cannot enable it, gets the plain style.

A settled prompt's header stays in the scrollback above its history line, since nothing above the input line is redrawn.

A full-screen layout was considered and rejected.
A pinned status bar, a queue panel, or picking prompts from a list would justify a TUI framework, as a separate issue.

### Docs

- `docs/bouncer.md` gets an `#approval-required` section, which the problem `type` points to.
  It covers watchers, the retry header, and the fail fast response.
- `docs/bouncer-filters.md` documents `unwatched` on `ask()` and `requestClaim()`, the end-the-request behavior, and the `watcher` test step field.
- `docs/bouncer.md#prompts` describes the new watcher display.
- `docs/bouncer.md#embedding` notes that `host.Watch` registers as a watcher.

## Tests

- Broker or approval: an opted-in ask fails fast without a watcher, prompts with one, joins a pending identical prompt, and honors a remembered answer.
- Claims: the same cases, plus a held claim resolves without asking.
- Lease: a poll registers, 5s without one lapses, delete clears at once, `cli: false` refuses, and status counts.
- Header: stripped before filters and upstream, inherited by subrequests, only `1` counts.
- Filter: the interrupt ends the request through a `try/catch`, and `kv` writes before it stay.
- Rule: `unwatched: retry` fails fast with the 428 problem.
- SSH: `retry` waits.
- Policy tests: `watcher: false`, and `expect_upstream_header` with `null`.
- Prompter: the countdown redraw keeps typed input, the narrow layout, history wrapping and the cap, ASCII fallback, `NO_COLOR`, and title push and pop on each exit path.
- Smoke: extend the issue 52 smoke script.
  It runs `bouncer serve` on loopback and covers a fail fast, a retry that waits, a watcher that prompts on the first attempt, and a lapse after the watcher stops.
  It needs no credentials, so it runs in the agent container.
