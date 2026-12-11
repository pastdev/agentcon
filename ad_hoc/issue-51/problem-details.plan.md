# Problem details for Bouncer errors

Issue: https://github.com/pastdev/agentcon/issues/51 (Return RFC 9457 problem details from Bouncer denials)

## Goal

Every HTTP error that Bouncer writes is an RFC 9457 problem with `Content-Type: application/problem+json`.
Filters can set a problem `type`, `title`, and extension members on `deny()`, and the result is still recorded as a denial.
Issue 54 (Make request-triggered Bouncer prompts watcher-aware) builds its approval-required response on this.

## Decisions

### Always on

- Problem details are the only format, with no per-profile opt-in.
- The plain text body was never documented, and the project is before 1.0.
- A git push denial over HTTP stays a receive-pack result, which git displays better.
- SSH refusals stay text, since SSH has no content type.

### Package

- A new public package `pkg/bouncer/problem` holds the format, with no third-party dependency.
  No Go library is a de facto standard, and the extension rules are the part that matters.
- `Problem` has `Type`, `Title`, `Status`, `Detail`, and `Extensions map[string]any`.
- `MarshalJSON` flattens extensions into the object and fails on a reserved or invalid name.
  `UnmarshalJSON` collects unknown members into `Extensions`.
- `Write(w, p)` sets the content type and status and writes the body.
- `Parse(resp)` reads a problem from a response, and reports false when the body is not `application/problem+json`.
- An empty `Type` is written as `about:blank`.

### Scope

Every HTTP error Bouncer writes uses one helper.
`type` is `about:blank`, so `title` names the category.
`detail` is today's text without the `agent-bouncer:` prefix.

| Case | Status | `title` |
| --- | --- | --- |
| A filter, rule, or claim refused the request | as set, default 403 | `Request denied`, or the filter's `title` |
| A host outside the profile, or a tunnel to a private address | 403 | `Destination not allowed` |
| A missing, unknown, or expired session | 407 or 401 | `Session required` |
| The session's profile was removed | 403 | `Session profile removed` |
| A malformed request, such as a bad scheme, bad path, Host mismatch, or a refused method | 400 or 421 | `Bad request` |
| The upstream failed | 502 | `Upstream error` |
| A credential the request needs could not be fetched | 502 | `Credential unavailable` |
| A plain request to the proxy port | 404 | `Not a proxy request` |

- Each body carries a `denied_by` extension when a denier is known.
  It is a filter or rule name, or `bouncer` for its own checks, and it matches the `X-Bouncer-Denied-By` header.
- Audit decisions do not change.
  Policy refusals stay `deny`, and upstream failures stay `error`.
- Responses a filter builds with `respond()` are not touched.
- Management API errors are problems too, with the HTTP status phrase as `title` and no `denied_by`.
  `mgmt.Client` reads a problem's `detail` into `StatusError.Message`, and falls back to the text body of an older sidecar.
- A response Bouncer makes in place of an upstream one, such as a refused protocol upgrade or an upstream failure, is a problem too.
  It still passes back through `onResponse` like an upstream response, and it is not recorded as a denial.

Example:

```http
HTTP/1.1 403 Forbidden
Content-Type: application/problem+json
X-Bouncer-Denied-By: filter:github-write

{"type":"about:blank","title":"Request denied","status":403,"detail":"merge refused","denied_by":"filter:github-write"}
```

### `deny()` options

```typescript
return deny(`Needs operator approval: quick action line "/assign @me"`, {
  status: 428,
  type: "https://example.com/problems/approval-available",
  title: "Approval available on retry",
  extensions: { retry_header: "X-Condev-Ask", reasons: [`quick action line "/assign @me"`] },
});
```

| Option | Rule | Default |
| --- | --- | --- |
| `status` | 400 to 599, ignored otherwise as today | 403 |
| `type` | an absolute URI or `about:blank` | `about:blank` |
| `title` | at most 200 characters, only with `type` | `Request denied` |
| `extensions` | a plain object | none |

- An invalid option throws a `TypeError` from `deny()`, so policy tests catch it.
- Reserved extension names throw.
  They are `type`, `title`, `status`, `detail`, `instance`, and `denied_by`.
- An extension name starts with a letter, has only letters, digits, and `_`, and has at least 3 characters.
- Extension values must serialize to JSON.
  Functions and cycles throw.
- The serialized extensions are capped at 8 KiB.
- `instance` is not exposed.

### What filters see

`resp.denied` in `onResponse` and `r.denied` on a `subrequest()` result keep `by` and `reason`, and add the problem fields.

```typescript
denied: {
  by: string;
  reason: string;      // the problem's detail
  status: number;
  type: string;
  title: string;
  extensions: Record<string, unknown>;  // {} when none, deeply frozen
} | null
```

`denied_by` is not repeated inside `extensions`.

### Policy tests

A step's `expect_problem` matches a subset of the problem.

```yaml
expect: deny
expect_status: 428
expect_reason: quick action line
expect_problem:
  type: https://example.com/problems/approval-available
  title: Approval available on retry
  extensions:
    retry_header: X-Condev-Ask
    reasons: ['quick action line "/assign @me"']
```

- Only listed keys are checked.
- Listed values match exactly, compared as JSON.
- `null` asserts that an extension member is absent.
- `status`, `detail`, and `denied_by` are not accepted inside it, because `expect_status`, `expect_reason`, and the failure message cover them.
- `expect_problem` fails the step when the request was allowed.

### Audit log

- A denial entry gains `problem_type` when the type is not `about:blank`.
- Extensions are not logged.

### gitsign client

- When a refusal body is a problem, `RefusedError` prints `denied by <denied_by>: <detail>`.
- Otherwise it prints the body as today.

### Docs

- `docs/bouncer-filters.md` documents the `deny()` options, their rules, the wider `denied`, and `expect_problem`.
- `docs/bouncer.md` adds an "Error responses" section with the shape and the table of titles.
- The three copies of `bouncer.d.ts` gain the new options and fields.

## Tests

- `problem`: marshal flattens extensions, reserved and invalid names fail, unmarshal collects extensions, empty type becomes `about:blank`, and `Parse` ignores other content types.
- Proxy: each row of the scope table returns a problem with its status and title, plus `denied_by` and the header.
- Proxy: a denied git push over HTTP is still a receive-pack result.
- Filter: `deny()` with each option, every throwing case, and the 8 KiB cap.
- Filter: `onResponse` and `subrequest()` see the new `denied` fields, frozen.
- Policy tests: `expect_problem` passes on a subset, fails on a mismatch, fails on an allow, and treats `null` as absent.
- Audit: `problem_type` is set only for a non-blank type.
- gitsign: a problem body prints `denied by ...: ...`, and a text body prints as before.
- Smoke: run `bouncer serve` on loopback with a filter that denies with a type and extensions, and check the response with curl through the proxy.
  It needs no credentials, so it runs in the agent container.
