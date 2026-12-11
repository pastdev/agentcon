# Migration notes for issue 54

## `host.PromptClient`

`host.PromptClient`, the client `host.Watch` gets from its `Connect` callback, changed.

- `Prompts(ctx)` is replaced by `WatchPrompts(ctx, id)`, which also refreshes the watcher lease for `id`.
- `ReleaseWatcher(ctx, id)` is new, and `host.Watch` calls it when it stops.

`*mgmt.Client` implements both, so a host that returns one from `Connect` needs no change.
A host with its own `PromptClient` adds the two methods.
`WatchPrompts` can call `GET /_bouncer/prompts?watcher=<id>`, and `ReleaseWatcher` can call `DELETE /_bouncer/watchers/<id>`.

## Watcher output

`agentcon bouncer prompts --watch` and an interactive `bouncer serve` print a new format.
Scripts that matched `approval needed [<id>]` or `[<id>] allowed` match the badge and history line instead, as `docs/bouncer.md#prompts` describes.
