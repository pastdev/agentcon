// Type definitions for agent-bouncer filters.
//
// Filters are TypeScript (or JavaScript) modules that default-export
// `defineFilter({...})`. They run inside the bouncer daemon; host calls such
// as `next()`, `ask()`, `requestClaim()` and body reads block the filter, not
// the daemon, so `await` behaves exactly as you'd expect.

declare module "bouncer" {
  /**
   * Trusted facts about a session, from claim type to its values. Types
   * match /^[a-z][a-z0-9_]*$/ (at most 64 characters). Values are non-empty
   * UTF-8 without control characters, at most 1024 bytes, sorted, and
   * unique. A session holds at most 32 types and 256 values per type.
   * Comparison is exact: nothing is case-folded, trimmed, or cleaned.
   */
  export type Claims = Readonly<Record<string, readonly string[]>>;

  export interface Session {
    id: string;
    label: string;
    profile: string;
    /**
     * The session's claims when this request arrived, deeply frozen.
     * Changing it has no effect. Claims added during the request appear on
     * later requests. Always {} for the shared anonymous session.
     */
    readonly claims: Claims;
  }

  export interface Headers {
    /** All values joined with ", ", or null if absent. Case-insensitive. */
    get(name: string): string | null;
    getAll(name: string): string[];
    has(name: string): boolean;
    set(name: string, value: string): void;
    append(name: string, value: string): void;
    delete(name: string): void;
    /** [lowercased name, value] pairs. */
    entries(): [string, string][];
  }

  export interface Body {
    /** Up to the first n bytes, without consuming the body. */
    peek(n: number): Promise<Uint8Array>;
    /** Like peek, decoded as UTF-8 (invalid sequences become U+FFFD). */
    peekText(n: number): Promise<string>;
    /** The whole body (buffered; limited to 16 MiB). */
    bytes(): Promise<Uint8Array>;
    text(): Promise<string>;
    json(): Promise<any>;
    /** Replace the body. Objects are JSON-encoded. */
    set(body: string | Uint8Array | object): void;
  }

  export interface RefUpdate {
    ref: string;
    oldOid: string;
    newOid: string;
    type: "create" | "update" | "delete";
  }

  export interface Push {
    updates: RefUpdate[];
    capabilities: string[];
    pushOptions: string[];
    signed: boolean;
  }

  export interface Git {
    service: "receive-pack" | "upload-pack" | "upload-archive" | "lfs";
    /** Repository path, e.g. "group/sub/project" (no leading slash, no .git). */
    repo: string;
    /** The ref updates in a push; [] for non-push requests and ref advertisements. */
    refUpdates(): Promise<RefUpdate[]>;
    /** The full push command section, or null if this isn't a receive-pack request. */
    push(): Promise<Push | null>;
  }

  export interface GraphQLOperation {
    type: "query" | "mutation" | "subscription";
    name: string;
    /** Top-level field names, with fragments expanded. */
    fields: string[];
  }

  /** Marks a request a filter made with subrequest(). Bouncer sets it, so the agent cannot forge it. */
  export interface SubrequestInfo {
    /** The filter that made the subrequest. */
    readonly filter: string;
    /** The policy-assigned id of the filter placement that made it, or null. Rules match on this, never on `filter`. */
    readonly id: string | null;
    /** Nesting level: 1 for a subrequest made while handling an agent request, at most 4. */
    readonly depth: number;
    /** describe() of the request that caused the subrequest. */
    readonly parent: string;
  }

  interface BaseRequest {
    host: string;
    /** Name of the matched service (or ssh service) in the config. */
    service: string;
    profile: string;
    session: Session | null;
    /** Non-null for git over HTTP or SSH. */
    git: Git | null;
    /** One-line description, e.g. "POST gitlab.com/api/v4/projects/1/issues". */
    describe(): string;
    /** Set when a filter made this request with subrequest(), frozen. Null for an agent request. */
    readonly subrequest: SubrequestInfo | null;
  }

  export interface HttpRequest extends BaseRequest {
    transport: "http";
    method: string;
    url: string;
    /** Percent-decoded path. */
    path: string;
    /** Path as sent, with percent-encoding intact (e.g. %2F in GitLab project IDs). */
    rawPath: string;
    query: {
      get(name: string): string | null;
      getAll(name: string): string[];
      has(name: string): boolean;
    };
    headers: Headers;
    body: Body;
    /** Operations in a GraphQL request, or null if the request isn't GraphQL. Rejects on parse errors. */
    graphql(): Promise<GraphQLOperation[] | null>;
  }

  export interface SshInfo {
    host: string;
    user: string;
    kind: "git" | "exec" | "shell" | "sftp" | "forward";
    command?: string;
    subsystem?: string;
    /** host:port for port forwards. */
    target?: string;
    /** Environment variables the client set that the service's `env` allowlist lets through. */
    env?: Record<string, string>;
  }

  export interface SshRequest extends BaseRequest {
    transport: "ssh";
    ssh: SshInfo;
  }

  export interface Response {
    readonly status: number;
    setStatus(status: number): void;
    headers: Headers;
    body: Body;
    /** Set when a later filter or rule denied the request. */
    denied: Denied | null;
  }

  /** A denial as its problem details. Deeply frozen. */
  export interface Denied {
    /** The filter or rule that denied, or "bouncer" for its own checks. */
    by: string;
    /** The denial reason, which is the problem's `detail`. */
    reason: string;
    status: number;
    /** The problem type URI, "about:blank" unless the denier set one. */
    type: string;
    title: string;
    /** Extension members the denier set. {} when none. */
    extensions: Record<string, unknown>;
  }

  /** JSON data, as deny() extension values must be. */
  export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

  export interface DenyOptions {
    /** HTTP status, 400 to 599. Default 403. */
    status?: number;
    /** Problem type: an absolute URI or "about:blank". Default "about:blank". */
    type?: string;
    /** Problem title, at most 200 characters. Needs a type other than "about:blank". Default "Request denied". */
    title?: string;
    /**
     * Extension members. A name starts with a letter, has only letters, digits,
     * and underscores, and has at least 3 characters. type, title, status, detail,
     * instance, and denied_by are reserved. At most 8 KiB as JSON.
     */
    extensions?: Record<string, JsonValue>;
  }

  /** Opaque result of deny() / respond(). */
  export interface Decision {
    readonly __bouncer: "deny" | "respond";
  }

  export type Result = Response | Decision;

  export interface Context<C = Record<string, any>> {
    /** Filter name (its `name` field, or the file name). */
    name: string;
    /** The `config:` block given to this filter in config.yaml. */
    config: C;
  }

  export interface FilterDefinition<C = Record<string, any>> {
    name?: string;
    /** HTTP requests. Call next(req) to continue, or return deny()/respond(). */
    onRequest?(req: HttpRequest, next: (req?: HttpRequest) => Promise<Response>, ctx: Context<C>): Promise<Result> | Result;
    /** HTTP responses, after the rest of the chain. Return nothing to keep the response. */
    onResponse?(res: Response, req: HttpRequest, ctx: Context<C>): Promise<Result | void> | Result | void;
    /** SSH channel requests (exec, shell, sftp, forward). next() continues; deny() refuses. */
    onSSH?(req: SshRequest, next: (req?: SshRequest) => Promise<Response>, ctx: Context<C>): Promise<Result> | Result;
  }

  export function defineFilter<C = Record<string, any>>(def: FilterDefinition<C>): FilterDefinition<C>;

  /**
   * Refuse the request. HTTP clients get an RFC 9457 problem with `status`
   * (default 403) and the reason as `detail`. Invalid options throw a TypeError.
   */
  export function deny(reason: string, opts?: DenyOptions): Decision;

  /** Answer the request directly without contacting upstream. */
  export function respond(status: number, body?: string | Uint8Array | object, headers?: Record<string, string>): Decision;

  /**
   * What a prompt does while no operator watches for prompts. "wait", the
   * default, prompts and waits. "retry" ends the request at once with a 428
   * approval-required problem, unless the request sent
   * X-Bouncer-Await-Approval: 1. An HTTP request only: SSH always waits.
   */
  export type Unwatched = "wait" | "retry";

  /**
   * Ask the human. Resolves true if approved. Times out (denying) after the
   * configured approval timeout. `key` groups identical decisions so
   * "allow for this session" applies to them; it defaults to the prompt.
   * With `unwatched: "retry"` and nobody watching, the request ends with an
   * approval-required denial, and this never resolves.
   */
  export function ask(prompt: string, opts?: { key?: string; timeout?: string | number; unwatched?: Unwatched }): Promise<boolean>;

  /**
   * Ask the human to add a claim to this session. Resolves true at once,
   * without asking, when the session already holds the claim.
   *
   * Otherwise the human sees `prompt`, the requested claim, and the
   * session's current claims, and answers:
   * - allow for this session: the claim is added for every later request,
   *   and this resolves true
   * - allow once: resolves true and adds nothing
   * - deny, or no answer before the timeout: resolves false. A denial is
   *   not remembered, so a later request asks again.
   *
   * Throws, without asking, when the type or value is invalid or the
   * session's claim limits would be exceeded, counting claims still
   * waiting on an answer. Identical concurrent
   * requests in a session share one prompt. The shared anonymous session
   * never gains claims: "for this session" counts as once there.
   * `unwatched` works as in ask().
   */
  export function requestClaim(type: string, value: string, prompt: string, opts?: { timeout?: string | number; unwatched?: Unwatched }): Promise<boolean>;

  export interface SubrequestInit {
    /** Absolute http or https URL. URL-encode values taken from the request. */
    url: string;
    /** Default GET. */
    method?: string;
    headers?: Record<string, string>;
    /** Objects are JSON-encoded and default Content-Type to application/json. */
    body?: string | Uint8Array | object;
    /** "follow" (default) follows up to 5 redirects, each through the chain. "manual" returns the 3xx. */
    redirect?: "follow" | "manual";
    /** Bounds the whole subrequest, redirects and prompts included. "10s"-style string or seconds. */
    timeout?: string | number;
  }

  export interface SubrequestResponse extends Response {
    /** The final URL, after any redirects. */
    readonly url: string;
  }

  /**
   * Send an HTTP request through Bouncer as this request's session. It goes
   * through the chain of the service its host matches (rules, filters, and
   * credential injection) or the profile's tunnel rules, exactly as an
   * agent request to the same URL would. Filters there see
   * `req.subrequest`.
   *
   * Resolves for every response, including upstream errors and Bouncer
   * denials (see `denied`). Rejects only when there is no response: an
   * invalid URL or method, nesting deeper than 4, more than 5 redirects, a
   * connection failure, a timeout, or a cancelled parent request. An
   * uncaught rejection denies the request being filtered.
   */
  export function subrequest(init: SubrequestInit): Promise<SubrequestResponse>;

  /**
   * A new one-time placeholder for the named credential, such as
   * `bouncer-placeholder-github-audit-7f3a9c2e41d8b605`. Put it in a
   * subrequest's headers, query, or body; the forwarder replaces it with
   * the secret, escaped for JSON and form bodies. It is replaced only in
   * this filter run's subrequests, only to a service that lists the
   * credential, and, for a credential that does not allow agent, only on a
   * rule that lists it in `subrequest.credentials`. It expires when the run
   * ends. The static placeholder the agent uses is never replaced in a
   * subrequest. Throws for an unknown credential or one whose `allow` lacks
   * `subrequest`.
   */
  export function placeholder(name: string): string;

  export function log(message: string, fields?: Record<string, any>): void;

  /** Persistent key-value storage, namespaced per filter. TTLs are "1h"-style strings or seconds. */
  export const kv: {
    get<T = any>(key: string): T | undefined;
    set(key: string, value: any, opts?: { ttl?: string | number }): void;
    /** Add `by` (default 1); ttl applies when the key is created. Returns the new value. */
    incr(key: string, opts?: { by?: number; ttl?: string | number }): number;
    delete(key: string): void;
    keys(prefix?: string): string[];
  };
}
