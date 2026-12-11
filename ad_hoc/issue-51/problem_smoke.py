"""Smoke test for issue 51: problem details from a real `agentcon bouncer
serve` on loopback, checked with plain HTTP proxy requests. No credentials.

    go build -o /tmp/agentcon ./cmd/agentcon
    python3 -I ad_hoc/issue-51/problem_smoke.py /tmp/agentcon

1. A filter denies with a type, title, and extensions. The client gets them
   as a 428 problem, and the audit log records problem_type.
2. A rule denies by default. The client gets a plain 403 problem.
3. A host outside the profile gets Destination not allowed.
4. A request without a session gets Session required, with
   Proxy-Authenticate.
5. An allowed request to a host that does not resolve gets Upstream error,
   with no denier.

It ends with SMOKE PASSED or SMOKE FAILED: <reason>.

2026-12-11, Linux amd64 in the agent container: passed.
"""

import json, os, signal, socket, subprocess, sys, tempfile, time, urllib.error, urllib.request

agentcon = os.path.abspath(sys.argv[1])
work = tempfile.mkdtemp(prefix="problem-smoke-")
state = os.path.join(work, "state")
policy = os.path.join(work, "policy.yaml")
log_path = os.path.join(work, "serve.log")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


proxy_addr = f"127.0.0.1:{free_port()}"
os.makedirs(os.path.join(work, "ts"))
with open(os.path.join(work, "ts", "typed.ts"), "w") as f:
    f.write("""
import { defineFilter, deny } from "bouncer";
export default defineFilter({
  onRequest(req, next) {
    if (req.path !== "/typed") return next(req);
    return deny("needs approval", {
      status: 428,
      type: "https://example.com/problems/approval",
      title: "Approval available on retry",
      extensions: { retry_header: "X-Smoke-Ask", reasons: ["smoke"] },
    });
  },
});
""")
with open(policy, "w") as f:
    f.write(f"""
listen: {proxy_addr}
ssh_listen: 127.0.0.1:{free_port()}
default_profile: agent
prompts: {{notify: false, terminal: false, cli: true}}
profiles:
  agent:
    unmatched: deny
    http:
      - name: smoke
        hosts: ["smoke.invalid:80"]
        filters: [{{path: ts/typed.ts}}]
        default: deny
        rules:
          - action: allow
            path: /ok
""")

failures = []


def check(name, cond, detail):
    if cond:
        print(f"ok   {name}")
    else:
        print(f"FAIL {name}: {detail}")
        failures.append(name)


server = subprocess.Popen([agentcon, "bouncer", "serve", "--file", policy, "--state-dir", state],
                          stdin=subprocess.DEVNULL, stdout=open(log_path, "ab"), stderr=subprocess.STDOUT)
try:
    end = time.time() + 15
    while True:
        try:
            socket.create_connection(proxy_addr.split(":"), timeout=0.2).close()
            break
        except OSError:
            if time.time() > end:
                raise SystemExit("SMOKE FAILED: bouncer never listened")
            time.sleep(0.1)

    admin_token = open(os.path.join(state, "admin-token")).read().strip()
    req = urllib.request.Request(f"http://{proxy_addr}/_bouncer/sessions", method="POST",
                                 data=json.dumps({"label": "problem-smoke"}).encode(),
                                 headers={"Authorization": "Bearer " + admin_token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        token = json.loads(r.read())["token"]

    def fetch(url, session=True):
        proxy = f"http://bouncer:{token}@{proxy_addr}" if session else f"http://{proxy_addr}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy}))
        try:
            with opener.open(url, timeout=30) as r:
                return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def problem(name, url, status, title, by, session=True, **want):
        code, headers, body = fetch(url, session)
        ctype = headers.get("Content-Type", "")
        check(f"{name}: status", code == status, f"got {code} {body!r}")
        check(f"{name}: content type", ctype == "application/problem+json", f"got {ctype!r}")
        try:
            p = json.loads(body)
        except ValueError:
            check(f"{name}: json body", False, repr(body))
            return headers
        check(f"{name}: title", p.get("title") == title, f"got {p!r}")
        check(f"{name}: status member", p.get("status") == status, f"got {p!r}")
        check(f"{name}: denied_by", p.get("denied_by") == by, f"got {p!r}")
        check(f"{name}: header", headers.get("X-Bouncer-Denied-By") == by, f"got {headers.get('X-Bouncer-Denied-By')!r}")
        for k, v in want.items():
            check(f"{name}: {k}", p.get(k) == v, f"got {p!r}")
        return headers

    # The filter's name is its file name, so read it from the response
    # rather than guessing the format.
    code, headers, body = fetch("http://smoke.invalid/typed")
    by = headers.get("X-Bouncer-Denied-By", "")
    check("typed filter denial: names a filter", "typed" in by, f"got {by!r}")
    problem("typed filter denial", "http://smoke.invalid/typed", 428, "Approval available on retry", by,
            type="https://example.com/problems/approval", detail="needs approval",
            retry_header="X-Smoke-Ask", reasons=["smoke"])
    problem("rule denial", "http://smoke.invalid/other", 403, "Request denied", "rules:smoke default", type="about:blank")
    problem("unmatched host", "http://elsewhere.invalid/", 403, "Destination not allowed", "bouncer",
            detail="host not allowed by profile agent")
    h = problem("no session", "http://smoke.invalid/ok", 407, "Session required", "bouncer", session=False)
    check("no session: Proxy-Authenticate", "Basic" in (h.get("Proxy-Authenticate") or ""), f"got {h.get('Proxy-Authenticate')!r}")
    problem("upstream error", "http://smoke.invalid/ok", 502, "Upstream error", None)
finally:
    server.send_signal(signal.SIGINT)
    server.wait(10)

# The serve log is console formatted, with key=value fields after the
# message.
decisions = [line for line in open(log_path) if "event=decision" in line and "decision=deny" in line]
typed = [line for line in decisions if "status=428" in line]
check("audit: problem_type", typed and "problem_type=https://example.com/problems/approval" in typed[0], f"got {typed!r}")
plain = [line for line in decisions if 'by="rules:smoke default"' in line]
check("audit: no problem_type for about:blank", plain and "problem_type=" not in plain[0], f"got {plain!r}")

print("SMOKE PASSED" if not failures else f"SMOKE FAILED: {', '.join(failures)} (log {log_path})")
sys.exit(1 if failures else 0)
