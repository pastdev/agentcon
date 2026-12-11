"""Smoke test for issue 54: watcher-aware prompts against a real
`agentcon bouncer serve` on loopback, with `bouncer prompts --watch` on a
pty. No credentials.

    go build -o /tmp/agentcon ./cmd/agentcon
    python3 -I ad_hoc/issue-54/unwatched_smoke.py /tmp/agentcon

1. With no watcher, a request to an `unwatched: retry` rule returns a 428
   approval-required problem at once, and no prompt is pending.
2. A retry with X-Bouncer-Await-Approval: 1 prompts and waits. Approving
   it from another command lets it through.
3. With the watcher running, the same request prompts on the first
   attempt. The watcher shows the title, the countdown, and the history
   line, and answering y lets it through.
4. Ctrl-C stops the watcher and releases its lease at once, so the next
   request fails fast again.
5. A lease from a single poll lapses after 5s.

It ends with SMOKE PASSED or SMOKE FAILED: <reason>.

2026-12-11, Linux amd64 in the agent container: passed. Allowed requests
got 502 because smoke.invalid does not resolve.
"""

import json, os, pty, re, select, signal, socket, subprocess, sys, tempfile, threading, time
import urllib.error, urllib.request

agentcon = os.path.abspath(sys.argv[1])
work = tempfile.mkdtemp(prefix="unwatched-smoke-")
state = os.path.join(work, "state")
policy = os.path.join(work, "policy.yaml")
log = open(os.path.join(work, "serve.log"), "ab")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


proxy_addr = f"127.0.0.1:{free_port()}"
with open(policy, "w") as f:
    f.write(f"""
listen: {proxy_addr}
ssh_listen: 127.0.0.1:{free_port()}
default_profile: agent
prompts: {{notify: false, terminal: false, cli: true, timeout: 30s}}
profiles:
  agent:
    unmatched: deny
    http:
      - name: smoke
        hosts: ["smoke.invalid:80"]
        default: deny
        rules:
          - action: ask
            prompt: "Smoke: merge it?"
            unwatched: retry
""")

flags = ["--file", policy, "--state-dir", state]
server = subprocess.Popen([agentcon, "bouncer", "serve", *flags], stdin=subprocess.DEVNULL, stdout=log, stderr=log)


def fail(reason):
    server.send_signal(signal.SIGINT)
    raise SystemExit(f"SMOKE FAILED: {reason} (log {log.name})")


def check(ok, reason):
    if not ok:
        fail(reason)


end = time.time() + 15
while True:
    try:
        socket.create_connection(proxy_addr.split(":"), timeout=0.2).close()
        break
    except OSError:
        if time.time() > end:
            fail("bouncer never listened")
        time.sleep(0.1)


def admin(method, path, body=None):
    token = open(os.path.join(state, "admin-token")).read().strip()
    req = urllib.request.Request(f"http://{proxy_addr}{path}", method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        data = r.read()
        return json.loads(data) if data else None


token = admin("POST", "/_bouncer/sessions", {"label": "unwatched-smoke"})["token"]


def fetch(name, await_=False):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://bouncer:{token}@{proxy_addr}"}))
    req = urllib.request.Request(f"http://smoke.invalid/{name}", method="PUT", data=b"")
    if await_:
        req.add_header("X-Bouncer-Await-Approval", "1")
    start = time.time()
    try:
        with opener.open(req, timeout=60) as r:
            return r.status, r.headers, r.read(), time.time() - start
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read(), time.time() - start


results = {}


def background(name, await_=False):
    t = threading.Thread(target=lambda: results.__setitem__(name, fetch(name, await_)), daemon=True)
    t.start()
    return t


def cli(*args):
    return subprocess.run([agentcon, "bouncer", *args, *flags], capture_output=True, text=True, timeout=15)


def watchers():
    return admin("GET", "/_bouncer/status")["watchers"]


def expect_fail_fast(step):
    code, headers, body, took = fetch(step)
    check(code == 428, f"{step}: want 428, got {code} {body!r}")
    check(took < 3, f"{step}: took {took:.1f}s to fail fast")
    check(headers.get("Content-Type") == "application/problem+json", f"{step}: content type {headers.get('Content-Type')!r}")
    p = json.loads(body)
    check(p.get("type") == "https://github.com/pastdev/agentcon/blob/master/docs/bouncer.md#approval-required", f"{step}: type {p!r}")
    check(p.get("retry_header") == "X-Bouncer-Await-Approval" and p.get("retry_value") == "1", f"{step}: retry {p!r}")
    check("Smoke: merge it?" in p.get("detail", ""), f"{step}: detail {p!r}")
    check(admin("GET", "/_bouncer/prompts") == [], f"{step}: a fail fast left a pending prompt")


# 1. No watcher: fail fast.
check(watchers() == 0, "a watcher at start")
expect_fail_fast("one")
print("ok   1. fails fast with no watcher")

# 2. Retry with the header waits; approve elsewhere.
t = background("two", await_=True)
pending = []
end = time.time() + 10
while not pending and time.time() < end:
    pending = admin("GET", "/_bouncer/prompts")
    time.sleep(0.1)
check(pending, "the awaited retry never prompted")
approved = cli("approve", pending[0]["id"])
check(approved.returncode == 0, f"approve: {approved.stderr.strip()}")
t.join(30)
check(results["two"][0] == 502, f"approved retry: want 502 from the unresolvable upstream, got {results['two'][0]}")
print("ok   2. await header waits and is approved elsewhere")

# 3. Watcher on a pty prompts on the first attempt.
pid, fd = pty.fork()
if pid == 0:
    env = dict(os.environ, LANG="C.UTF-8", TERM="xterm-256color")
    env.pop("NO_COLOR", None)
    os.execve(agentcon, [agentcon, "bouncer", "prompts", "--watch", *flags], env)
out = b""
pos = 0


def read_until(pattern, timeout=15):
    global out, pos
    end = time.time() + timeout
    while True:
        m = re.compile(pattern).search(out, pos)
        if m:
            pos = m.end()
            return m
        r, _, _ = select.select([fd], [], [], max(0, end - time.time()))
        if not r:
            fail(f"timeout waiting for {pattern!r}; watcher showed {out.decode(errors='replace')!r}")
        try:
            out += os.read(fd, 4096)
        except OSError:
            fail(f"watcher exited waiting for {pattern!r}; it showed {out.decode(errors='replace')!r}")


read_until(rb"watching for prompts")
read_until(rb"\x1b\[22;0t")
end = time.time() + 5
while watchers() == 0 and time.time() < end:
    time.sleep(0.1)
check(watchers() == 1, "the watcher never registered")
t = background("three")
read_until(rb"APPROVAL")
read_until(rb"\x07")  # bell
read_until(rb"\x1b\]2;\xe2\x8f\xb3 \d:\d\d approve \xc2\xb7 bouncer\x07")  # title with the countdown
read_until(rb"\r\x1b\[K  \x1b\[[0-9;]+m\[0:(2\d|30)\]")  # countdown on the input line
os.write(fd, b"y\r")
read_until(rb"\xe2\x9c\x94 [^\n]*\xe2\x97\x8f unwatched-smo[^\n]*Smoke: merge it\?")  # history line
t.join(30)
check(results["three"][0] == 502, f"watched request: want 502, got {results['three'][0]}")
print("ok   3. a watcher prompts on the first attempt")

# 4. Ctrl-C releases the lease at once.
os.write(fd, b"\x03")
read_until(rb"\x1b\[23;0t")  # the shell's title comes back
read_until(rb"bouncer: stopped watching")
_, status = os.waitpid(pid, 0)
check(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"watch exit status {status}")
check(watchers() == 0, "the lease outlived the watcher")
expect_fail_fast("four")
print("ok   4. stopping the watcher fails fast again")

# 5. A single poll's lease lapses after 5s.
admin("GET", "/_bouncer/prompts?watcher=smoke1")
check(watchers() == 1, "a poll did not register")
time.sleep(5.5)
check(watchers() == 0, "the lease did not lapse")
expect_fail_fast("five")
print("ok   5. a lease lapses 5s after the last poll")

server.send_signal(signal.SIGINT)
server.wait(10)
print("--- watcher transcript")
shown = re.sub(rb"\x1b\][^\x07]*\x07|\x1b\[[0-9;]*[A-Za-z]|\x07", b"", out).decode(errors="replace")
print(shown.replace("\r\n", "\n"))
print("SMOKE PASSED")
