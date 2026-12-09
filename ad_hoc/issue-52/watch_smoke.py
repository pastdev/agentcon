"""Smoke test for issue 52: `agentcon bouncer prompts --watch` on a real pty
against a real `agentcon bouncer serve` on loopback. No credentials.

    go build -o /tmp/agentcon ./cmd/agentcon
    python3 -I ad_hoc/issue-52/watch_smoke.py /tmp/agentcon

1. A request raises an ask prompt. The watcher shows it in raw mode and
   answers y, and the request is let through.
2. Two more requests raise two prompts. The second is denied from another
   command while queued, and the first is denied at the watcher with n.
3. The sidecar restarts on a new port. The watcher reports the disconnect
   and reconnects to the new address.
4. A new prompt shows, and Ctrl-C stops the watch, leaving it pending.

It ends with SMOKE PASSED or SMOKE FAILED: <reason>.

2026-12-09, Linux amd64 in the agent container: passed. The allowed request
got 502 because smoke.invalid does not resolve, and the denied ones got 403.
"""

import json, os, pty, re, select, signal, socket, subprocess, sys, tempfile
import termios, threading, time, urllib.error, urllib.request

agentcon = os.path.abspath(sys.argv[1])
work = tempfile.mkdtemp(prefix="watch-smoke-", dir=os.path.dirname(os.path.abspath(__file__)))
state = os.path.join(work, "state")
policy = os.path.join(work, "policy.yaml")
log = open(os.path.join(work, "serve.log"), "ab")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


proxy_addr = ""


def write_policy():
    global proxy_addr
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
            prompt: "Smoke: allow this request?"
""")


write_policy()

flags = ["--file", policy, "--state-dir", state]
server = None


def start_server():
    global server
    server = subprocess.Popen([agentcon, "bouncer", "serve", *flags], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
    end = time.time() + 15
    while time.time() < end:
        try:
            socket.create_connection(proxy_addr.split(":"), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise SystemExit("SMOKE FAILED: bouncer never listened")


def stop_server():
    server.send_signal(signal.SIGINT)
    server.wait(10)


def admin(method, path, body=None):
    token = open(os.path.join(state, "admin-token")).read().strip()
    req = urllib.request.Request(f"http://{proxy_addr}{path}", method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        data = r.read()
        return json.loads(data) if data else None


def session_token():
    return admin("POST", "/_bouncer/sessions", {"label": "watch-smoke"})["token"]


results = {}


def request(name, token):
    def run():
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://bouncer:{token}@{proxy_addr}"}))
        try:
            with opener.open(f"http://smoke.invalid/{name}", timeout=60) as r:
                results[name] = r.status
        except urllib.error.HTTPError as e:
            results[name] = e.code
        except Exception as e:  # noqa: BLE001
            results[name] = repr(e)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def cli(*args):
    return subprocess.run([agentcon, "bouncer", *args, *flags], capture_output=True, text=True, timeout=15)


out = b""
pos = 0
fd = None


def read_until(pattern, timeout=15):
    """Waits for pattern after the last match and moves past it."""
    global out, pos
    end = time.time() + timeout
    while True:
        m = re.compile(pattern).search(out, pos)
        if m:
            pos = m.end()
            return m
        r, _, _ = select.select([fd], [], [], max(0, end - time.time()))
        if not r:
            raise SystemExit(f"SMOKE FAILED: timeout waiting for {pattern!r}; watcher showed {out.decode(errors='replace')!r}")
        try:
            out += os.read(fd, 4096)
        except OSError:
            raise SystemExit(f"SMOKE FAILED: watcher exited waiting for {pattern!r}; it showed {out.decode(errors='replace')!r}")


def lflag():
    return termios.tcgetattr(fd)[3]


def check(ok, reason):
    if not ok:
        raise SystemExit(f"SMOKE FAILED: {reason}; watcher showed {out.decode(errors='replace')!r}")


start_server()
token = session_token()
pid, fd = pty.fork()
if pid == 0:
    os.execv(agentcon, [agentcon, "bouncer", "prompts", "--watch", *flags])
before = termios.tcgetattr(fd)[3]
read_until(rb"watching for prompts")

# 1. Answer y at the watcher.
t1 = request("one", token)
id1 = read_until(rb"approval needed \[(\w+)\]").group(1).decode()
read_until(rb"\[n\] deny  \[d\] deny for session > ")
time.sleep(0.2)
check(not lflag() & termios.ECHO and not lflag() & termios.ICANON, "terminal not raw while prompting")
os.write(fd, b"y\r")
read_until(rf"\[{id1}\] allowed".encode())
t1.join(30)
check(results.get("one") not in (403, None), f"allowed request got {results.get('one')}")

# 2. Deny a queued prompt elsewhere, then deny the shown one with n.
t2 = request("two", token)
id2 = read_until(rb"approval needed \[(\w+)\]").group(1).decode()
t3 = request("three", token)
id3 = None
end = time.time() + 10
while not id3 and time.time() < end:
    listed = re.findall(r"^(\w{6})\s+confirm", cli("prompts").stdout, re.M)
    id3 = next((i for i in listed if i != id2), None)
    time.sleep(0.1)
check(id3, "second prompt never listed")
time.sleep(1.5)  # let the watcher poll it into its queue
denied = cli("deny", id3)
check(denied.returncode == 0, f"deny {id3}: {denied.stderr.strip()}")
time.sleep(1.5)  # let the watcher notice it vanished
os.write(fd, b"n\r")
read_until(rf"\[{id2}\] denied".encode())
read_until(rf"\[{id3}\] settled elsewhere before it was shown".encode())
t2.join(30)
t3.join(30)
check(results.get("two") == 403 and results.get("three") == 403, f"denied requests got {results.get('two')} and {results.get('three')}")

# 3. Restart the sidecar on a new port. Connect rediscovers it.
old_addr = proxy_addr
stop_server()
read_until(rb"bouncer: disconnected \(.*\), reconnecting")
write_policy()
check(proxy_addr != old_addr, "port did not change")
start_server()
read_until(rb"bouncer: reconnected", timeout=40)

# 4. Ctrl-C leaves the shown prompt pending.
token = session_token()
request("four", token)
id4 = read_until(rb"approval needed \[(\w+)\]").group(1).decode()
read_until(rb"\[n\] deny  \[d\] deny for session > ")
os.write(fd, b"y\x03")
read_until(rf"\[{id4}\] left pending".encode())
read_until(rb"bouncer: stopped watching")
time.sleep(0.2)
after = before
try:
    after = termios.tcgetattr(fd)[3]
except termios.error:
    pass
_, status = os.waitpid(pid, 0)
check(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"watch exit status {status}")
check(after == before, "terminal mode not restored")
check(id4 in cli("prompts").stdout, f"{id4} not left pending")
cli("decline", id4)
stop_server()
print(out.decode(errors="replace").replace("\r\n", "\n"))
print("---")
print(f"requests: {results}")
print("SMOKE PASSED")
