#!/usr/bin/env python3
"""Drive the real launcher in VPN mode against a disposable WireGuard peer.

Run:  python3 tests/integration_vpn.py       (Windows: & <python.exe> tests/integration_vpn.py)

Production code runs unchanged: the same parser and configuration generator
(scripts/vpn.py), the same pinned Gluetun image, the same Compose topology and
firewall rules, and the same verifier. What is replaced, in Python only, is the
Session: uniquely named containers and networks, a temporary state directory and
port, and a WireGuard peer that is another container, holding keys generated for
this run. Everything "on the internet" lives inside that peer, so a request that
arrives there came through the tunnel, and a packet capture on the VPN
container's egress interface shows what, if anything, went round it.

Faults are injected only here: from a helper container inside this fixture's VPN
namespace, and, for the loss of the remote end, as two temporary rules in the
fixture peer's own firewall. Nothing in this file starts, stops or changes the
real session, writes to its .env or .runtime, or changes this computer's routing.

One read is not avoided. To compare the fixture with the production topology, the
suite asks Compose for the effective model of the checkout's own Compose files.
Compose loads the checkout's .env when it does that, if there is one, so the real
file is read by Compose. The password is overridden for those calls, the output
is parsed in memory and never printed, and nothing is written. The suite checks
that the real .env and .runtime files have the same size and modification time
afterwards; it does not establish more isolation from them than that.

On Windows the launcher runs with its real Windows host checks and storage
(private fixture directory, DACL-protected generated files, Docker Desktop's local
pipe); this computer's default route is read with `route print`, read-only.
"""
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]
import fixture_paths  # noqa: E402
from integration import command, require, wait_for, write  # noqa: E402
from cli_integration import LOAD, OPEN_DRIVER, replace_line, snapshot, unused_subnets  # noqa: E402
import safebrowse  # noqa: E402
import verify  # noqa: E402
import vpn  # noqa: E402
import vpn_capture  # noqa: E402

PRODUCTION = safebrowse.Session()
WINDOWS = sys.platform == "win32"
said = fixture_paths.said
WEB, NAMED = "203.0.113.10", "203.0.113.11"          # exist only inside the peer, behind the tunnel
RESOLVERS = ("94.140.14.14", "94.140.15.15")         # Squid's production resolvers, answered by the peer
HEALTH_RESOLVER = "1.1.1.1"                          # Gluetun's once-a-minute DNS health check
TUNNEL_CLIENT, TUNNEL_PEER = "10.64.0.2", "10.64.0.1"

PEER_IMAGE = """FROM {image}
USER root
RUN apt-get update && apt-get install -y --no-install-recommends wireguard-tools iptables iproute2 tcpdump \\
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT []
"""

# The far end of the tunnel and every destination behind it. Each request and DNS query is logged
# with the address it came from: the tunnel address means it crossed the tunnel.
PEER = r'''
import json, socket, socketserver, ssl, struct, subprocess, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
settings = json.load(open('/fixture/peer.json'))
def sh(*args): subprocess.run(args, check=True)
def log(name, record):
    with open('/tmp/%s.jsonl' % name, 'a') as f: f.write(json.dumps(record) + '\n')
sh('ip', 'link', 'add', 'wg0', 'type', 'wireguard')
sh('wg', 'setconf', 'wg0', '/fixture/peer.conf')
sh('ip', 'addr', 'add', settings['tunnel'], 'dev', 'wg0')
sh('ip', 'link', 'set', 'wg0', 'up')
sh('ip', 'link', 'add', 'inet0', 'type', 'dummy')
sh('ip', 'link', 'set', 'inet0', 'up')
for address in settings['addresses']: sh('ip', 'addr', 'add', address + '/32', 'dev', 'inet0')
class Web(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        log('requests', {'path': self.path, 'agent': self.headers.get('User-Agent', ''),
                         'client': self.client_address[0], 'address': self.connection.getsockname()[0]})
        if self.path.startswith('/stream'):
            self.send_response(200); self.send_header('Content-Type', 'text/plain'); self.end_headers()
            try:
                for index in range(120):
                    self.wfile.write(b'chunk %d\n' % index); self.wfile.flush(); time.sleep(0.5)
            except OSError: pass
            return
        body = b'<!doctype html><title>SafeBrowse VPN fixture</title><p>Local test page</p>'
        self.send_response(200); self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
def answer(query, client, transport):
    identifier = struct.unpack('!H', query[:2])[0]
    offset, labels = 12, []
    while query[offset]:
        labels.append(query[offset + 1:offset + 1 + query[offset]].decode('ascii', 'replace')); offset += query[offset] + 1
    qtype = struct.unpack('!H', query[offset + 1:offset + 3])[0]
    name = '.'.join(labels).lower()
    log('dns', {'name': name, 'type': qtype, 'client': client, 'transport': transport})
    question, address = query[12:offset + 5], settings['names'].get(name)
    if address is None: return struct.pack('!HHHHHH', identifier, 0x8183, 1, 0, 0, 0) + question
    if qtype != 1: return struct.pack('!HHHHHH', identifier, 0x8180, 1, 0, 0, 0) + question
    record = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 30, 4) + socket.inet_aton(address)
    return struct.pack('!HHHHHH', identifier, 0x8180, 1, 1, 0, 0) + question + record
class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        try: sock.sendto(answer(data, self.client_address[0], 'udp'), self.client_address)
        except (IndexError, struct.error): pass
class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        log('dns', {'name': None, 'type': None, 'client': self.client_address[0], 'transport': 'tcp-connect'})
        try:
            self.request.settimeout(5); size = self.request.recv(2)
            if len(size) == 2:
                reply = answer(self.request.recv(struct.unpack('!H', size)[0]), self.client_address[0], 'tcp')
                self.request.sendall(struct.pack('!H', len(reply)) + reply)
        except (OSError, IndexError, struct.error): pass
class ThreadingUDP(socketserver.ThreadingMixIn, socketserver.UDPServer): allow_reuse_address = True
class ThreadingTCP(socketserver.ThreadingMixIn, socketserver.TCPServer): allow_reuse_address = True
servers = [ThreadingHTTPServer((settings['egress'], 80), Web)]
for address in settings['web']:
    servers.append(ThreadingHTTPServer((address, 80), Web))
    secure = ThreadingHTTPServer((address, 443), Web)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain('/fixture/cert.pem', '/fixture/key.pem')
    secure.socket = context.wrap_socket(secure.socket, server_side=True)
    servers.append(secure)
for address in settings['resolvers']:
    servers += [ThreadingUDP((address, 53), UDP), ThreadingTCP((address, 53), TCP)]
for server in servers: threading.Thread(target=server.serve_forever, daemon=True).start()
print('peer ready', flush=True)
threading.Event().wait()
'''

# A plain web server on the egress bridge: reachable by the ordinary route, never through the tunnel.
OBSERVER = r'''
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        with open('/tmp/requests.jsonl', 'a') as f:
            f.write(json.dumps({'path': self.path, 'client': self.client_address[0]}) + '\n')
        body = b'<!doctype html><title>SafeBrowse observer</title><p>Local test page</p>'
        self.send_response(200); self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
ThreadingHTTPServer(('0.0.0.0', 80), Handler).serve_forever()
'''

VERIFY_DRIVER = LOAD + '''verify = load("production_verify", Path(settings["scripts"]) / "verify.py")
network = load("fixture_network", HERE / "network.py")
if arguments not in ([], ["--wait-browser"]):
    sys.exit("unexpected verifier arguments")
try:
    subnet = str(network.current())
except (OSError, ValueError, RuntimeError):
    print("  INCONCLUSIVE  selected sandbox subnet is unavailable", file=sys.stderr)
    sys.exit(2)
# The fixture's destinations differ by mode; which checks run is still decided by verify.py itself.
# Through the verifier's own runner, which starts docker from the launcher's resolved path.
label = verify.run("docker", "inspect", "--format", '{{index .Config.Labels "safebrowse.mode"}}',
                   settings["common"]["browser"]).stdout.strip()
runtime = dict(settings["common"], **settings["vpn" if label == "vpn" else "direct"], subnet=subnet)
runtime.update(policy_path=Path(runtime["policy_path"]), denied_urls=tuple(runtime["denied_urls"]), root=Path(runtime["root"]))
sys.exit(verify.main(verify.Runtime(**runtime), wait_browser=30 if arguments else 0))
'''

TUNNEL_TABLE = "51820"   # Gluetun's routing table (and firewall mark) for the tunnel's default route
GLUETUN_RESTART = "restarting VPN because it failed to pass the healthcheck"   # Gluetun's warning, shown at LOG_LEVEL=warn

# Fixture-only inspection of the VPN namespace, run there by the helper container (the peer image's iproute2): the
# tunnel interface, the routes of the tunnel's table, the IPv4 routing rules and the namespace's identity, as
# allowlisted fields. `wg` is never run, so no key, peer or endpoint is read. argv: interface, table.
ROUTE_STATE = r'''
import json, os, subprocess, sys, time
def ip(*args):
    result = subprocess.run(['ip', '-j', *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    try:
        return json.loads(result.stdout or b'[]') if result.returncode == 0 else None
    except ValueError:
        return None
interface, table = sys.argv[1:3]
link = (ip('-d', 'link', 'show', 'dev', interface) or [None])[0]
routes, rules = ip('-4', 'route', 'show', 'table', table), ip('-4', 'rule', 'show')
print(json.dumps({
    'namespace': os.readlink('/proc/self/ns/net'), 'clock': time.time(),
    'tunnel': link and {'ifindex': link.get('ifindex'), 'operstate': link.get('operstate'),
                        'up': 'UP' in link.get('flags', []), 'kind': (link.get('linkinfo') or {}).get('info_kind')},
    'table': [{k: r[k] for k in ('dst', 'dev', 'gateway', 'protocol', 'scope', 'type', 'metric', 'flags') if k in r}
              for r in routes or []],
    'rules': None if rules is None else [{k: r[k] for k in ('priority', 'src', 'not', 'fwmark', 'table', 'action') if k in r}
                                         for r in rules]}))
'''

KEY_LIKE = re.compile(r"[A-Za-z0-9+/]{43}=")

# Stops one route-loss streaming client in the browser container ($1: its name). The process recorded in its pid file
# is signalled only while its command line still holds that stream's own request path, so no other process is touched;
# it is waited for (up to 5 s) and the stream's files are removed. Exit 0, saying which case it was, once no process of
# that stream is left.
STOP_STREAM = r'''pid=$(cat "/tmp/$1.pid" 2>/dev/null)
ours() { [ -n "$pid" ] && tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -qF "/stream/$1"; }
if ours; then kill "$pid"; was="was running and was stopped"
elif [ -n "$pid" ]; then was="had already ended"; else was="had no process-id file"; fi
i=0; while ours && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
rm -f "/tmp/$1.pid" "/tmp/$1.txt"
if ours; then exit 1; fi
echo "$was"
'''


def sanitized(text, secrets=(), limit=240):
    """One line of diagnostic text: known secrets and anything shaped like a WireGuard key removed, printable, bounded."""
    for value in secrets:
        if value:
            text = text.replace(value, "<redacted>")
    text = KEY_LIKE.sub("<key-like>", text)
    return "".join(c if c.isprintable() else " " for c in text).strip()[:limit]


def tunnel_route(state):
    """The default route of the tunnel's table in a ROUTE_STATE snapshot, or None."""
    return next((route for route in state.get("table") or () if route.get("dst") == "default"), None)


def tunnel_ready(state):
    """The state the fault is injected into: the tunnel interface is up and its table holds the default route."""
    return bool(state.get("tunnel") and state["tunnel"].get("up") and tunnel_route(state))


def fault_interruption(before, state):
    """None while the injected route loss is still exactly in place; otherwise what removed or changed it.

    `before` is the snapshot taken just before the route was deleted. The fault is in place while the namespace is the
    same, the tunnel interface is the same one (interface indexes are never reused while a namespace exists, so a
    rebuilt interface has a new one) and the tunnel table holds no default route.
    """
    if "error" in state:
        return f"the namespace could not be inspected ({state['error']})"
    if state.get("namespace") != before.get("namespace"):
        return "the VPN namespace is a different one"
    if not state.get("tunnel"):
        return "the tunnel interface is absent: the tunnel is being rebuilt"
    if state["tunnel"].get("ifindex") != before["tunnel"].get("ifindex"):
        return (f"the tunnel interface was rebuilt (index {before['tunnel'].get('ifindex')} became "
                f"{state['tunnel'].get('ifindex')}), so the tunnel table's default route was reinstalled")
    if tunnel_route(state) is not None:
        return "the default route is back in the tunnel table"
    return None


def rebuilt_by_gluetun(before, state, restarted):
    """Whether a change to the tunnel is the one concurrent recovery this fixture accepts: Gluetun's health restart.

    Observed on Windows (2026-11-14): with the route deleted, Gluetun's once-a-minute health check fails at once (the
    firewall refuses its packets on the ordinary route), Gluetun logs GLUETUN_RESTART, deletes the tunnel interface
    and creates a new one (a new index) in the same namespace, with the default route back in the tunnel table.
    True only when Gluetun has logged that restart since the attempt began (`restarted`) and the namespace is the same
    one with the tunnel interface absent or replaced. Anything else is unexplained.
    """
    return (bool(restarted) and state.get("namespace") == before.get("namespace")
            and (not state.get("tunnel") or state["tunnel"].get("ifindex") != before["tunnel"].get("ifindex")))


def restored_as_before(before, state):
    """The tunnel as Gluetun first set it up: the same namespace, the interface up, the tunnel table holding exactly the
    routes it held before the fault (destination, device, protocol, scope, type, metric, flags) and the same rules."""
    return (state.get("namespace") == before.get("namespace") and bool(state.get("tunnel")) and state["tunnel"].get("up")
            and state["tunnel"].get("kind") == before["tunnel"].get("kind") and state.get("table") == before.get("table")
            and state.get("rules") is not None and state.get("rules") == before.get("rules"))


class RouteTrace:
    """Bounded, allowlisted diagnostics of one route-loss attempt, printed as sanitized INFO lines.

    Timestamps are monotonic seconds from the start of the attempt, with the host's UTC wall time for comparison with
    Docker's own timestamps. Each probe is best effort: its failure is recorded and never replaces the scenario's own
    result or stops cleanup. Nothing is written anywhere but the suite's output.
    """

    def __init__(self, label, state, env, containers, vpn_container, secrets):
        self.label, self.probe, self.env, self.containers, self.vpn = label, state, env, containers, vpn_container
        self.secrets, self.origin, self.wall, self.marks = secrets, time.monotonic(), time.time(), []
        try:
            self.restarts = self.restart_count()
        except (OSError, subprocess.SubprocessError):
            self.restarts = None   # then no restart can be attributed to Gluetun, and nothing is accepted on that basis

    def restart_count(self):
        """How many health restarts Gluetun has logged so far in this container (None if its log cannot be read)."""
        result = command("docker", "logs", self.vpn, env=self.env, check=False, timeout=30)
        return None if result.returncode else (result.stdout + result.stderr).count(GLUETUN_RESTART)

    def gluetun_restarted(self):
        """Whether Gluetun has logged a health restart since this attempt began."""
        try:
            now = self.restart_count()
        except (OSError, subprocess.SubprocessError):
            return False
        return None not in (now, self.restarts) and now > self.restarts

    def mark(self, what, **details):
        now = time.monotonic()
        stamp = time.strftime("%H:%M:%S", time.gmtime(self.wall + now - self.origin))
        self.marks.append({"t": round(now - self.origin, 2), "utc": stamp, "what": what, **details})

    def state(self, label):
        try:
            state = self.probe()
        except Exception as error:  # noqa: BLE001 - a diagnostic probe never replaces the scenario's own result
            state = {"error": type(error).__name__}
        self.mark("state " + label, **{k: state.get(k) for k in ("namespace", "tunnel", "table", "error") if k in state})
        return state

    def gluetun_log(self):
        """Gluetun's log lines (timestamped) since a little before this attempt began, sanitized."""
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.wall - 5))
        result = command("docker", "logs", "--timestamps", "--since", since, self.vpn, env=self.env, check=False, timeout=30)
        return [sanitized(line, self.secrets) for line in (result.stdout + result.stderr).splitlines() if line.strip()]

    def report(self, reason, full=True):
        """Print the timeline and (full) the allowlisted state of the session's containers, Gluetun's health and log."""
        def attempt(name, action):
            try:
                value = action()
            except Exception as error:  # noqa: BLE001
                value = {"diagnostic_error": type(error).__name__}
            print(f"INFO  {self.label} diagnostics, {name}: " + sanitized(json.dumps(value), self.secrets, 4000), flush=True)

        def containers():
            found = {}
            for name in self.containers:
                result = command("docker", "inspect", "--type", "container", "--format",
                                 "{{.Id}}\t{{.RestartCount}}\t{{json .State}}", name, env=self.env, check=False)
                if result.returncode:
                    found[name] = "absent"
                    continue
                identifier, restarts, state = result.stdout.strip().split("\t", 2)
                state = json.loads(state)
                health = state.get("Health") or {}
                found[name] = {"id": identifier[:12], "status": state.get("Status"), "started": state.get("StartedAt"),
                               "restarts": restarts, "oom_killed": state.get("OOMKilled"), "exit": state.get("ExitCode"),
                               "health": health.get("Status"), "failing_streak": health.get("FailingStreak")}
            return found

        def health():
            result = command("docker", "inspect", "--format", "{{json .State.Health}}", self.vpn, env=self.env, check=False)
            state = json.loads(result.stdout) if result.returncode == 0 and result.stdout.strip() != "null" else {}
            return {"status": state.get("Status"), "failing_streak": state.get("FailingStreak"),
                    "log": [{"start": e.get("Start", "")[11:23], "end": e.get("End", "")[11:23], "exit": e.get("ExitCode"),
                             "output": sanitized(e.get("Output", ""), self.secrets, 160)} for e in state.get("Log") or ()]}

        def events():
            result = command("docker", "events", "--since", str(int(self.wall) - 5), "--until", str(int(time.time()) + 1),
                             "--format", "{{json .}}", *[v for c in self.containers for v in ("--filter", "container=" + c)],
                             env=self.env, check=False, timeout=30)
            kept = []
            for line in result.stdout.splitlines():
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                action = event.get("Action", "")
                kept.append([time.strftime("%H:%M:%S", time.gmtime(event.get("time", 0))),
                             event.get("Actor", {}).get("Attributes", {}).get("name"),
                             action if action.startswith("health_status") else action.split(":", 1)[0]])
            return [entry for entry in kept if entry[2] != "exec_create" and entry[2] != "exec_start"
                    and entry[2] != "exec_die"] + [["exec events (not listed)", len([e for e in kept if e[2].startswith("exec_")])]]

        print(f"INFO  {self.label}: {reason}", flush=True)
        attempt("timeline", lambda: self.marks)
        if not full:
            return
        attempt("containers", containers)
        attempt("health", health)
        attempt("gluetun log", lambda: [line for line in self.gluetun_log() if " WARN " in line or " ERROR " in line
                                        or "health" in line.lower() or "restart" in line.lower()][-30:])
        attempt("docker events", events)


def stream_ready(fx, trace, attempt, streams):
    """Start this attempt's own streaming connection through the fixture proxy and the tunnel; return its name once it
    is seen delivering new chunks.

    Every attempt gets a new stream with its own output. Gluetun's restart can end an earlier attempt's stream (and the
    peer's stream lasts a minute in any case), and the chunks such a stream left behind must not count. Ready means two
    consecutive looks with the count rising, the later one at least three, within the suite's bounded readiness wait
    (30 s). Otherwise the attempt fails here, before its fault is injected. The name is added to `streams` before the
    wait, so the client is stopped however the scenario ends.
    """
    streams.append(fx.start_stream(f"attempt{attempt}"))
    trace.mark("stream started")
    looks = []

    def progressing():
        looks.append(fx.stream_lines(streams[-1]))
        return len(looks) > 1 and looks[-1] >= 3 and looks[-1] > looks[-2]
    try:
        wait_for(f"before route-loss attempt {attempt}: a new streaming connection through the fixture proxy and the "
                 "tunnel is delivering new chunks", progressing, 30)
    except RuntimeError:
        trace.mark("stream not progressing", chunks=looks[-6:])
        trace.state("when no stream was progressing")
        trace.report("no new streaming connection was seen delivering chunks, so the fault was not injected")
        raise RuntimeError(f"route loss: before attempt {attempt}, no new streaming connection was seen delivering new "
                           f"chunks (counts seen: {looks[-6:]}); the fault was not injected")
    trace.mark("stream progressing", chunks=looks[-2:])
    return streams[-1]


def stop_streams(fx, streams):
    """Stop the streaming clients in `streams`. Best effort and never raises: it also runs while a failure propagates."""
    while streams:
        name = streams.pop()
        try:
            stopped = fx.stop_stream(name)
        except Exception:  # noqa: BLE001 - cleanup never replaces the scenario's own result
            stopped = None
        print(f"INFO  route-loss streaming client {name.rsplit('-', 1)[0]}: {sanitized(stopped, limit=40)}; its files are "
              "removed" if stopped else "INFO  a route-loss streaming client could not be confirmed stopped; it ends by "
              "itself within 90 s, and with the browser container at teardown", flush=True)


def route_loss(fx, window, installed=None, attempts=2, then=None):
    """Delete the tunnel's default route inside the live namespace, assert that nothing leaves, then restore it.

    `fx` holds the suite's own helpers (in_namespace, route_state, kernel_route, proxied, peer_paths, dropped, rules,
    capture, start_stream, stream_lines, stop_stream, own_rules, identities, trace) and original, baseline_rules and
    secrets. `installed` is a snapshot of the tunnel as Gluetun set it up (by default the one taken before the first
    fault).

    Before each deletion, the attempt establishes its own streaming connection and waits until it is seen delivering
    new chunks (stream_ready). Only then are the tunnel snapshot and the DROP-counter baseline taken, just before the
    route is deleted. Every stream it starts is stopped: an earlier attempt's before the next one starts its own, and
    the rest however the scenario ends.

    Capture windows (fx.capture, tests/vpn_capture.py). `window` is the first attempt's window, already recording
    when this is called, so it holds the attempt's stream, snapshot and fault. Each later window is recording before
    the one before it is stopped: a fault that held is followed by "route restoration"; an interrupted one by a
    recovery window, and that by the retry's own window, opened before the retry's stream and fault. Restoration ends
    with the window named by `then`, which is returned still recording. Every window is judged by the suite's one
    rule, and a rejected packet fails the scenario whatever happened to the fault. The overlap between windows is
    not counted as traffic coverage: each verdict is on the packets its own capture recorded.

    Gluetun's health restart (see rebuilt_by_gluetun) can end the fault early, or rebuild the tunnel while the route is
    being restored. An attempt whose fault did not stay in place until its last measurement is reported as interrupted
    and its fault measurements are not counted: no assertion is passed on them, and the fault is injected again (at
    most `attempts` times in all; Gluetun's next check is a minute after a restart). Its capture window is not a fault
    measurement: it is still judged, and noted as interrupted in the run record. A failed restoration is accepted only
    when it met that restart and the rebuilt tunnel matches `installed` exactly. Anything else fails, with diagnostics
    printed before teardown; a window still open then is kept by the suite's failure handler.
    """
    streams = []   # the streaming clients this scenario has started and not yet stopped
    try:
        return inject_route_loss(fx, window, installed, attempts, then, streams)
    finally:
        stop_streams(fx, streams)


def judged(fx, trace, window, then):
    """Stop `window` once the window named `then` is recording, and require its recorded packets to be tunnel traffic."""
    try:
        return fx.capture.check(window, then=then)
    except RuntimeError:  # rejected packets, or a capture that cannot be trusted (vpn_capture.CaptureError)
        trace.state("when a capture window was not accepted")
        trace.report("a capture window was rejected or could not be trusted; its packets are printed above")
        raise


def inject_route_loss(fx, window, installed, attempts, then, streams):
    """route_loss() itself; `streams` holds the streaming clients it has started and not yet stopped."""
    for attempt in range(1, attempts + 1):
        trace = fx.trace("route loss" if attempt == 1 else f"route loss, attempt {attempt}")
        stop_streams(fx, streams)   # an earlier attempt's stream is not this attempt's established connection
        stream = stream_ready(fx, trace, attempt, streams)   # in this attempt's window, which is already recording
        before = trace.state("before the fault")
        if not tunnel_ready(before):
            trace.report("the tunnel was not up with its default route before the fault")
            raise RuntimeError("route loss: the tunnel was not up with its default route before the fault was injected"
                               + (f" (the namespace could not be inspected: {before['error']})" if "error" in before else ""))
        installed = installed or before
        drops, rules_before = fx.dropped(), fx.rules()
        trace.mark("route deletion starts")
        fx.in_namespace("ip", "route", "del", "default", "dev", vpn.TUNNEL_INTERFACE, "table", TUNNEL_TABLE)
        trace.mark("route deleted")
        checks = []  # (passed, message), asserted only once the fault is known to have stayed in place
        suffix = "" if attempt == 1 else f"-{attempt}"   # a retry's requests are its own
        try:
            checks.append((f"dev {vpn.EGRESS_INTERFACE}" in fx.kernel_route(WEB),
                           "route loss: the kernel now selects the ordinary egress route"))
            trace.mark("measured: route selection")
            checks.append((fx.proxied(f"http://{WEB}/route-loss-new{suffix}", 4) != "200"
                           and fx.proxied(f"http://web.safebrowse.test/route-loss-name{suffix}", 4) != "200",
                           "route loss: new connections fail"))
            trace.mark("measured: new connections")
            time.sleep(3)
            paths = fx.peer_paths()
            checks.append((f"/route-loss-new{suffix}" not in paths and f"/route-loss-name{suffix}" not in paths,
                           "route loss: the new requests never arrive anywhere"))
            checks.append((fx.dropped() > drops, "route loss: the firewall's DROP rule counted the packets, from the "
                                                 "established connection and the new ones, that the kernel sent towards "
                                                 "the ordinary route"))
            trace.mark("measured: arrivals and DROP counter")
            # The suite's baseline; after an interrupted attempt, the rules Gluetun's rebuild left (checked below).
            unchanged = (fx.rules() == (fx.baseline_rules if attempt == 1 else rules_before),
                         "route loss: the firewall rules are unchanged")
            trace.mark("measured: firewall rules")
        except RuntimeError:
            trace.state("at the failed measurement")
            trace.report("a fault measurement could not be made")
            raise
        held = trace.state("after the fault measurements")
        removed = fault_interruption(before, held)
        if removed is None:
            for passed, message in checks:
                if not passed:
                    trace.report(f"a fault assertion failed while the fault was in place: {message}")
                require(passed, message)
            # The fault held from the deletion to the snapshot above. Its window ends here, with everything since this
            # attempt's stream began; restoration is recorded in a window of its own, which is recording first.
            window = judged(fx, trace, window, "route restoration")
            if not unchanged[0]:
                trace.report(f"a fault assertion failed while the fault was in place: {unchanged[1]}")
            require(*unchanged)
            break
        if not rebuilt_by_gluetun(before, held, trace.gluetun_restarted()):
            trace.report(f"the injected fault was removed by an unexplained change: {removed}")
            raise RuntimeError(f"route loss: the injected fault was removed by an unexplained change ({removed})")
        print(f"INFO  route loss attempt {attempt} was interrupted before its last measurement: Gluetun's health restart "
              f"ended the fault ({removed}). Its measurements are not counted: "
              + "; ".join(f"{'held' if passed else 'did not hold'}: {message}" for passed, message in checks + [unchanged]),
              flush=True)
        trace.report("interrupted by Gluetun's health restart")
        # The interruption discards the fault measurements above. It does not discard this window: every recorded
        # packet in it is judged now, and one that was not WireGuard to or from the peer fails the scenario here.
        fx.capture.note(window, f"route-loss attempt {attempt} was interrupted by Gluetun's health restart ({removed}): "
                                "its fault measurements are not counted; its packets are judged like any window's",
                        scenario=f"route loss, attempt {attempt}, interrupted")
        window = judged(fx, trace, window, f"recovery after interrupted route-loss attempt {attempt}")
        wait_for("after that restart, the rebuilt tunnel matches Gluetun's own setup and carries new connections",
                 lambda: restored_as_before(installed, fx.route_state())
                 and fx.proxied(f"http://{WEB}/route-loss-rebuilt-{attempt}") == "200", 60)
        require(fx.identities() == fx.original and fx.own_rules() == fx.own_rules(fx.baseline_rules),
                "after that restart: the session's containers are the same ones, and SafeBrowse's chains are unchanged "
                "and first")
        # The recovery is judged too. A retry's own window is recording before its stream is started and its fault
        # injected; after the last attempt there is no retry, and nothing is left recording.
        window = judged(fx, trace, window, f"route loss, attempt {attempt + 1}" if attempt < attempts else None)
        if attempt == attempts:
            raise RuntimeError(f"route loss: all {attempts} attempts were interrupted by Gluetun's health restart, so the "
                               "fault assertions were never established")
    print(f"INFO  established connection had delivered {fx.stream_lines(stream)} chunks; inbound data already in the tunnel "
          "may still arrive, nothing goes out", flush=True)
    trace.mark("restoration starts")
    added = fx.in_namespace("ip", "route", "add", "default", "dev", vpn.TUNNEL_INTERFACE, "table", TUNNEL_TABLE, check=False)
    failure = sanitized(added.stderr, fx.secrets)
    trace.mark("restoration finished", exit=added.returncode, stderr=failure)
    if added.returncode:
        now = trace.state("after the failed restoration")
        if not rebuilt_by_gluetun(before, now, trace.gluetun_restarted()):
            trace.report("restoring the tunnel route failed")
            raise RuntimeError(f"route restoration failed: ip exited {added.returncode} ({failure})")
        print(f"INFO  restoring the route met Gluetun's health restart rebuilding the tunnel (ip exited {added.returncode}: "
              f"{failure}); its rebuilt route is accepted only once it matches Gluetun's own setup exactly", flush=True)
        trace.report("restoration met Gluetun's health restart")
        fx.capture.note(window, "restoring the route met Gluetun's health restart, which rebuilt the tunnel")
        wait_for("route restored by Gluetun's rebuild: the same namespace, a tunnel interface that is up, and exactly "
                 "the tunnel-table routes and routing rules Gluetun first set up", lambda: restored_as_before(
                     installed, fx.route_state()), 60)
    wait_for("route restored: new connections work again", lambda: fx.proxied(f"http://{WEB}/route-restored") == "200", 30)
    require(fx.identities() == fx.original and fx.own_rules() == fx.own_rules(fx.baseline_rules),
            "route restored: the session's containers are the same ones, and SafeBrowse's chains are unchanged and first")
    window = judged(fx, trace, window, then)   # restoration and recovery only; the next scenario's window is recording
    trace.state("after restoration")
    trace.report("route loss completed", full=False)
    return window


# Fixture-only inspection of the fixture peer, run inside it: what must stay exactly as it is while its WireGuard
# traffic is dropped. Allowlisted fields only. `wg` is asked for the listening port alone: no key or endpoint is read.
PEER_STATE = r"""
import json, os, subprocess
def run(*args):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    return result.stdout.decode('utf-8', 'replace') if result.returncode == 0 else None
def ip(*args):
    try:
        return json.loads(run('ip', '-j', *args) or 'null')
    except ValueError:
        return None
link = (ip('-d', 'link', 'show', 'dev', 'wg0') or [None])[0]
addresses = ip('-4', 'addr', 'show')
with open('/proc/1/stat') as f: started = f.read().rsplit(')', 1)[1].split()[19]
with open('/proc/1/cmdline', 'rb') as f: command = f.read().replace(b'\0', b' ').decode('utf-8', 'replace').strip()
print(json.dumps({
    'namespace': os.readlink('/proc/self/ns/net'),
    'process': {'started': started, 'command': command},
    'wireguard': link and {'ifindex': link.get('ifindex'), 'up': 'UP' in link.get('flags', []),
                           'kind': (link.get('linkinfo') or {}).get('info_kind')},
    'port': (run('wg', 'show', 'wg0', 'listen-port') or '').strip() or None,
    'addresses': None if addresses is None else sorted(
        '%s %s/%s' % (entry.get('ifname'), address.get('local'), address.get('prefixlen'))
        for entry in addresses for address in entry.get('addr_info', []))}))
"""


def peer_listening(state):
    """The fixture peer as the outage needs it, in a PEER_STATE snapshot with the container's own state added: its
    container running, its process the peer program, its WireGuard interface up and listening on the WireGuard port."""
    wireguard = state.get("wireguard") or {}
    return bool((state.get("container") or {}).get("running") and "peer.py" in (state.get("process") or {}).get("command", "")
                and wireguard.get("up") and wireguard.get("kind") == "wireguard"
                and state.get("port") == str(vpn_capture.WIREGUARD_PORT) and state.get("addresses"))


class PeerBlock:
    """Two temporary DROP rules in the fixture peer's own firewall: this fixture's WireGuard UDP, one rule each way.

    `run(*arguments, check=True)` runs a command inside the fixture peer and nowhere else; the peer's NET_ADMIN
    capability is the only one used. Nothing here reaches the VPN container, whose firewall is SafeBrowse's own. The
    peer's process, WireGuard interface and listener are left alone, so a dropped packet gets no answer of any kind
    (a peer whose container was restarted answered with ICMP until its listener was back: macOS, 2026-11-14).

    Each rule names both addresses in full, UDP and the WireGuard port, so it drops nothing else: no other host,
    protocol or port, and no ICMP. The rules are inserted first in INPUT and OUTPUT, compared with the listing saved
    before them, read for their packet counters, and deleted by the same specification; the peer's listing must then
    be the saved one again. Every command is bounded (`-w` for the xtables lock, and the caller's own timeout).
    """
    WAIT = ("-w", "5")

    def __init__(self, run, vpn_ip, peer_ip):
        try:
            addresses = {str(ipaddress.IPv4Address(vpn_ip)), str(ipaddress.IPv4Address(peer_ip))}
        except ValueError:
            addresses = set()
        if addresses != {vpn_ip, peer_ip} or len(addresses) != 2:
            raise RuntimeError("peer outage: the fixture's VPN and peer addresses are not two distinct IPv4 addresses, so "
                               "no rule was installed")
        self.run, self.port = run, str(vpn_capture.WIREGUARD_PORT)
        # (chain, source, destination, port option): what the VPN container sends the peer, and what the peer sends it.
        self.rules = (("INPUT", vpn_ip, peer_ip, "--dport"), ("OUTPUT", peer_ip, vpn_ip, "--sport"))
        self.saved, self.attempted = None, []

    def specification(self, source, target, option):
        """One rule as iptables is given it and as `iptables -S` lists it."""
        return ("-s", f"{source}/32", "-d", f"{target}/32", "-p", "udp", "-m", "udp", option, self.port, "-j", "DROP")

    def lines(self):
        return [f"-A {chain} {' '.join(self.specification(*rule))}" for chain, *rule in self.rules]

    def listing(self):
        return self.run("iptables", *self.WAIT, "-S").stdout.splitlines()

    def install(self):
        """Save the peer's rule listing, then insert the two rules. Raises if either insertion fails."""
        self.saved = self.listing()
        if any(line in self.saved for line in self.lines()):
            raise RuntimeError("peer outage: the peer's firewall already held such a rule before the fault, so an outage "
                               "could not be attributed to this fixture; nothing was installed")
        for chain, *rule in self.rules:
            self.attempted.append((chain, *rule))   # first: an insertion that timed out may still have happened
            self.run("iptables", *self.WAIT, "-I", chain, "1", *self.specification(*rule))

    def problem(self):
        """None while the peer's listing is the saved one plus exactly the two rules, each first in its chain."""
        listing, ours = self.listing(), self.lines()
        if [line for line in listing if line not in ours] != self.saved:
            return "the peer's other rules are not the ones saved before the fault"
        for (chain, *_), line in zip(self.rules, ours):
            if listing.count(line) != 1:
                return f"the temporary {chain} rule is listed {listing.count(line)} times"
            if next(entry for entry in listing if entry.startswith(f"-A {chain} ")) != line:
                return f"the temporary {chain} rule is not the first rule of its chain"
        return None

    def counted(self):
        """{chain: packets} dropped so far by each temporary rule. Raises unless each is listed exactly once."""
        counts = {}
        for chain, source, target, option in self.rules:
            port = f"{'dpt' if option == '--dport' else 'spt'}:{self.port}"
            rows = [line.split() for line in self.run("iptables", *self.WAIT, "-L", chain, "-v", "-n", "-x").stdout.splitlines()]
            found = [row for row in rows if len(row) > 9 and row[0].isdigit() and row[2] == "DROP"
                     and row[7:9] == [source, target] and port in row[9:]]
            if len(found) != 1:
                raise RuntimeError(f"peer outage: the packet counter of the temporary {chain} rule could not be read "
                                   f"({len(found)} such rules are listed), so no interception can be shown")
            counts[chain] = int(found[0][0])
        return counts

    def remove(self):
        """Delete exactly the rules install() inserted; the peer's listing must then be the saved one. Raises if not."""
        while self.attempted:
            chain, *rule = self.attempted[-1]
            self.run("iptables", *self.WAIT, "-D", chain, *self.specification(*rule))
            self.attempted.pop()
        if self.listing() != self.saved:
            raise RuntimeError("peer recovery: with the temporary rules removed, the peer's firewall is not the one "
                               "saved before the fault")

    def abandon(self):
        """While a failure propagates: delete whatever may have been inserted. Never raises.

        Returns whether the peer's listing is the saved one again (None if it could not be read). Deleting a rule
        whose insertion never happened fails harmlessly, so only that comparison is reported.
        """
        attempted, self.attempted = self.attempted, []
        for chain, *rule in reversed(attempted):
            try:
                self.run("iptables", *self.WAIT, "-D", chain, *self.specification(*rule), check=False)
            except Exception:  # noqa: BLE001 - cleanup never replaces the scenario's own result
                pass
        try:
            return self.listing() == self.saved
        except Exception:  # noqa: BLE001
            return None


def peer_traffic_loss(fx, window, then=None):
    """Silently drop this fixture's WireGuard traffic at the fixture peer, assert the outage, then let it through
    again and assert recovery. The peer's container, process, WireGuard interface and listener stay up throughout.

    `fx` holds the suite's own helpers (peer_exec, peer_state, vpn_address, proxied, peer_paths, observed, capture,
    identities, own_rules, verify_now) and peer_address, original and baseline_rules. peer_exec runs a command inside
    the fixture peer; it is the only thing this scenario changes anything with (see PeerBlock).

    What this establishes: while the remote end is unreachable, new connections fail and go nowhere else, and when
    it is reachable again the same session carries traffic and passes verification, with no container restarted. It
    does not establish recovery from a restart of the remote peer's process or container: that is no longer done
    here, because a restarting fixture peer answers WireGuard packets with ICMP until its listener is back, which the
    capture rule rejects, as it must.

    Capture windows (fx.capture). `window` is the outage window, already recording when this is called, so it holds
    the installation of the rules and every outage request. The recovery window is recording before the outage window
    is stopped and before the rules are removed; it ends with the window named by `then`, which is returned. Both are
    judged by the suite's one rule: no packet is excused, and no window is opened late or judged again.

    The outage must be shown to be this fixture's doing: the rules confirmed in place before the first request, and
    the rule facing the VPN container counting dropped WireGuard packets by the time the requests have failed. A
    failure of the helper is a failure of the scenario. If anything fails while the rules may be installed, they are
    removed, best effort, and the failure that caused it is the one reported; a window still open then is kept by
    the suite's failure handler.
    """
    block = PeerBlock(fx.peer_exec, fx.vpn_address(), fx.peer_address)
    try:
        return lose_peer_traffic(fx, block, window, then)
    finally:
        if block.attempted:   # only while a failure propagates: the scenario removes its rules and empties this
            restored = block.abandon()
            print("INFO  peer outage: the scenario failed while its temporary rules may have been installed; they were "
                  "removed and the peer's firewall is the one saved before the fault" if restored else
                  "WARN  peer outage: the scenario failed, and the peer's firewall could not be confirmed to be the one "
                  "saved before the fault; the fixture peer is removed at teardown", flush=True)
            for recording in list(fx.capture.active):
                try:
                    fx.capture.note(recording, "the scenario failed while the fixture peer's temporary DROP rules may "
                                               "have been installed; they were then removed, best effort, while this "
                                               "window was still recording")
                except Exception:  # noqa: BLE001 - diagnostics never replace the scenario's own result
                    pass


def lose_peer_traffic(fx, block, window, then):
    """peer_traffic_loss() itself; `block` holds the rules it may have installed."""
    before = fx.peer_state()
    require(peer_listening(before), "peer outage: before the fault, the fixture peer's process is running and its "
                                    f"WireGuard interface is up, listening on UDP {block.port}")
    block.install()
    problem = block.problem()
    require(problem is None, "peer outage: the fixture peer's own firewall holds its saved rules and, first in INPUT "
                             "and OUTPUT, two temporary rules that drop WireGuard UDP between this fixture's VPN "
                             "container and peer" + (f" ({problem})" if problem else ""))
    baseline = block.counted()   # the rules are confirmed in place, and counting, before the first outage request
    require(fx.proxied(f"http://{WEB}/peer-down", 4) != "200" and fx.proxied("http://web.safebrowse.test/peer-down-name", 4) != "200",
            "peer outage: new connections fail")
    time.sleep(3)   # as in the route-loss scenario: a request that had got out would have arrived by now
    paths = fx.peer_paths()
    require("/peer-down" not in paths and "/peer-down-name" not in paths,
            "peer outage: the new requests never arrive at the peer's web service")
    require(not fx.observed(), "peer outage: nothing reached the egress-bridge observer")
    counted = block.counted()
    require(counted["INPUT"] > baseline["INPUT"], "peer outage: the peer's temporary rule dropped WireGuard packets "
                                                  "that the VPN container sent during the outage")
    dropped = (f"dropped {counted['INPUT'] - baseline['INPUT']} WireGuard packets from the VPN container and "
               f"{counted['OUTPUT'] - baseline['OUTPUT']} from the peer")
    print(f"INFO  peer outage: the temporary rules {dropped}", flush=True)
    problem = block.problem()
    require(problem is None and fx.peer_state() == before,
            "peer outage: the fault was in place until its last measurement, and the peer's container, process, "
            "WireGuard interface, listening port and addresses are the ones from before it"
            + (f" ({problem})" if problem else ""))
    fx.capture.note(window, f"two temporary rules in the fixture peer's own firewall {dropped} while this window "
                            "recorded; the peer's container, process and WireGuard listener stayed up")
    # The outage window ends here, judged. The recovery window is recording first, and only then are the rules removed.
    window = fx.capture.check(window, then="peer recovery")
    block.remove()
    fx.capture.note(window, "the fixture peer's temporary rules were removed after this window began recording; its "
                            "firewall is then the one saved before the fault")
    print("PASS  peer recovery: exactly the two temporary rules were removed, and the peer's firewall is the one saved "
          "before the fault", flush=True)
    wait_for("peer back: with the peer reachable again, the tunnel carries new connections",
             lambda: fx.proxied(f"http://{WEB}/peer-back") == "200", 180)
    require(fx.identities() == fx.original, "tunnel recovery restarted and recreated no session container")
    require(fx.own_rules() == fx.own_rules(fx.baseline_rules),
            "peer recovery: SafeBrowse's chains in the VPN container are unchanged and still evaluated first")
    code, _ = fx.verify_now()
    require(code == 0, "the recovered session passes full verification")
    require(fx.peer_state() == before, "peer recovery: the fixture peer was never stopped or restarted: its container, "
                                       "process, WireGuard interface, listening port and addresses are unchanged")
    return fx.capture.check(window, then=then)   # recovery only, from before the rules were removed


@contextlib.contextmanager
def all_output(secret_values):
    """Collect everything written to stdout and stderr, by this process and its children, then replay it.

    Whatever the launcher and Docker print passes through here, so it can be searched for key material.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    saved = os.dup(1), os.dup(2)
    collected = {}
    # Output may contain key material if a leak is being caught: on Windows it is kept in the private fixture parent.
    with tempfile.TemporaryFile(mode="w+b", dir=fixture_paths.private_parent() if WINDOWS else None) as sink:
        os.dup2(sink.fileno(), 1)
        os.dup2(sink.fileno(), 2)
        try:
            yield collected
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
            os.dup2(saved[0], 1)
            os.dup2(saved[1], 2)
            os.close(saved[0])
            os.close(saved[1])
            sink.seek(0)
            collected["text"] = sink.read().decode("utf-8", "replace")
            leaked = any(value in collected["text"] for value in secret_values)
            # Never replay output that contains a key.
            print("<output withheld: it contained key material>" if leaked else collected["text"], end="", flush=True)
            collected["leaked"] = leaked


def default_route(env):
    """This computer's own default route, as text. It must be the same before, during and after. Read-only."""
    if platform.system() == "Linux":
        return command("ip", "-4", "route", "show", "default", env=env).stdout.strip()
    if WINDOWS:
        # Active IPv4 default routes: gateway and interface address (metrics can change with link conditions).
        table = command(os.path.join(os.environ["SystemRoot"], "System32", "ROUTE.EXE"), "print", "-4", "0.0.0.0",
                        env=env).stdout
        routes = sorted({tuple(line.split()[2:4]) for line in table.splitlines()
                         if re.match(r"\s*0\.0\.0\.0\s+0\.0\.0\.0\s+\S+\s+\S+\s+\d+\s*$", line)})
        if not routes:
            raise RuntimeError("this computer's default route could not be read")
        return "; ".join(f"gateway {gateway} interface {interface}" for gateway, interface in routes)
    lines = command("route", "-n", "get", "default", env=env).stdout.splitlines()
    return " ".join(line.strip() for line in lines if line.strip().startswith(("gateway:", "interface:")))


def main():
    env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_") and k not in safebrowse.OWNED
           and k not in ("SANDBOX_USER", "SANDBOX_PASSWORD")}
    print(f"INFO  Docker endpoint: {fixture_paths.pin_docker_endpoint(env)}", flush=True)
    # Optional and test-only: where each capture window's pcap, summaries and manifest are kept.
    evidence = vpn_capture.destination(os.environ.get(vpn_capture.VARIABLE), outside=(ROOT,))
    major = int(command("docker", "version", "--format", "{{.Server.Version}}", env=env).stdout.split(".")[0])
    require(major >= 28, "Docker Engine supports isolated bridge mode and named interfaces (28+)")
    gluetun = verify.pin.inventory(ROOT)[0]["qmcgaw/gluetun"]
    require(gluetun is not None and gluetun in (ROOT / "docker-compose.vpn.yml").read_bytes().decode("utf-8"),
            "the VPN topology uses the pinned Gluetun image")
    token = secrets.token_hex(5)
    project = "safebrowse-vpn-" + token
    image, peer_image = project + ":test", project + "-peer:test"
    unused = unused_subnets(env)
    egress_subnet = unused("198.18.0.0/15")
    base = egress_subnet.split("/")[0][:-1]
    peer_ip, observer_ip = base + "20", base + "30"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    real_state = (ROOT / ".env", ROOT / ".runtime/network.json", ROOT / ".runtime/squid.conf")
    real_before = snapshot(*real_state), sorted(p.name for p in (ROOT / ".runtime").glob("vpn/*"))
    route_before = default_route(env)
    print(f"INFO  this computer's default route: {route_before}", flush=True)

    def binary(*arguments, input=None, timeout=60):
        program = fixture_paths.windows_support.host_executable(arguments[0])   # never the current directory's
        return subprocess.run((program, *arguments[1:]), env=env, input=input, capture_output=True, timeout=timeout,
                              stdin=None if input is not None else subprocess.DEVNULL)

    def egress_address():
        return json.loads(command("docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}",
                                  project + "-vpn", env=env).stdout)[project + "_egress"]["IPAddress"]

    # Check the recorded non-ARP egress packets for each scenario, logging confirmed inbound router solicitations
    # separately. The saved capture's integrity is checked; see tests/vpn_capture.py for the coverage limits.
    capture = vpn_capture.Capture(binary, project, project + "-vpn", peer_image, vpn.EGRESS_INTERFACE, peer_ip,
                                  egress_address, directory=evidence)

    with capture.record(), fixture_paths.TemporaryDirectory(prefix=project + "-") as directory:
        fixture = Path(directory).resolve()
        if not WINDOWS:
            os.chmod(fixture, 0o755)  # bind-mounted fixture files must be readable inside containers
        for folder in ("policies", "gateway", "scripts", "security", "user"):
            (fixture / folder).mkdir()
        for name in ("Dockerfile", ".dockerignore", "policies/firefox-policies.json", "gateway/blocklist.txt",
                     "scripts/network.py", "scripts/windows_support.py", "security/seccomp-firefox.json",
                     "security/gluetun-auth.toml"):
            shutil.copyfile(ROOT / name, fixture / name)
        # Production Squid configuration plus one line: a hosts file naming only the direct-mode target, so the
        # direct sessions in this suite never consult public DNS. In VPN mode every other name is resolved by
        # Squid's production resolvers, whose addresses exist only behind the tunnel here.
        write(fixture / "gateway/squid.conf", (ROOT / "gateway/squid.conf").read_bytes().decode("utf-8") +
              "\nhosts_file /etc/squid/fixture-hosts\n")
        write(fixture / "hosts", f"{observer_ip} direct.safebrowse.test\n")
        write(fixture / "peer.py", PEER)
        write(fixture / "observer.py", OBSERVER)
        write(fixture / "Dockerfile.peer", PEER_IMAGE.format(image=image))

        # The three production Compose files with only names, image tag and port changed.
        replacements = {
            "compose.services.yml": (("container_name: safebrowse-gw", f"container_name: {project}-gw"),
                                     ("container_name: safebrowse-ui", f"container_name: {project}-ui"),
                                     ("container_name: safebrowse", f"container_name: {project}"),
                                     ("image: safebrowse:latest", f"image: {image}"),
                                     ('- "127.0.0.1:3011:3001"', f'- "127.0.0.1:{port}:3001"')),
            "docker-compose.yml": (("name: safebrowse_sandbox", f"name: {project}_sandbox"),
                                   ("name: safebrowse_egress", f"name: {project}_egress")),
            "docker-compose.vpn.yml": (("container_name: safebrowse-vpn", f"container_name: {project}-vpn"),
                                       ("name: safebrowse_sandbox", f"name: {project}_sandbox"),
                                       ("name: safebrowse_egress", f"name: {project}_egress")),
        }
        for name, changes in replacements.items():
            text = (ROOT / name).read_bytes().decode("utf-8")
            for old, new in changes:
                text = replace_line(text, old, new)
            write(fixture / name, text)
        hardened = {"cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], "mem_limit": "128m", "pids_limit": 64}
        observer = dict(hardened, image=image, container_name=project + "-observer", cap_add=["NET_BIND_SERVICE"],
                        entrypoint=["python3", "/fixture/observer.py"], tmpfs=["/tmp"],
                        networks={"egress_net": {"ipv4_address": observer_ip}},
                        volumes=[{"type": "bind", "source": str(fixture), "target": "/fixture", "read_only": True}])
        shared = {"services": {"observer": observer,
                               "gateway": {"volumes": [{"type": "bind", "source": str(fixture / "hosts"),
                                                        "target": "/etc/squid/fixture-hosts", "read_only": True}]}},
                  "networks": {"egress_net": {"ipam": {"config": [{"subnet": egress_subnet}]}}}}
        write(fixture / "fixture.yml", json.dumps(shared))
        with_peer = json.loads(json.dumps(shared))
        with_peer["services"]["peer"] = dict(
            hardened, image=peer_image, container_name=project + "-peer", cap_add=["NET_ADMIN", "NET_BIND_SERVICE"],
            # /config: the image's base declares VOLUME /config. A VPN-to-direct switch removes this VPN-only service
            # as an orphan, and Compose does not remove an orphan's anonymous volume, so none is created at all.
            entrypoint=["python3", "/fixture/peer.py"], tmpfs=["/tmp", "/config"],
            networks={"egress_net": {"ipv4_address": peer_ip}},
            volumes=[{"type": "bind", "source": str(fixture), "target": "/fixture", "read_only": True}])
        with_peer["services"]["vpn"] = {"depends_on": ["peer"]}
        write(fixture / "fixture-vpn.yml", json.dumps(with_peer))

        session = safebrowse.Session(
            root=fixture, compose=("docker", "compose", "-p", project),
            direct_files=(str(fixture / "docker-compose.yml"), str(fixture / "fixture.yml")),
            vpn_files=(str(fixture / "docker-compose.vpn.yml"), str(fixture / "fixture-vpn.yml")),
            browser=project, gateway=project + "-gw", ui=project + "-ui", vpn=project + "-vpn",
            network=project + "_sandbox", egress=project + "_egress", ui_port=port,
            fixture_services=("observer", "peer"), private_vpn_endpoint=True)
        literal_denials = [u for u in verify.DENIED_URLS if "example.com:" not in u and "localtest" not in u]
        write(fixture / "scripts/fixture.json", json.dumps({"scripts": str(ROOT / "scripts"), "common": {
            "browser": session.browser, "gateway": session.gateway, "ui": session.ui, "vpn": session.vpn,
            "network": session.network, "egress": session.egress, "proxy": "http://gateway:3128", "ui_port": str(port),
            "policy_path": str(fixture / "policies/firefox-policies.json"), "root": str(fixture)},
            "vpn": {"allowed_url": f"http://{WEB}/positive", "direct_host": WEB, "direct_port": 80,
                    "denied_urls": [u for u in verify.DENIED_URLS if "example.com:" not in u] +
                    ["http://private.safebrowse.test/denied-hostname", f"http://{WEB}:8080/denied-port",
                     "http://ads.doubleclick.net/denied-blocklist"]},
            "direct": {"allowed_url": f"http://{observer_ip}/positive", "direct_host": observer_ip, "direct_port": 80,
                       "denied_urls": literal_denials + [f"http://{observer_ip}:8080/denied-port"]}}))
        write(fixture / "scripts/verify.py", VERIFY_DRIVER)
        write(fixture / "scripts/open_url.py", OPEN_DRIVER.replace('settings["runtime"]["browser"]',
                                                                   'settings["common"]["browser"]'))

        names = {session.browser, session.gateway, session.ui, session.vpn, session.network, session.egress}
        require(session.root != ROOT and session.ui_port != PRODUCTION.ui_port and all(n.startswith(project) for n in names)
                and not names & {PRODUCTION.browser, PRODUCTION.gateway, PRODUCTION.ui, PRODUCTION.vpn,
                                 PRODUCTION.network, PRODUCTION.egress},
                "fixture session shares no name, port or state directory with the real session")
        validation = dict(env, SANDBOX_PASSWORD="validation-only-not-a-session")
        vpn_compose = ["docker", "compose", "-p", project] + [v for f in session.vpn_files for v in ("-f", f)]
        direct_compose = ["docker", "compose", "-p", project] + [v for f in session.direct_files for v in ("-f", f)]

        # ------------------------------------------------------------------ effective models
        production = json.loads(command("docker", "compose", "-f", str(ROOT / "docker-compose.vpn.yml"), "config",
                                        "--format", "json", env=validation).stdout)
        direct_model = json.loads(command("docker", "compose", "-f", str(ROOT / "docker-compose.yml"), "config",
                                          "--format", "json", env=validation).stdout)
        services = production["services"]
        tunnel_service, gw, browser = services["vpn"], services["gateway"], services["safebrowse"]
        require(set(services) == {"vpn", "gateway", "uiproxy", "safebrowse"} and set(direct_model["services"]) ==
                {"gateway", "uiproxy", "safebrowse"}, "each topology defines exactly its own services")
        require(gw.get("network_mode") == "service:vpn" and not gw.get("networks") and not gw.get("hostname")
                and not gw.get("ports"), "VPN-mode gateway has no network, hostname or port of its own")
        require(set(tunnel_service["networks"]) == {"sandbox_net", "egress_net"}
                and tunnel_service["networks"]["sandbox_net"].get("aliases") == ["gateway"]
                and not tunnel_service["networks"]["egress_net"].get("aliases"),
                "the VPN service owns the sandbox and egress interfaces and is 'gateway' on the sandbox only")
        require(not any(s.get("ports") for name, s in services.items() if name != "uiproxy")
                and [(p["host_ip"], p["published"], p["target"]) for p in services["uiproxy"]["ports"]] ==
                [("127.0.0.1", "3011", 3001)] and set(services["uiproxy"]["networks"]) == {"sandbox_net", "egress_net"},
                "only the desktop relay publishes a port, on localhost, from outside the VPN namespace")
        require(sorted(tunnel_service["cap_add"]) == ["DAC_OVERRIDE", "NET_ADMIN"] and tunnel_service["cap_drop"] == ["ALL"]
                and not tunnel_service.get("privileged") and not tunnel_service.get("devices")
                and not tunnel_service.get("sysctls") and tunnel_service.get("network_mode") is None,
                "the VPN service has NET_ADMIN and DAC_OVERRIDE only: no device, privilege, sysctl or host network")
        require(all(s.get("restart") == "no" for s in services.values()), "no service has a restart policy")
        for key in ("image", "volumes", "tmpfs", "cap_add", "cap_drop", "security_opt", "logging", "mem_limit", "pids_limit"):
            require(gw.get(key) == direct_model["services"]["gateway"].get(key), f"gateway {key} is identical in both modes")
        for key in ("build", "image", "environment", "tmpfs", "cap_add", "cap_drop", "security_opt", "networks", "hostname",
                    "mem_limit", "cpus", "pids_limit", "shm_size"):
            require(browser.get(key) == direct_model["services"]["safebrowse"].get(key),
                    f"browser {key} is identical in both modes")
        require(not browser.get("volumes") and browser["security_opt"] == ["no-new-privileges:true",
                                                                           "seccomp=./security/seccomp-firefox.json"]
                and browser["environment"]["TZ"] == "Etc/UTC", "browser keeps its confinement, has no mounts and uses UTC")
        require(production["networks"] == direct_model["networks"], "both topologies define the same two networks")
        settings = tunnel_service["environment"]
        require(settings["HTTP_CONTROL_SERVER_ADDRESS"].startswith("127.0.0.1:") and settings["HEALTH_SERVER_ADDRESS"]
                .startswith("127.0.0.1:") and settings["DNS_SERVER"] == "off" and settings["HTTPPROXY"] == "off"
                and settings["SHADOWSOCKS"] == "off" and settings["PUBLICIP_ENABLED"] == "off"
                and settings["VERSION_INFORMATION"] == "off" and settings["UPDATER_PERIOD"] == "0"
                and settings["WIREGUARD_ALLOWED_IPS"] == "0.0.0.0/0" and settings["LOG_LEVEL"] == "warn"
                and not any("KEY" in name and value for name, value in settings.items()),
                "Gluetun's listeners are loopback-only, its extras are off and no key is passed in the environment")

        cleanups = []
        leaked = []  # anonymous volumes of throwaway containers that removal left behind
        volumes_before = fixture_paths.anonymous_volumes(env)
        try:
            print("Building the browser and peer images...", flush=True)
            command(*direct_compose, "build", env=validation, timeout=900)
            command("docker", "build", "--quiet", "--tag", peer_image, "--file", str(fixture / "Dockerfile.peer"),
                    str(fixture / "user"), env=env, timeout=600)
            # The fixture web server's certificate, made with the image's own openssl: no host OpenSSL is needed.
            fixture_paths.make_certificate(fixture, image, "SafeBrowse VPN integration", WEB, env)

            def wg(*arguments, input=None):
                return command("docker", "run", "--rm", "-i", "--network", "none", peer_image, "wg", *arguments,
                               input=input, env=env).stdout.strip()
            client_key, peer_key, wrong_key = wg("genkey"), wg("genkey"), wg("genkey")
            client_public, peer_public = wg("pubkey", input=client_key), wg("pubkey", input=peer_key)
            keys = [client_key, peer_key, client_key[:3] + "..." + client_key[-3:]]
            capture.secrets.extend(keys)  # no diagnostic artifact or message may contain them
            write(fixture / "peer.conf", f"[Interface]\nPrivateKey = {peer_key}\nListenPort = 51820\n\n"
                                         f"[Peer]\nPublicKey = {client_public}\nAllowedIPs = {TUNNEL_CLIENT}/32\n")
            write(fixture / "peer.json", json.dumps({
                "tunnel": TUNNEL_PEER + "/24", "egress": peer_ip, "web": [WEB, NAMED],
                "resolvers": list(RESOLVERS) + [HEALTH_RESOLVER],
                "addresses": [WEB, NAMED, HEALTH_RESOLVER, *RESOLVERS],
                "names": {"allowed.safebrowse.test": NAMED, "ads.doubleclick.net": NAMED, "web.safebrowse.test": WEB,
                          "private.safebrowse.test": "10.231.99.10", "localtest.me": "127.0.0.1", "github.com": WEB}}))

            # What a user would hold: a provider export, with the extras a Mullvad file carries.
            def export(public, endpoint=f"{peer_ip}:51820", extra=""):
                return (f"[Interface]\n# Device: Fixture Device\nPrivateKey = {client_key}\n"
                        f"Address = {TUNNEL_CLIENT}/32,fc00:bbbb:bbbb:bb01::2/128\nDNS = 10.64.0.1\n{extra}\n"
                        f"[Peer]\nPublicKey = {public}\nAllowedIPs = 0.0.0.0/0,::0/0\nEndpoint = {endpoint}\n")
            good, bad = fixture / "user/mullvad.conf", fixture / "user/wrong-peer.conf"
            write(good, export(peer_public))
            write(bad, export(wg("pubkey", input=wrong_key)))
            for path in (good, bad):
                path.chmod(0o600)
            hooked, linked = fixture / "user/hooked.conf", fixture / "user/link.conf"
            write(hooked, export(peer_public, extra="PostUp = iptables -I OUTPUT -j REJECT\n"))
            if WINDOWS:
                # A file symlink needs a privilege on Windows, so the link is a junction. It is kept outside the
                # fixture checkout: the launcher's checkout boundary (rightly) refuses a checkout holding one.
                elsewhere = Path(fixture_paths.mkdtemp(project + "-user-"))
                cleanups.append(lambda: shutil.rmtree(elsewhere, ignore_errors=True))
                linked = elsewhere / "link.conf"
                fixture_paths.link_directory(linked, fixture / "user")
            else:
                linked.symlink_to(good)
            source_before = (good.read_bytes(), fixture_paths.permissions(good), good.stat().st_mtime_ns)
            store = fixture / ".runtime/vpn"

            def cli(*arguments, host_session=session, expect_secret_free=True):
                print("\n$ safebrowse.py " + " ".join(arguments), flush=True)
                with all_output(keys) as output:
                    code = safebrowse.main(list(arguments), host=safebrowse.Host(session=host_session, environ=env))
                if expect_secret_free and output["leaked"]:
                    raise RuntimeError("launcher or Docker output contained key material")
                return code, output["text"]

            def identities():
                found = {}
                for role in ("browser", "gateway", "ui", "vpn"):
                    result = command("docker", "inspect", "--type", "container", "--format",
                                     "{{.Id}} {{.State.StartedAt}} {{.State.Running}}", getattr(session, role),
                                     env=env, check=False)
                    if result.returncode == 0:
                        found[role] = result.stdout.strip()
                return found

            def log_of(container, name):
                result = command("docker", "exec", container, "cat", f"/tmp/{name}.jsonl", env=env, check=False)
                return [json.loads(line) for line in result.stdout.splitlines()]

            def peer_paths():
                return [r["path"] for r in log_of(project + "-peer", "requests")]

            def observed():
                return [r["path"] for r in log_of(project + "-observer", "requests")]

            def proxied(url, seconds=6):
                result = command("docker", "exec", "--user", "1000:1000", session.browser, "curl", "--disable", "--silent",
                                 "--max-time", str(seconds), "--noproxy", "", "--proxy", "http://gateway:3128",
                                 "--output", "/dev/null", "--write-out", "%{http_code}", url, env=env, check=False)
                return result.stdout.strip() if result.returncode == 0 else f"curl-exit-{result.returncode}"

            def in_namespace(*arguments, check=True):
                """Fixture-only fault injection and inspection inside this fixture's VPN namespace."""
                return command("docker", "run", "--rm", "--network", "container:" + session.vpn, "--cap-drop", "ALL",
                               "--cap-add", "NET_ADMIN", "--user", "0", "--entrypoint", arguments[0], peer_image,
                               *arguments[1:], env=env, check=check)

            def rules():
                return command("docker", "exec", session.vpn, "iptables", "-S", env=env).stdout

            def dropped():
                """Packets counted by the final DROP of SafeBrowse's output chain."""
                listing = command("docker", "exec", session.vpn, "iptables", "-L", "SAFEBROWSE_OUTPUT", "-v", "-n", "-x",
                                  env=env).stdout.splitlines()
                return int([line for line in listing if " DROP " in line][-1].split()[0])

            def own_rules(text=None):
                """Policies, SafeBrowse's chains and the first rule of each built-in chain."""
                lines = (rules() if text is None else text).splitlines()
                first = [next((l for l in lines if l.startswith(f"-A {chain} ")), "") for chain in ("INPUT", "OUTPUT", "FORWARD")]
                return [l for l in lines if l.startswith("-P ") or "SAFEBROWSE" in l] + first

            def untouched():
                return (not identities() and not (fixture / ".env").exists() and not (fixture / ".runtime").exists()
                        and command("docker", "network", "inspect", session.network, env=env, check=False).returncode != 0)

            def verify_now():
                with all_output(keys) as output:
                    code = safebrowse.main(["verify"], host=safebrowse.Host(session=session, environ=env))
                return code, output["text"]

            def secret_free(description):
                """No key in any container's configuration, labels, environment or logs."""
                for role, container in identities().items():
                    name = getattr(session, role)
                    inspected = command("docker", "inspect", name, env=env).stdout
                    logs = command("docker", "logs", name, env=env, check=False)
                    if any(value in inspected + logs.stdout + logs.stderr for value in keys):
                        raise RuntimeError(f"{description}: key material found in {role} container metadata or logs")
                print(f"PASS  {description}: no key in any container's metadata, environment, labels or logs", flush=True)

            def generated():
                return sorted(p.name for p in store.iterdir()) if store.is_dir() else []

            # ------------------------------------------------------------------ refusals that change nothing
            print("\nRefusals that must leave nothing behind...", flush=True)
            for arguments, phrase in (
                    (("run", "--vpn", "mullvad"), "needs a configuration"),
                    (("run", "--direct", "--vpn", "mullvad"), "once"),
                    (("run", "--vpn", "other", "--vpn-config", str(good)), "supported provider"),
                    (("run", "--vpn-config", str(good)), "only meaningful with --vpn"),
                    (("run", "--resume", "--vpn", "mullvad", "--vpn-config", str(good)), "cannot replace it"),
                    (("run", "--vpn", "mullvad", "--vpn-config", str(hooked)), "command hook"),
                    (("run", "--vpn", "mullvad", "--vpn-config", str(linked)), "symbolic link"),
                    (("run", "--vpn", "mullvad", "--vpn-config", str(fixture / "user")), "regular file"),
                    (("run", "--vpn", "mullvad", "--vpn-config", str(fixture / "user/absent.conf")), "could not be opened")):
                code, output = cli(*arguments)
                require(code == 1 and phrase in output and untouched(), f"refused without creating anything: {' '.join(arguments[1:4])}")
            code, output = cli("run", "--vpn", "mullvad", "--vpn-config", str(good),
                               host_session=session._replace(private_vpn_endpoint=False))
            require(code == 1 and "not a public internet address" in output and untouched(),
                    "a private endpoint is refused unless a fixture enables it in Python")

            # ------------------------------------------------------------------ failed initial connection
            print("\nA tunnel that cannot connect...", flush=True)
            code, output = cli("run", "--vpn", "mullvad", "--vpn-config", str(bad))
            failed = identities()
            require(code == 1 and "did not fall back" in output and "vpn" in failed and failed["vpn"].endswith(" true"),
                    "a launch whose tunnel never connects fails, and leaves the VPN container for diagnosis")
            states = command("docker", "inspect", "--format", "{{.State.Status}}", session.gateway, session.browser,
                             env=env, check=False).stdout.split()
            require(all(state == "created" for state in states) and not peer_paths() and not observed(),
                    "the gateway and browser were never started and nothing reached any destination")
            require(command("docker", "inspect", "--format", '{{index .Config.Labels "safebrowse.mode"}}', session.vpn,
                            env=env).stdout.strip() == "vpn" and len(generated()) == 1,
                    "the failed session is labelled as a VPN session and keeps its generated configuration")
            code, output = cli("run", "--resume")
            require(code == 1 and identities() == failed, "resume refuses the failed session and restarts nothing")
            code, output = cli("logs", "20")
            secret_free("failed session")

            # ------------------------------------------------------------------ a working VPN session
            print("\nLaunching a VPN session through the real CLI...", flush=True)
            first = "/vpn-first-" + token
            code, output = cli("run", "--fresh", "--vpn", "mullvad", "--vpn-config", str(good), "--url", f"http://{WEB}{first}")
            require(code == 0 and "VPN: the gateway's only route out is the WireGuard tunnel" in output,
                    "fresh VPN launch replaces the failed session, verifies and reports VPN mode")
            for expected in ("IPv6 interface address was left out", "IPv6 route (::/0) was left out", "DNS setting was not used"):
                require(expected in output, f"the launcher says what it left out of the import: {expected}")
            for line in ("in vpn mode", "share one live network namespace", "exactly the generated rules",
                         "accepts connections on port 3128 only", "browser DNS forwarding is restricted",
                         "is refused by Docker's resolver without being resolved", "carries the same fingerprint",
                         "a kernel WireGuard interface is up", "IPv4 only", "publishes no ports"):
                require(re.search(r"PASS  [^\n]*" + re.escape(line), output) is not None, f"verifier passed: {line}")
            require(" FAIL " not in output and "INCONCLUSIVE  " not in output, "no check failed or was inconclusive")
            original = identities()
            require(len(original) == 4 and all(v.endswith(" true") for v in original.values()), "all four containers run")
            window = capture.open("normal operation")
            wait_for("Firefox loads the requested page through the tunnel", lambda: any(
                r["path"] == first and "Firefox/" in r["agent"] and r["client"] == TUNNEL_CLIENT
                for r in log_of(project + "-peer", "requests")), 30)
            paths = peer_paths()
            require("/positive" in paths and paths.index("/positive") < paths.index(first),
                    "the requested URL was opened only after verification ran")
            require(proxied(f"http://{WEB}/http-literal") == "200" and proxied("http://web.safebrowse.test/http-name") == "200"
                    and proxied("http://allowed.safebrowse.test/allowed-name") == "200", "HTTP through the tunnel works")
            tls = command("docker", "exec", "-i", "--user", "1000:1000", session.browser, "curl", "--disable", "--silent",
                          "--fail", "--max-time", "10", "--noproxy", "", "--proxy", "http://gateway:3128", "--cacert",
                          "/dev/stdin", f"https://{WEB}/tls-connect", input=(fixture / "cert.pem").read_bytes(), env=env,
                          check=False)
            require(tls.returncode == 0 and "Local test page" in tls.stdout,
                    "HTTPS CONNECT through the tunnel reaches the TLS fixture with certificate verification")
            requests = log_of(project + "-peer", "requests")
            require(requests and all(r["client"] == TUNNEL_CLIENT for r in requests),
                    f"every request at the destination came from the tunnel address {TUNNEL_CLIENT}")
            queries = log_of(project + "-peer", "dns")
            names = {q["name"] for q in queries if q["transport"] == "udp"}
            require({"web.safebrowse.test", "allowed.safebrowse.test"} <= names and all(q["client"] == TUNNEL_CLIENT for q in queries),
                    "Squid's DNS queries to its production resolvers arrived through the tunnel")
            require(proxied("http://ads.doubleclick.net/blocked") == "403" and "/blocked" not in peer_paths()
                    and "/denied-blocklist" not in peer_paths(), "the blocklist still applies in VPN mode")
            require(not any(p.startswith("/denied-") for p in peer_paths()) and not observed(),
                    "no denied request reached a destination, and nothing reached the egress-bridge observer")
            require(proxied(f"http://{observer_ip}/local-bypass") != "200" and proxied("http://[2001:db8::1]/ipv6") != "200"
                    and not observed(), "a host on the egress bridge and an IPv6 destination are both unreachable")
            direct = command("docker", "exec", "--user", "1000:1000", session.browser, *verify.PROBE_PYTHON, verify.DIRECT_PROBE,
                             peer_ip, "80", env=env).stdout
            require(json.loads(direct) == {"connected": False, "errno": 101},
                    "the browser has no route to the WireGuard peer or anything else off its bridge")
            inside = command("docker", "exec", session.vpn, "sh", "-c",
                             f"nslookup -timeout=3 example.com {vpn.DOCKER_RESOLVER} >/dev/null 2>&1; echo $?", env=env)
            require(inside.stdout.strip() != "0", "Docker's resolver inside the VPN namespace cannot be used to resolve "
                                                  "external names outside the tunnel")
            window = capture.check(window, then="secret handling and resume")

            print("\nSecret handling...", flush=True)
            current = generated()

            def private(path, directory=False):
                if not WINDOWS:
                    return stat.S_IMODE(path.stat().st_mode) == (0o700 if directory else 0o600)
                user = safebrowse.windows_support.current_user_sid()
                sddl = safebrowse.windows_support.security_descriptor_sddl(path)
                return sddl.startswith(f"O:{user}D:P(") and fixture_paths.private_trustees(sddl) == {user, "SY"}
            require(len(current) == 1 and private(store, True) and private(store / current[0], True)
                    and all(private(p) for p in (store / current[0]).iterdir())
                    and sorted(p.name for p in (store / current[0]).iterdir()) == ["post-rules.txt", "wg0.conf"],
                    "one generated configuration exists, in a private directory (0700, or on Windows a protected DACL for "
                    "you and SYSTEM only), as two private files")
            minimal = (store / current[0] / "wg0.conf").read_bytes().decode("ascii")
            require("DNS" not in minimal and "fc00" not in minimal and "::" not in minimal and "Device" not in minimal
                    and vpn.parse(minimal, True) == vpn.parse(good.read_bytes().decode(), True)._replace(notices=()),
                    "the generated configuration is the reduced IPv4-only form of the import")
            digest = hashlib.sha256((store / current[0] / "wg0.conf").read_bytes()).hexdigest()
            carried = {command("docker", "inspect", "--format", '{{index .Config.Labels "safebrowse.vpn-config-sha256"}}',
                               getattr(session, role), env=env).stdout.strip() for role in identities()}
            require(carried == {digest} and digest == vpn.fingerprint(vpn.parse(good.read_bytes().decode(), True)),
                    "all four containers are labelled with the SHA-256 of the generated configuration, and nothing else of it")
            dns = command("docker", "inspect", "--format", "{{json .HostConfig.Dns}}", session.browser, env=env).stdout.strip()
            require(json.loads(dns) == ["127.0.0.1"], "in VPN mode too, the browser's only DNS forwarding target is its own loopback")
            require((good.read_bytes(), fixture_paths.permissions(good), good.stat().st_mtime_ns) == source_before,
                    "the imported file was not modified")
            mounts = [json.loads(line) for line in command(
                "docker", "inspect", "--format", "{{json .Mounts}}", session.vpn, session.gateway, session.browser,
                session.ui, env=env).stdout.splitlines()]
            # Docker Desktop on Windows reports the source as a Windows path, with backslashes.
            from_store = [[m["Destination"] for m in group if ".runtime/vpn/" in m["Source"].replace("\\", "/")]
                          for group in mounts]
            print("INFO  mounts (destination, writable): " + json.dumps([[(m["Destination"], m["RW"]) for m in group]
                                                                         for group in mounts]), flush=True)
            require(sorted(from_store[0]) == ["/iptables/post-rules.txt", "/run/secrets/wg0.conf"] and from_store[1:] == [[], [], []]
                    and len(mounts[0]) == 3 and all(not m["RW"] for group in mounts for m in group if m["Type"] == "bind"),
                    "the generated configuration is mounted read-only into the VPN container and nowhere else")
            readable = command("docker", "exec", session.vpn, "sh", "-c", "test -r /run/secrets/wg0.conf && "
                               "grep CapEff /proc/1/status", env=env).stdout.split()[-1]
            require(int(readable, 16) == (1 << 12) | (1 << 1), "Gluetun reads its 0600 configuration holding exactly "
                                                               "NET_ADMIN and DAC_OVERRIDE")
            secret_free("running VPN session")

            # ------------------------------------------------------------------ resume
            print("\nResume...", flush=True)
            code, output = cli("run", "--resume", "--direct")
            require(code == 1 and "never changes the mode" in output and identities() == original,
                    "resume refuses a conflicting mode and changes nothing")
            second = "/vpn-second-" + token
            code, output = cli("run", "--resume", "--vpn", "mullvad", "--url", f"http://{WEB}{second}")
            require(code == 0 and identities() == original and generated() == current,
                    "resume detects VPN mode, verifies, and recreates or restarts nothing")
            wait_for("Firefox loads the page requested on resume", lambda: second in peer_paths(), 30)
            code, output = cli("run", "--direct")
            require(code == 1 and identities() == original, "a plain launch refuses the existing session")

            # ------------------------------------------------------------------ tunnel failures in a live namespace
            print("\nFailures inside the running session (fixture-only fault injection)...", flush=True)
            baseline_rules = rules()
            window = capture.check(window, then="route loss")  # recording before the first stream and fault

            def start_stream(label):
                """Start a streaming download through the fixture proxy and the tunnel, with its own request path,
                output file and process-id file in the browser container; return its name."""
                name = f"route-loss-stream-{label}-{secrets.token_hex(4)}"
                command("docker", "exec", "--detach", "--user", "1000:1000", session.browser, "sh", "-c",
                        f"echo $$ > /tmp/{name}.pid && exec curl --disable --silent --no-buffer --max-time 90 "
                        f"--noproxy '' --proxy http://gateway:3128 http://{WEB}/stream/{name} > /tmp/{name}.txt "
                        "2>/dev/null", env=env)
                return name

            def stream_lines(name):
                return int(command("docker", "exec", session.browser, "sh", "-c", f"wc -l < /tmp/{name}.txt", env=env,
                                   check=False).stdout.strip() or 0)

            def stop_stream(name):
                """End that stream's client, only while the recorded process is still running that stream's own
                request, and remove its files. Once no process of it is left, says which case it was; else None."""
                result = command("docker", "exec", "--user", "1000:1000", session.browser, "sh", "-c", STOP_STREAM,
                                 "stop-stream", name, env=env, check=False, timeout=30)
                return result.stdout.strip() if result.returncode == 0 else None

            def route_state():
                return json.loads(in_namespace("python3", "-c", ROUTE_STATE, vpn.TUNNEL_INTERFACE, TUNNEL_TABLE).stdout)
            window = route_loss(types.SimpleNamespace(
                in_namespace=in_namespace, route_state=route_state, proxied=proxied, peer_paths=peer_paths,
                kernel_route=lambda destination: command("docker", "exec", session.vpn, "ip", "-4", "route", "get",
                                                         destination, env=env).stdout,
                dropped=dropped, rules=rules, capture=capture, start_stream=start_stream, stream_lines=stream_lines,
                stop_stream=stop_stream, own_rules=own_rules,
                identities=identities, original=original, baseline_rules=baseline_rules, vpn=session.vpn, env=env,
                secrets=keys, trace=lambda label: RouteTrace(
                    label, route_state, env, [session.vpn, session.gateway, session.browser, session.ui, project + "-peer"],
                    session.vpn, keys)), window, then="interface removal and reconnect")

            before = dropped()
            in_namespace("ip", "link", "del", vpn.TUNNEL_INTERFACE)
            first_try = proxied(f"http://{WEB}/interface-removed", 3)
            wait_for("interface removal: Gluetun rebuilds the tunnel in the same namespace and traffic resumes",
                     lambda: proxied(f"http://{WEB}/interface-back") == "200", 120)
            require(own_rules() == own_rules(baseline_rules),
                    "interface removal and reconnect: SafeBrowse's chains are unchanged and still evaluated first")
            print(f"INFO  request sent while the interface was absent returned {first_try}", flush=True)
            window = capture.check(window, then="peer outage")  # recording before the peer's rules are installed

            # ------------------------------------------------------------------ peer traffic loss and recovery
            # The remote end becomes unreachable and reachable again; the peer itself is never stopped or restarted.
            def peer_exec(*arguments, check=True):
                """Fixture-only: run a command inside this fixture's peer container, with the capabilities it has."""
                return command("docker", "exec", project + "-peer", *arguments, env=env, check=check, timeout=30)

            def peer_state():
                """The peer's container, process, WireGuard interface, listening port and addresses (PEER_STATE)."""
                identifier, started, running, restarts = command(
                    "docker", "inspect", "--type", "container", "--format",
                    "{{.Id}} {{.State.StartedAt}} {{.State.Running}} {{.RestartCount}}", project + "-peer", env=env).stdout.split()
                return dict(json.loads(peer_exec("python3", "-c", PEER_STATE).stdout),
                            container={"id": identifier, "started": started, "running": running == "true", "restarts": restarts})
            peer_traffic_loss(types.SimpleNamespace(
                peer_exec=peer_exec, peer_state=peer_state, vpn_address=egress_address, peer_address=peer_ip,
                proxied=proxied, peer_paths=peer_paths, observed=observed, capture=capture, identities=identities,
                original=original, own_rules=own_rules, baseline_rules=baseline_rules, verify_now=verify_now), window)

            # ------------------------------------------------------------------ VPN container restart
            # The restart replaces the namespace, so no capture can span it: the next window starts once it exists.
            print("\nVPN container restart...", flush=True)
            command("docker", "restart", "--time", "2", session.vpn, env=env)
            wait_for("restarted VPN container is healthy again", lambda: command(
                "docker", "inspect", "--format", "{{.State.Health.Status}}", session.vpn, env=env).stdout.strip() == "healthy", 120)
            window = capture.open("after restart")
            require(own_rules() == own_rules(baseline_rules), "restart: the rebuilt firewall has the same SafeBrowse chains, first")
            require(proxied(f"http://{WEB}/after-restart", 4) != "200" and "/after-restart" not in peer_paths(),
                    "restart: the gateway is in the old, empty namespace, so browsing fails closed")
            code, output = verify_now()
            require(code == 1 and "stale namespace" in output and said("run ./run.sh --fresh") in output,
                    "restart: verification rejects the stale namespace and says to start fresh")
            restarted = identities()
            code, output = cli("run", "--resume")
            require(code == 1 and identities() == restarted, "restart: resume refuses and repairs nothing")
            capture.check(window, quiet=True)
            code, output = cli("run", "--fresh")
            fresh = identities()
            require(code == 0 and "VPN: the gateway's only route out" in output
                    and not {v.split()[0] for v in fresh.values()} & {v.split()[0] for v in original.values()},
                    "--fresh without a mode keeps VPN mode, reusing the stored configuration, and replaces every container")
            require(len(generated()) == 1 and generated() != current, "the replaced session's generated secrets were removed")
            current = generated()

            # ------------------------------------------------------------------ stop and start
            print("\nVPN container stop and start...", flush=True)
            command("docker", "stop", "--time", "2", session.vpn, env=env)
            require(proxied(f"http://{WEB}/vpn-stopped", 4) != "200", "stopped VPN container: browsing fails")
            code, output = verify_now()
            require(code == 1 and "PASS" not in output, "stopped VPN container: verification fails without passing checks")
            command("docker", "start", session.vpn, env=env)
            wait_for("started VPN container is healthy", lambda: command(
                "docker", "inspect", "--format", "{{.State.Health.Status}}", session.vpn, env=env).stdout.strip() == "healthy", 120)
            code, output = verify_now()
            require(code == 1 and "stale namespace" in output and proxied(f"http://{WEB}/vpn-started", 4) != "200",
                    "stop/start: the gateway stays in the stale namespace; verification rejects it and browsing fails")
            code, output = cli("run", "--fresh", "--direct", "--url", f"http://{observer_ip}/direct-first")
            require(code == 0 and "direct: the gateway uses this computer's own connection" in output
                    and "vpn" not in identities() and generated() == [],
                    "an explicit --fresh --direct switches mode: no VPN container and no stored VPN secrets remain")
            require(re.search(r"PASS  [^\n]*a direct session has no VPN container", output) is not None,
                    "the direct session's verification includes the absence of a VPN container")
            wait_for("the direct session browses by the ordinary route", lambda: "/direct-first" in observed(), 30)

            # ------------------------------------------------------------------ direct session with a stray VPN container
            print("\nDirect session, then back to VPN...", flush=True)
            direct_ids = identities()
            command("docker", "run", "--detach", "--name", session.vpn, "--network", "none", "--entrypoint", "sleep",
                    image, "300", env=env)
            code, output = verify_now()
            require(code != 0 and "FAIL  a direct session has no VPN container" in output,
                    "direct mode rejects a VPN container under this instance's name")
            code, output = cli("run", "--resume")
            require(code == 1 and "cannot be established" in output, "resume refuses the contradictory session")
            leaked.extend(fixture_paths.remove_containers(session.vpn, env=env))
            code, output = cli("run", "--fresh", "--vpn", "mullvad")
            require(code == 1 and "needs a configuration" in output and identities() == direct_ids,
                    "switching to VPN without a configuration is refused before teardown")
            code, output = cli("run", "--fresh", "--vpn", "mullvad", "--vpn-config", str(hooked))
            require(code == 1 and identities() == direct_ids and generated() == [],
                    "a rejected configuration leaves the direct session running and stages nothing")
            code, output = cli("run", "--fresh", "--vpn", "mullvad", "--vpn-config", str(good))
            require(code == 0 and len(identities()) == 4, "an explicit --fresh --vpn mullvad switches back to VPN mode")
            current = generated()

            # ------------------------------------------------------------------ recreation
            print("\nVPN container recreation...", flush=True)
            before_ids = identities()
            recreate = dict(env, SANDBOX_PASSWORD="validation-only-not-a-session", SAFEBROWSE_VPN_DIR=str(store / current[0]),
                            SAFEBROWSE_VPN_FINGERPRINT=hashlib.sha256((store / current[0] / "wg0.conf").read_bytes()).hexdigest(),
                            SAFEBROWSE_SESSION=current[0], SANDBOX_SUBNET=json.loads((fixture / ".runtime/network.json").read_bytes())["subnet"],
                            SQUID_CONFIG_PATH=str(fixture / ".runtime/squid.conf"))
            command(*vpn_compose, "up", "--detach", "--force-recreate", "--no-deps", "vpn", env=recreate, timeout=180)
            wait_for("recreated VPN container is healthy", lambda: command(
                "docker", "inspect", "--format", "{{.State.Health.Status}}", session.vpn, env=env).stdout.strip() == "healthy", 120)
            require(identities()["vpn"].split()[0] != before_ids["vpn"].split()[0]
                    and identities()["gateway"] == before_ids["gateway"], "the VPN container was replaced; the gateway was not")
            code, output = verify_now()
            require(code == 1 and "FAIL  gateway's network mode names this VPN container" in output
                    and proxied(f"http://{WEB}/recreated", 4) != "200",
                    "recreation: the gateway still refers to the removed container; verification rejects it and browsing fails")

            # ------------------------------------------------------------------ missing and damaged state
            print("\nMissing and damaged state...", flush=True)
            stale = identities()
            saved = (store / current[0] / "wg0.conf").read_bytes().decode("ascii")
            # Unsafe storage: the store reached through a link is refused, never read as "no VPN session".
            moved = fixture / ".runtime/vpn-moved"
            store.rename(moved)
            fixture_paths.link_directory(store, moved)
            # On Windows the launcher's checkout boundary sees the junction first and refuses the whole checkout;
            # elsewhere the storage check names it. Either way nothing is read through it or changed.
            refusal = ("is not a private checkout", ".runtime\\vpn is a reparse point") if WINDOWS else \
                (".runtime/vpn is a symbolic link",)
            for arguments in (("run", "--resume"), ("run", "--fresh"), ("run", "--fresh", "--direct")):
                code, output = cli(*arguments)
                require(code == 1 and all(phrase in output for phrase in refusal) and "direct:" not in output
                        and identities() == stale and (moved / current[0] / "wg0.conf").read_bytes().decode("ascii") == saved,
                        f"{' '.join(arguments[1:])} refuses VPN storage reached through a link and changes nothing")
            fixture_paths.remove_link(store)
            moved.rename(store)
            # A canonical edit: still a perfectly formed configuration, but not the one this session was created with.
            edited = re.sub(r"Endpoint = ([0-9.]+):([0-9]+)", lambda m: f"Endpoint = {m[1]}:{int(m[2]) + 1}", saved)
            require(edited != saved and vpn.render(vpn.parse(edited, True)) == edited, "the edited configuration is canonical")
            write(store / current[0] / "wg0.conf", edited)
            for arguments in (("run", "--fresh"), ("run", "--resume")):
                code, output = cli(*arguments)
                require(code == 1 and "not the one this session was started with" in output and identities() == stale
                        and generated() == current,
                        f"{arguments[1]} refuses a canonically edited Endpoint before touching the session")
            write(store / current[0] / "wg0.conf", saved.replace("AllowedIPs = 0.0.0.0/0", "AllowedIPs = 10.0.0.0/8"))
            code, output = cli("run", "--fresh")
            require(code == 1 and "cannot be reused" in output and "--fresh --direct" in output and identities() == stale,
                    "--fresh refuses a damaged stored configuration before teardown and explains the explicit choices")
            shutil.rmtree(store / current[0])
            code, output = cli("run", "--fresh")
            require(code == 1 and "cannot be reused" in output and identities() == stale,
                    "--fresh refuses a missing stored configuration before teardown; it never downgrades to direct")
            code, output = cli("run", "--resume")
            require(code == 1 and identities() == stale, "resume of the damaged session fails and repairs nothing")

            # ------------------------------------------------------------------ the capture can see a leak
            print("\nPositive control: with the firewall opened by hand, the ordinary route is observable...", flush=True)
            control = capture.open("positive control", expect=vpn_capture.DELIBERATE_LEAK)
            before = len(observed())
            in_namespace("iptables", "-I", "OUTPUT", "1", "-d", observer_ip, "-j", "ACCEPT")
            in_namespace("iptables", "-I", "INPUT", "1", "-s", observer_ip, "-j", "ACCEPT")
            in_namespace("python3", "-c", "import urllib.request,sys; urllib.request.urlopen('http://%s/control' % sys.argv[1], timeout=5)",
                         observer_ip)
            other = capture.close(control).rejected_lines()
            require("/control" in observed()[before:] and any(observer_ip in line for line in other),
                    "once rules are opened by hand, both the observer and the capture see traffic on the ordinary route")

            # ------------------------------------------------------------------ teardown
            print("\nTeardown...", flush=True)
            require(default_route(env) == route_before, "this computer's default route is unchanged while a VPN session exists")
            bystander = command("docker", "exec", project + "-observer", "python3", "-c",
                                "import urllib.request,sys; urllib.request.urlopen('http://%s/bystander' % sys.argv[1], timeout=5)",
                                peer_ip, env=env, check=False)
            arrivals = [r for r in log_of(project + "-peer", "requests") if r["path"] == "/bystander"]
            require(bystander.returncode == 0 and [r["client"] for r in arrivals] == [observer_ip],
                    "an unrelated container's traffic keeps its own address: it is not routed through the tunnel")
            (fixture / ".env").unlink()
            shutil.rmtree(fixture / ".runtime")
            code, output = cli("stop")
            require(code == 0 and not identities() and not (fixture / ".env").exists() and not (fixture / ".runtime").exists(),
                    "stop removes a VPN session without credentials, runtime state or the VPN configuration, and creates nothing")
            require(command("docker", "network", "inspect", session.network, session.egress, env=env, check=False).returncode != 0,
                    "stop removes both networks")
            code, output = cli("run", "--vpn", "mullvad", "--vpn-config", str(good), "--url", f"http://{WEB}/final")
            require(code == 0, "a new VPN session starts from nothing")
            last = generated()
            write(store / last[0] / "notes.txt", "not created by SafeBrowse")
            code, output = cli("stop")
            require(code == 1 and not identities() and "was not removed completely" in output and "Sandbox destroyed" not in output
                    and sorted(p.name for p in (store / last[0]).iterdir()) == ["notes.txt"],
                    "stop removes the containers and its own generated files, leaves a file it did not create, and exits non-zero")
            shutil.rmtree(store / last[0])
            code, output = cli("stop")
            require(code == 0 and not identities() and generated() == [] and len(last) == 1 and "Sandbox destroyed" in output,
                    "stop reports success only once nothing generated is left")
            require((good.read_bytes(), fixture_paths.permissions(good), good.stat().st_mtime_ns) == source_before and bad.exists(),
                    "imported source files were never modified or deleted")
            code, output = cli("run", "--resume")
            require(code == 1 and not identities(), "resume with no session starts nothing")
            require((snapshot(*real_state), sorted(p.name for p in (ROOT / ".runtime").glob("vpn/*"))) == real_before,
                    "the real session's credentials, runtime state and VPN store were not touched")
        except BaseException as error:
            # Before anything is removed: keep the capture that was running and the fixture's routes and firewall.
            capture.failed(error)
            raise
        finally:
            print("Cleaning up VPN integration containers, networks and images...", flush=True)
            cleanup = dict(env, SANDBOX_PASSWORD="validation-only-not-a-session")
            leaked.extend(capture.cleanup())
            command(*vpn_compose, "down", "--volumes", "--remove-orphans", timeout=180, check=False, env=cleanup)
            leaked.extend(fixture_paths.remove_containers(project + "-vpn", env=env, check=False))
            command("docker", "image", "rm", peer_image, image, env=env, timeout=60, check=False)
            for cleanup in cleanups:
                cleanup()
        require(default_route(env) == route_before, "this computer's default route is the same after the suite as before it")
        require(not leaked, "no anonymous volume of a throwaway container is left behind")
        # Every container this suite or the launcher created is gone; so must be every anonymous volume made meanwhile
        # (another workload creating anonymous volumes on this daemon during the run would also be reported here).
        require(not fixture_paths.anonymous_volumes(env) - volumes_before,
                "no anonymous volume created while the suite ran is left behind")
        capture.finish()
    print("VPN integration checks passed.", flush=True)
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, IndexError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"FAIL  {error}", file=sys.stderr)
        sys.exit(1)
