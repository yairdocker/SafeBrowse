#!/usr/bin/env python3
"""Disposable Docker Desktop host/transport checks from native Windows Python.

This is not a SafeBrowse launcher and does not start the application stack.
It runs only the checkout's digest-pinned alpine/socat helper image, with
unique names and an ownership label, to show that on this host:

  * a 127.0.0.1-only published port is reachable from native Windows Python,
    and the actual bindings (Docker's and the Windows listener) match;
  * Windows paths containing spaces or non-ASCII characters bind-mount
    read-only and are read byte-for-byte (LF preserved);
  * an ordinary generated file is readable by an unprivileged Linux UID;
  * a file created by windows_support.create_private_file is readable through
    Docker Desktop where a container needs it (and what Linux sees of it);
  * argv passes unchanged from Windows Python through docker.exe;
  * exact bytes (LF, UTF-8, no CR) sent as bytes through docker stdin arrive
    unchanged. Text-mode stdin is run only as a positive control showing that
    the byte comparison detects CR insertion; it is not an accepted transport.

Before any daemon is queried, the Docker endpoint is established with the
launcher's own rules (tests/fixture_paths.pin_docker_endpoint): it must be
Docker Desktop's local named pipe, and DOCKER_HOST and DOCKER_CONTEXT, when
set, must agree with it. Only `docker context show` and `docker context
inspect` run before that decision. The endpoint is then pinned as DOCKER_HOST
in the one environment every later docker call here is given, so a context
switched afterwards cannot redirect the run. docker, netstat and tasklist are
started from windows_support.host_executable's absolute paths, never from the
current directory.

Private files need a directory whose whole chain only trusted principals can
replace (windows_support enforces this). The fixture uses %TEMP% if that holds,
otherwise %ProgramData%, or SAFEBROWSE_TEST_TRUSTED_ROOT if set; if none
qualifies, the private-file mount is reported NOT VERIFIED.

It does not prove anything about the hardened SafeBrowse containers, seccomp,
networks, Squid, Firefox, VPN mode or session lifecycle. Only containers
whose recorded ID carries this run's label are removed; nothing is pruned.
"""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]
import fixture_paths  # noqa: E402
import windows_support  # noqa: E402

# The environment every Docker command of this run is started with: None until pin_endpoint() has
# established Docker Desktop's local named pipe and pinned it there.
ENVIRONMENT = None

LABEL = "org.safebrowse.windows-smoke"
ARGV = ['https://example.com/?q="quoted"&a=1&b=$HOME&c=`id`&d=$(whoami)', "two words", "", "trailing\\",
        "C:\\dir with space\\", 'a"b', "it's", "%PATH%", "^caret", "a&b|c<d>e", "\u00fcn\u00efc\u00f8d\u00e9 \u65e5\u672c"]
HARDENING = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--read-only",
             "--pids-limit", "32", "--memory", "64m"]


class Report:
    def __init__(self):
        self.failed = False

    def check(self, condition, message, detail=""):
        self.failed |= not condition
        print(f"{'PASS' if condition else 'FAIL'}  {message}" + (f" ({detail})" if detail else ""), flush=True)

    def info(self, message):
        print(f"INFO  {message}", flush=True)

    def not_verified(self, message):
        print(f"NOT VERIFIED  {message}", flush=True)


def pin_endpoint(environ=None):
    """Establish and pin the local Docker endpoint; returns its description. Raises before any daemon is queried.

    fixture_paths.pin_docker_endpoint applies scripts/windows_check.py's rules, asking Docker only which
    context is selected and what that context's endpoint is. A remote endpoint, or selectors that do not
    agree, raise RuntimeError and leave ENVIRONMENT unset, so no later Docker command can be started.
    """
    global ENVIRONMENT
    ENVIRONMENT = None
    environment = dict(os.environ if environ is None else environ)
    summary = fixture_paths.pin_docker_endpoint(environment)
    ENVIRONMENT = environment
    return summary


def start(command, **options):
    """The one place a Docker command is started: the resolved docker.exe, in the pinned environment."""
    if ENVIRONMENT is None:
        raise RuntimeError("the Docker endpoint has not been established; no Docker command was run")
    return subprocess.run([windows_support.host_executable("docker"), *command], env=dict(ENVIRONMENT), **options)


def docker(*args, timeout=60, check=True, input=None):
    result = start(args, capture_output=True, timeout=timeout, input=input,
                   stdin=None if input is not None else subprocess.DEVNULL)
    if check and result.returncode:
        # Docker output here contains no credentials; still keep it short.
        message = result.stderr.decode("utf-8", "replace").strip()[:300]
        raise RuntimeError(f"docker {args[0]} failed (exit {result.returncode}): {message}")
    return result


def pinned_helper_image():
    """The digest the checkout pins for alpine/socat, from the reviewed image inventory (scripts/pin.py).

    The shared Compose layout defines the image once, in compose.services.yml, and
    both topologies extend it; the inventory also checks that no file names it twice.
    """
    import pin
    pinned, unlisted = pin.inventory(ROOT)
    reference = pinned.get("alpine/socat")
    if unlisted or not reference or not re.fullmatch(r"alpine/socat@sha256:[0-9a-f]{64}", reference):
        raise RuntimeError("expected exactly one digest-pinned alpine/socat image in the shared Compose files")
    recorded = (ROOT / "PINS.txt").read_bytes().decode("utf-8").splitlines()
    if reference not in recorded:
        raise RuntimeError("the alpine/socat pin is not recorded in PINS.txt")
    return reference


class Fixture:
    def __init__(self, token, image):
        self.token, self.image, self.containers = token, image, []

    def create(self, name, *args):
        result = docker("create", "--name", f"safebrowse-winsmoke-{self.token}-{name}",
                        "--label", f"{LABEL}={self.token}", *args)
        container = result.stdout.decode().strip()
        if not re.fullmatch(r"[0-9a-f]{64}", container):
            raise RuntimeError("docker create did not return a container ID")
        self.containers.append(container)
        return container

    def cleanup(self, report):
        for container in self.containers:
            labels = docker("inspect", "--format", "{{json .Config.Labels}}", container, check=False)
            owned = labels.returncode == 0 and json.loads(labels.stdout or b"{}").get(LABEL) == self.token
            if owned:
                docker("rm", "--force", "--volumes", container, check=False)
            elif labels.returncode == 0:
                report.check(False, f"container {container[:12]} lost this run's label; it was left untouched")
        left = docker("ps", "--all", "--quiet", "--filter", f"label={LABEL}={self.token}", check=False)
        report.check(left.returncode == 0 and not left.stdout.strip(),
                     f"all {len(self.containers)} fixture containers removed (checked by label)")


def mount(source, target):
    # The --mount CSV syntax is used; fixture paths contain spaces but no commas or quotes.
    if "," in str(source) or '"' in str(source):
        raise RuntimeError("fixture path is not representable in --mount syntax")
    return ["--mount", f"type=bind,source={source},target={target},readonly"]


PROBE = r'''for f in /fixture/*; do
  printf '%s ' "$f"; stat -c '%a:%u:%g:%s' "$f" | tr '\n' ' '
  if sum=$(sha256sum "$f" 2>/dev/null); then echo "${sum%% *}"; else echo unreadable; fi
done'''


def probe(fixture, name, user, mounts):
    container = fixture.create(name, "--network", "none", "--user", user, *HARDENING, "--entrypoint", "/bin/sh",
                               *mounts, fixture.image, "-c", PROBE)
    result = docker("start", "--attach", container, timeout=60, check=False)
    rows = {}
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        fields = line.split()
        if len(fields) != 3:
            continue
        path, mode, digest = fields
        rows[path] = {"mode": mode, "sha256": None if digest == "unreadable" else digest}
    return result.returncode, rows


def fetch(port, deadline):
    data = b""
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
                chunks = []
                while chunk := connection.recv(65536):
                    chunks.append(chunk)
                data = b"".join(chunks)
            if data:
                return data
        except OSError:
            pass
        time.sleep(1)
    return data


def host_listeners(port):
    """Local addresses and owning process names listening on port, from netstat (not localized columns)."""
    result = subprocess.run([windows_support.host_executable("netstat"), "-a", "-n", "-o", "-p", "TCP"],
                            capture_output=True, timeout=30)
    listeners = []
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        fields = line.split()
        if len(fields) == 5 and fields[0] == "TCP" and fields[1].rsplit(":", 1)[-1] == str(port) \
                and fields[2] in ("0.0.0.0:0", "[::]:0"):
            name = subprocess.run([windows_support.host_executable("tasklist"), "/fi", f"PID eq {fields[4]}",
                                   "/fo", "csv", "/nh"], capture_output=True,
                                  timeout=30).stdout.decode("utf-8", "replace")
            listeners.append((fields[1], name.split(",")[0].strip('"\r\n ') or "?"))
    return listeners


def trusted_root():
    """First candidate directory whose chain only trusted principals can replace, else None."""
    configured = os.environ.get("SAFEBROWSE_TEST_TRUSTED_ROOT")
    for candidate in [configured] if configured else [tempfile.gettempdir(), os.environ.get("ProgramData")]:
        try:
            if candidate and os.path.isdir(candidate) and not windows_support.chain_exposures(candidate):
                return candidate
        except OSError:
            continue
    return None


def stdin_round_trip(fixture, name, payload, text):
    """Bytes a container receives on stdin, recovered exactly from its hex dump."""
    container = fixture.create(name, "--interactive", "--network", "none", "--user", "65534:65534", *HARDENING,
                               "--entrypoint", "/bin/sh", fixture.image, "-c", "od -An -tx1 -v")
    command = ["start", "--attach", "--interactive", container]
    if text:
        # Diagnostic only: subprocess text mode translates "\n" to os.linesep on Windows.
        result = start(command, input=payload.decode("utf-8"), text=True, encoding="utf-8",
                       capture_output=True, timeout=60)
        dump = result.stdout
    else:
        result = start(command, input=payload, capture_output=True, timeout=60)
        dump = result.stdout.decode("ascii")
    if result.returncode:
        raise RuntimeError(f"stdin probe failed (exit {result.returncode})")
    return bytes.fromhex("".join(dump.split()))


def other_host_addresses():
    addresses = set()
    for family, *_, sockaddr in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
        address = ipaddress.ip_address(sockaddr[0])
        if not address.is_loopback and not address.is_link_local:
            addresses.add(str(address))
    return sorted(addresses)


def main():
    report = Report()
    if sys.platform != "win32":
        print("windows_smoke.py runs on native Windows Python only.", file=sys.stderr)
        return 1
    report.check(sys.version_info >= (3, 12) and sys.platform == "win32",
                 "native Windows Python", f"{sys.executable}, {sys.version.split()[0]}")
    # Before the first daemon query, image lookup, pull, creation or removal. A refusal ends the run here.
    report.info(f"Docker endpoint: {pin_endpoint()}; pinned for every Docker command of this run")
    server_os = docker("version", "--format", "{{.Server.Os}} {{.Server.Version}}").stdout.decode().split()
    if server_os[:1] != ["linux"]:
        report.check(False, "Docker Desktop is in Linux-container mode", " ".join(server_os))
        return 1
    report.check(True, "Docker Desktop is in Linux-container mode", f"Engine {server_os[1]}")

    image = pinned_helper_image()
    pulled = docker("image", "inspect", image, check=False).returncode != 0
    if pulled:
        report.info(f"pulling pinned helper image {image} for this fixture only")
        docker("pull", "--quiet", image, timeout=600)
    digests = json.loads(docker("image", "inspect", "--format", "{{json .RepoDigests}}", image).stdout)
    report.check(image in digests, "helper image matches the checkout's reviewed digest", image)

    token = secrets.token_hex(6)
    fixture = Fixture(token, image)
    base = Path(tempfile.mkdtemp(prefix=f"SafeBrowse smoke \u00f1 \u65e5\u672c {token} "))
    root = trusted_root()
    private_base = Path(root, f"safebrowse-smoke-{token} \u00f1") if root else None
    try:
        payload = f"safebrowse smoke {token}\nsecond line\n".encode()
        plain_dir = base / "plain dir with spaces"
        unicode_dir = base / "non-ascii \u00f1 \u65e5\u672c"
        plain_dir.mkdir()
        unicode_dir.mkdir()
        plain, unicode_file = plain_dir / "generated squid.conf", unicode_dir / "generated.conf"
        windows_support.atomic_write_file(plain, payload, private=False)
        windows_support.atomic_write_file(unicode_file, payload, private=False)
        report.info(f"ordinary fixture directory {base}")
        report.info(f"ordinary file DACL {windows_support.security_descriptor_sddl(plain)}")
        expected = {"/fixture/plain": hashlib.sha256(payload).hexdigest(),
                    "/fixture/unicode": hashlib.sha256(payload).hexdigest()}
        mounts = mount(plain, "/fixture/plain") + mount(unicode_file, "/fixture/unicode")
        if private_base:
            windows_support.ensure_private_directory(private_base)
            private = private_base / "synthetic vpn.conf"
            private_payload = f"[Interface]\nPrivateKey = synthetic-not-a-key-{token}\n".encode()
            windows_support.create_private_file(private, private_payload)
            report.info(f"private fixture directory {private_base} (trusted chain)")
            report.info(f"private file DACL {windows_support.security_descriptor_sddl(private)}")
            expected["/fixture/private"] = hashlib.sha256(private_payload).hexdigest()
            mounts += mount(private, "/fixture/private")
        else:
            report.not_verified("no candidate directory has a trusted chain, so no private file was mounted")

        server = fixture.create("server", "--user", "65534:65534", *HARDENING, "-p", "127.0.0.1::8080",
                                *mount(plain, "/fixture/served.txt"), image,
                                "-T5", "TCP-LISTEN:8080,reuseaddr,fork", "OPEN:/fixture/served.txt,rdonly")
        docker("start", server)
        details = json.loads(docker("inspect", server).stdout)[0]
        host_config = details["HostConfig"]
        report.check(not host_config.get("Privileged") and host_config.get("NetworkMode") != "host"
                     and host_config.get("CapDrop") == ["ALL"] and host_config.get("ReadonlyRootfs"),
                     "server is unprivileged, not host-networked, drops all capabilities, read-only rootfs")
        report.check(host_config.get("PortBindings") == {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": ""}]},
                     "requested binding is 127.0.0.1 with a Docker-assigned port")
        deadline = time.monotonic() + 30
        bindings = []
        while time.monotonic() < deadline and not bindings:
            state = json.loads(docker("inspect", server).stdout)[0]
            bindings = (state["NetworkSettings"].get("Ports") or {}).get("8080/tcp") or []
            time.sleep(0 if bindings else 1)
        report.check(len(bindings) == 1 and bindings[0]["HostIp"] == "127.0.0.1",
                     "Docker reports exactly one actual binding, on 127.0.0.1", json.dumps(bindings))
        port = int(bindings[0]["HostPort"]) if bindings else 0
        listeners = host_listeners(port) if port else []
        report.check(bool(listeners) and all(address == f"127.0.0.1:{port}" for address, _ in listeners),
                     "Windows TCP listeners for the port are loopback-only",
                     ", ".join(f"{a} by {n}" for a, n in listeners) or "none found")
        received = fetch(port, time.monotonic() + 30) if port else b""
        report.check(received == payload,
                     "native Windows Python reads the served file via 127.0.0.1 (path with spaces, LF intact)",
                     f"{len(received)} bytes")
        others = other_host_addresses()
        if others and port:
            reachable = []
            for address in others:
                try:
                    with socket.create_connection((address, port), timeout=3):
                        reachable.append(address)
                except OSError:
                    pass
            report.check(not reachable, "the port is not reachable on non-loopback host addresses",
                         ", ".join(others) + (f"; reachable: {reachable}" if reachable else ""))
        else:
            report.not_verified("no non-loopback IPv4 host address to test external reachability")

        for user in ("65534:65534", "0:0"):
            code, rows = probe(fixture, f"probe-{user.split(':')[0]}", user, mounts)
            report.info(f"UID {user} sees: " + "; ".join(f"{p} mode:uid:gid:size={r['mode']}" for p, r in rows.items()))
            for path, digest in expected.items():
                actual = (rows.get(path) or {}).get("sha256")
                # The ordinary fixture lives below a non-ASCII directory, so every path covers it.
                label = {"/fixture/plain": "ordinary file in a path with spaces",
                         "/fixture/unicode": "ordinary file in a non-ASCII path",
                         "/fixture/private": "windows_support private file"}[path]
                if path == "/fixture/private" and user != "0:0":
                    report.info(f"{label} {'is' if actual == digest else 'is not'} readable by UID {user}")
                else:
                    report.check(code == 0 and actual == digest, f"{label} is read exactly by UID {user}")

        argv_probe = fixture.create("argv", "--network", "none", "--user", "65534:65534", *HARDENING,
                                    "--entrypoint", "/bin/sh", image, "-c", 'printf "%s\\0" "$@"', "sh", *ARGV)
        echoed = docker("start", "--attach", argv_probe).stdout.decode("utf-8").split("\0")[:-1]
        report.check(echoed == ARGV, "argv passes unchanged from Windows Python through docker.exe", f"{len(ARGV)} arguments")

        content = ("[Interface]\nPrivateKey = synthetic-not-a-key\nName = ünïcødé 日本\n"
                   "Final = no trailing newline").encode("utf-8")
        received = stdin_round_trip(fixture, "stdin-bytes", content, text=False)
        cr = b"\r"
        report.check(received == content and len(received) == len(content) and cr not in received,
                     "exact LF/UTF-8 bytes sent as bytes through docker stdin arrive unchanged",
                     f"sent {len(content)} bytes, received {len(received)}, CR bytes {received.count(cr)}")
        control = stdin_round_trip(fixture, "stdin-text", content, text=True)
        if control == content:
            report.not_verified("text-mode positive control inserted no CR, so CR detection was not exercised")
        else:
            report.check(control == content.replace(b"\n", b"\r\n"),
                         "positive control: the comparison detects CR insertion by text-mode stdin "
                         "(text mode is not an exact transport)",
                         f"{len(control)} bytes, {control.count(cr)} CR inserted")
    finally:
        print("Cleaning up fixture containers and files...", flush=True)
        fixture.cleanup(report)
        for directory in filter(None, (base, private_base)):
            shutil.rmtree(directory, ignore_errors=True)
            report.check(not directory.exists(), f"fixture directory removed: {directory}")
        if pulled:
            removed = docker("image", "rm", image, check=False).returncode == 0
            report.check(removed, "helper image pulled by this run was removed")
    print("Windows Docker Desktop smoke checks " + ("FAILED." if report.failed else "passed.") +
          " This is not validation of the SafeBrowse application stack.", flush=True)
    return 1 if report.failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"FAIL  {error}", file=sys.stderr)
        sys.exit(1)
