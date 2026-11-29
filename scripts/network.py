#!/usr/bin/env python3
"""Choose and persist an unused Docker subnet for the isolated bridge.

Both generated files are written to a temporary file in .runtime, closed, then
renamed over the old one, so a reader never sees a partial file and a failure
leaves the previous file as it was. On POSIX .runtime is 0755, network.json 0600
and squid.conf 0644. On Windows .runtime is created (or accepted) as a private
directory by windows_support, network.json is written with the private
descriptor and squid.conf inherits .runtime's ACL; both are read back only
through windows_support's checked reads, never with chmod.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))
import windows_support  # noqa: E402  (harmless to import on other platforms)

WINDOWS = sys.platform == "win32"
RUNTIME = ROOT / ".runtime"
STATE = RUNTIME / "network.json"
SQUID = RUNTIME / "squid.conf"
SOURCE = ROOT / "gateway/squid.conf"
DEFAULT_ACL = re.compile(r"(?m)^acl sandbox src 172\.28\.0\.0/24(?=\s|$)")
POOLS = (ipaddress.ip_network("172.31.0.0/16"),
         ipaddress.ip_network("10.231.0.0/16"),
         ipaddress.ip_network("172.16.0.0/12"))


def docker(*args):
    """Docker's output decoded as UTF-8, whatever the console code page is.

    Docker is started from windows_support.host_executable's path, never from the current directory.
    """
    return subprocess.run([windows_support.host_executable("docker"), *args], check=True, capture_output=True,
                          stdin=subprocess.DEVNULL).stdout.decode("utf-8")


def docker_subnets():
    ids = docker("network", "ls", "--quiet").split()
    if not ids:
        return []
    networks = json.loads(docker("network", "inspect", *ids))
    return [ipaddress.ip_network(config["Subnet"], strict=False)
            for network in networks for config in (network.get("IPAM", {}).get("Config") or [])
            if config.get("Subnet")]


def choose(used, skipped=()):
    excluded = [network for network in (*used, *skipped) if network.version == 4]
    seen = set()
    for pool in POOLS:
        for candidate in pool.subnets(new_prefix=24):
            if candidate in seen:
                continue
            seen.add(candidate)
            if not any(candidate.overlaps(other) for other in excluded):
                return candidate
    raise RuntimeError("no unused private /24 is available for the sandbox")


def atomic_write(path, contents, mode):
    """Replace `path` with exactly these UTF-8 bytes (LF stays LF) through a closed temporary file."""
    data = contents.encode("utf-8")
    if WINDOWS:
        # Private (0600) files get the private descriptor at creation; the others inherit .runtime's ACL.
        windows_support.atomic_write_file(path, data, private=not mode & 0o077)
        return
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=RUNTIME, prefix=".network-", delete=False) as file:
            temporary = Path(file.name)
            file.write(data)
            file.flush()
            os.fchmod(file.fileno(), mode)
        os.replace(temporary, path)  # only after the temporary file is closed
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def read_exact(path):
    """UTF-8 text with its line endings untouched, so a carriage return cannot be hidden."""
    if WINDOWS and Path(path).parent == RUNTIME:
        # Read only after the file, .runtime and every directory above it pass windows_support's checks.
        return windows_support.read_private_file(path, max_size=1 << 20).decode("utf-8")
    with open(path, encoding="utf-8", newline="") as file:
        return file.read()


def prepare_runtime():
    """Create .runtime, or accept the existing one, without following a link."""
    if WINDOWS:
        # Private to this user at creation; an existing directory must already be acceptably private.
        windows_support.ensure_private_directory(RUNTIME)
        return
    if RUNTIME.is_symlink() or (RUNTIME.exists() and not RUNTIME.is_dir()):
        raise RuntimeError(".runtime must be a directory, not a symlink")
    RUNTIME.mkdir(mode=0o755, exist_ok=True)


def squid_config(subnet):
    source = read_exact(SOURCE)
    if "\r" in source:
        raise RuntimeError("gateway/squid.conf contains carriage returns; convert it to LF line endings")
    if len(DEFAULT_ACL.findall(source)) != 1:
        raise RuntimeError("expected exactly one sandbox source ACL in gateway/squid.conf")
    return DEFAULT_ACL.sub(f"acl sandbox src {subnet}", source)


def select(skipped=()):
    subnet = choose(docker_subnets(), skipped)
    prepare_runtime()
    atomic_write(SQUID, squid_config(subnet), 0o644)
    atomic_write(STATE, json.dumps({"subnet": str(subnet)}) + "\n", 0o600)
    return subnet


def current():
    # On Windows read_exact refuses links, junctions and unsafe descriptors itself.
    if not WINDOWS and (RUNTIME.is_symlink() or STATE.is_symlink() or SQUID.is_symlink()):
        raise RuntimeError("runtime network files must not be symlinks")
    data = json.loads(read_exact(STATE))
    if set(data) != {"subnet"}:
        raise ValueError("invalid runtime network state")
    subnet = ipaddress.ip_network(data["subnet"], strict=True)
    if subnet.version != 4 or subnet.prefixlen != 24 or not any(subnet.subnet_of(pool) for pool in POOLS):
        raise ValueError("invalid runtime sandbox subnet")
    if read_exact(SQUID) != squid_config(subnet):
        raise ValueError("runtime Squid configuration does not match the selected subnet")
    return subnet


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("select", "current"))
    parser.add_argument("--skip", action="append", default=[], metavar="CIDR")
    args = parser.parse_args()
    if args.action == "current" and args.skip:
        parser.error("--skip applies only to select")
    try:
        skipped = [ipaddress.ip_network(value, strict=True) for value in args.skip]
        print(select(skipped) if args.action == "select" else current())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"network setup: {error}\n")


if __name__ == "__main__":
    main()
