#!/usr/bin/env python3
"""Read-only Windows host readiness diagnostics for SafeBrowse.

Nothing is installed, enabled, started or reconfigured. Every external command
is bounded. Only selected fields are reported: no Docker configuration dumps,
credentials, TLS material or complete context metadata.

Each result separates what was observed from what is inferred from those
observations. Exit 0: no requirement failed. Exit 1: a requirement failed.

The Docker endpoint must be a named pipe on this computer, exactly
npipe:////./pipe/<name>; other server names are refused without being
resolved. Docker is asked which context is selected and only that context's
Docker endpoint is read; DOCKER_HOST and DOCKER_CONTEXT, when set, must agree
with it (and with each other), and the selection must be identical before and
after the daemon queries. No daemon is queried through a refused endpoint.
The PowerShell requirement passes only if some candidate reports 7.3 or newer;
rejected candidates are reported individually.

The checkout requirement includes its integrity boundary: no principal other
than the current user, SYSTEM, Administrators or TrustedInstaller may be able
to delete, rename, re-permission or take ownership of any directory from the
volume root to the checkout, or modify anything inside it. Rights are read
from the security descriptors (inherited ACEs included) and, where Windows
Authz can evaluate a principal, corroborated with its effective rights. If
rights cannot be established, the checkout fails rather than passing. Files
under .env and .runtime are assessed by their descriptors only; their
contents are never opened.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import tempfile
from typing import NamedTuple, Optional

# Lexical, so a junction or symlink in the checkout path is reported rather than followed.
ROOT = Path(os.path.abspath(__file__)).parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import windows_support  # noqa: E402  (harmless to import on other platforms)
TIMEOUT = 20
MIN_BUILD_WINDOWS_11 = 22000


class Result(NamedTuple):
    area: str
    name: str
    status: str  # PASS, FAIL, WARN or INFO
    observed: str
    inferred: Optional[str] = None
    action: Optional[str] = None


class Output(NamedTuple):
    code: Optional[int]
    stdout: str
    stderr: str


def on_path(name):
    """The file a bare program name stands for, or None.

    windows_support.host_executable's rule: <name>.exe in an absolute directory on PATH. The current
    directory and relative PATH entries are never searched, as CreateProcess and shutil.which would.
    """
    try:
        return windows_support.host_executable(name)
    except windows_support.ExecutableNotFoundError:
        return None


def bounded(*args, timeout=TIMEOUT, env=None):
    """Run a command without a shell or stdin; None if the executable is missing.

    A program named without a directory is started from the absolute path on_path() finds for it.
    """
    try:
        program = windows_support.host_executable(args[0])
        result = subprocess.run((program, *args[1:]), capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout,
                                env=env)
    except (FileNotFoundError, PermissionError, OSError):
        return None
    except subprocess.TimeoutExpired:
        return Output(None, "", f"timed out after {timeout}s")
    return Output(result.returncode, result.stdout.decode("utf-8", "replace"),
                  result.stderr.decode("utf-8", "replace"))


def first_line(text, limit=160):
    line = text.strip().splitlines()[0] if text.strip() else ""
    return line[:limit]


def version_tuple(text):
    match = re.match(r"v?(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    return tuple(int(part or 0) for part in match.groups()) if match else None


def app_execution_alias(path):
    """Read an App Execution Alias (IO_REPARSE_TAG_APPEXECLINK) without running it."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel32.CreateFileW
    create.restype = wintypes.HANDLE
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                       wintypes.DWORD, wintypes.HANDLE)
    control = kernel32.DeviceIoControl
    control.restype = wintypes.BOOL
    control.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p)
    close = kernel32.CloseHandle
    close.restype, close.argtypes = wintypes.BOOL, (wintypes.HANDLE,)
    # FILE_READ_ATTRIBUTES, share all, OPEN_EXISTING, OPEN_REPARSE_POINT | BACKUP_SEMANTICS.
    handle = create(str(path), 0x80, 0x7, None, 3, 0x00200000 | 0x02000000, None)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        return None
    try:
        buffer, size = ctypes.create_string_buffer(16 * 1024), wintypes.DWORD()
        if not control(handle, 0x000900A8, None, 0, buffer, len(buffer), ctypes.byref(size), None):
            return None  # not a reparse point
        tag, length = struct.unpack_from("<IH", buffer.raw)
        if tag != 0x8000001B:
            return {"tag": f"0x{tag:08x}"}
        # REPARSE_DATA_BUFFER header (8 bytes), version (4 bytes), then NUL-separated UTF-16 strings.
        strings = buffer.raw[12:8 + length].decode("utf-16-le", "replace").split("\0")
        return {"tag": "APPEXECLINK", "package": strings[0] if strings else "",
                "target": strings[2] if len(strings) > 2 else ""}
    finally:
        close(handle)


def describe_command(name):
    path = on_path(name)
    if not path:
        return f"{name}: not on PATH"
    alias = app_execution_alias(path)
    if not alias:
        return f"{name}: {path}"
    if alias.get("tag") != "APPEXECLINK":
        return f"{name}: {path} (reparse point {alias['tag']}; not executed)"
    target = Path(alias["target"]).name
    note = "Microsoft Store installer stub" if "AppInstallerPythonRedirector" in target else f"alias for {alias['package']}"
    return f"{name}: {path} (App Execution Alias -> {target}; {note}; not executed)"


def check_windows():
    results = []
    version = sys.getwindowsversion()
    release, full, _, _ = platform.win32_ver()
    edition = platform.win32_edition() or "unknown edition"
    observed = f"Windows {release} {edition}, version {full}, build {version.build}"
    if version.build >= MIN_BUILD_WINDOWS_11:
        results.append(Result("windows", "version", "PASS", observed))
    else:
        results.append(Result("windows", "version", "FAIL", observed,
                              action="Windows 11 (build 22000 or later) is the supported host."))
    native, process = native_machine()
    results.append(Result("windows", "architecture", "INFO",
                          f"native machine {native}; this process {process}"))
    return results


def native_machine():
    names = {0x8664: "AMD64", 0xAA64: "ARM64", 0x014C: "x86", 0x01C4: "ARM"}
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    function = kernel32.IsWow64Process2
    function.restype = wintypes.BOOL
    function.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.USHORT), ctypes.POINTER(wintypes.USHORT))
    current = kernel32.GetCurrentProcess
    current.restype, current.argtypes = wintypes.HANDLE, ()
    process_machine, native = wintypes.USHORT(), wintypes.USHORT()
    if not function(current(), ctypes.byref(process_machine), ctypes.byref(native)):
        return platform.machine(), platform.machine()
    # IMAGE_FILE_MACHINE_UNKNOWN for the process means it is not emulated.
    process = names.get(process_machine.value, "native") if process_machine.value else names.get(native.value, "?")
    return names.get(native.value, hex(native.value)), process


def check_python():
    results = []
    executable = Path(sys.executable)
    bits = struct.calcsize("P") * 8
    observed = (f"{executable} (real path {os.path.realpath(executable)}), {platform.python_implementation()} "
                f"{platform.python_version()}, {bits}-bit, machine {platform.machine()}, sys.platform={sys.platform}")
    native = sys.platform == "win32" and platform.python_implementation() == "CPython"
    if native and sys.version_info >= (3, 12) and bits == 64:
        results.append(Result("python", "interpreter", "PASS", observed))
    else:
        results.append(Result("python", "interpreter", "FAIL", observed,
                              action="Run with a native 64-bit Windows CPython 3.12 or newer (not MSYS, Cygwin or WSL)."))
    if "windowsapps" in str(executable).lower():
        results.append(Result("python", "store", "WARN", "interpreter runs from WindowsApps",
                              action="Prefer a python.org or Python install manager runtime with a stable path."))
    if sys.prefix != sys.base_prefix:
        results.append(Result("python", "virtualenv", "INFO", f"virtual environment {sys.prefix} based on {sys.base_prefix}"))
    aliases = "; ".join(describe_command(name) for name in ("python", "python3", "py"))
    results.append(Result("python", "path commands", "INFO", aliases,
                          inferred="App Execution Aliases are reported, never executed."))
    return results


def find_pwsh():
    """The PowerShell candidates that exist, in order: windows_support.pwsh_candidates, then an existence check.

    Every candidate is an absolute path before anything is looked up on disk or run. In particular the
    ProgramFiles fallback is used only when ProgramFiles is an explicitly absolute directory, so a missing or
    relative value can never stand for a pwsh.exe under the current directory.
    """
    return [path for path in windows_support.pwsh_candidates() if os.path.exists(path)]


MIN_PWSH = (7, 3)  # safebrowse.ps1 needs $PSNativeCommandArgumentPassing = 'Standard'
PWSH_VERSION = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?")


def assess_powershell(candidates, probe, label=str):
    """Decide the PowerShell requirement from candidate probes (pure; no Windows APIs).

    probe(path) returns an Output, or None if the candidate could not be run.
    Each rejected candidate gets a WARN and the next one is tried. The final
    "pwsh" result is PASS only if some candidate reports PowerShell 7.3+;
    otherwise it is FAIL, however many candidates were rejected first.
    """
    results, accepted = [], None
    for path in candidates:
        output = probe(path)
        fields = output.stdout.split() if output and output.code == 0 else []
        match = PWSH_VERSION.fullmatch(fields[0]) if fields else None
        version = tuple(int(part or 0) for part in match.groups()) if match else None
        if output is None:
            problem = "could not be executed"
        elif output.code is None:
            problem = f"did not finish ({first_line(output.stderr) or 'timed out'})"
        elif output.code != 0:
            problem = f"exited with status {output.code}"
        elif version is None:
            problem = "did not report a recognizable PowerShell version"
        elif version < MIN_PWSH:
            problem = f"is PowerShell {fields[0]}, older than {MIN_PWSH[0]}.{MIN_PWSH[1]}"
        else:
            accepted = Result("powershell", "pwsh", "PASS",
                              f"{label(path)}; PowerShell {fields[0]}, native argument passing "
                              f"{fields[1] if len(fields) > 1 else '?'}, execution policy "
                              f"{fields[2] if len(fields) > 2 else '?'}")
            break
        results.append(Result("powershell", "pwsh candidate", "WARN", f"{label(path)} {problem}",
                              inferred="not usable for safebrowse.ps1; any remaining candidates are tried",
                              action="Invoke safebrowse.ps1 with a PowerShell 7.3+ executable, not this one."))
    if accepted:
        results.append(accepted)
    else:
        observed = (f"none of {len(candidates)} candidate(s) is PowerShell 7.3 or newer" if candidates
                    else "pwsh was not found")
        results.append(Result("powershell", "pwsh", "FAIL", observed,
                              action="Install PowerShell 7.3 or newer; Windows PowerShell 5.1 is not sufficient."))
    return results


def check_powershell():
    # Report the policy a fresh shell would get, not an override inherited from this process.
    env = {k: v for k, v in os.environ.items() if k != "PSExecutionPolicyPreference"}
    script = ("$PSVersionTable.PSVersion.ToString(); [string]$PSNativeCommandArgumentPassing; "
              "[string](Get-ExecutionPolicy)")
    found = on_path("pwsh")
    results = assess_powershell(
        find_pwsh(), lambda path: bounded(path, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script, env=env),
        label=lambda path: describe_command("pwsh") if path == found else path)
    if os.environ.get("PSExecutionPolicyPreference"):
        results.append(Result("powershell", "policy override", "INFO",
                              "PSExecutionPolicyPreference is set in this environment (value not changed)"))
    legacy = bounded("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                     "$PSVersionTable.PSVersion.ToString()", env=env)
    if legacy and legacy.code == 0:
        results.append(Result("powershell", "windows powershell", "INFO",
                              f"Windows PowerShell {first_line(legacy.stdout)} (not used by SafeBrowse)"))
    return results


DOCKER_INFO_FIELDS = ("OSType", "OperatingSystem", "KernelVersion", "Architecture", "ServerVersion",
                      "SecurityOptions", "CgroupVersion", "CgroupDriver", "Driver", "DefaultRuntime",
                      "NCPU", "MemTotal")


# Docker endpoint rules. Only a named pipe on this computer is accepted, written
# exactly as Docker writes it: npipe:////./pipe/<name>. The server component must
# be ".", the local-computer form of a pipe path. Any other server name is
# refused without being resolved, even one that might name this computer,
# because a named pipe on another computer reaches that computer's engine.
LOCAL_PIPE = re.compile(r"npipe:////\./pipe/(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]{0,79})")
PIPE_SERVER = re.compile(r"npipe:(?://|\\\\)+(?P<server>[^/\\]*)[/\\]+pipe[/\\].*", re.IGNORECASE | re.DOTALL)
CONTEXT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}")
ENDPOINT_ACTION = ("Use Docker Desktop's local named-pipe context (docker context use desktop-linux) with "
                   "DOCKER_HOST unset; SafeBrowse publishes on the engine host's loopback.")
CLI_ACTION = "Make sure the docker CLI works in this shell, then rerun."
UNSET_ONE = ("DOCKER_HOST and DOCKER_CONTEXT are both set. Unset one of them (for example "
             "Remove-Item Env:DOCKER_HOST) and rerun.")


def endpoint_summary(host):
    """Classify a Docker endpoint without resolving names or connecting: (summary, local).

    The summary names the pipe when it is accepted; otherwise it states only
    why the endpoint was refused and never repeats the address.
    """
    if not isinstance(host, str) or not host:
        return "no Docker endpoint", False
    match = LOCAL_PIPE.fullmatch(host)
    if match:
        return f"local named pipe \\\\.\\pipe\\{match['name']} (server component '.')", True
    scheme, separator, _ = host.partition("://")
    if not separator or not re.fullmatch(r"[a-z][a-z0-9+.-]{0,15}", scheme):
        return "malformed endpoint (address not shown)", False
    if scheme != "npipe":
        return f"unsupported transport {scheme} (address not shown)", False
    server = PIPE_SERVER.fullmatch(host)
    if server and server["server"] not in ("", "."):
        return ("named pipe whose server component is not '.', so it may be on another computer "
                "(address not shown; names are not resolved)"), False
    return "malformed named-pipe address; only npipe:////./pipe/<name> is accepted (address not shown)", False


class Selection(NamedTuple):
    context: Optional[str]
    host: Optional[str]
    source: Optional[str]  # what selected the endpoint
    refusal: Optional[str]  # why the selection is not established, or None
    action: Optional[str] = None


def _refused(reason, action=ENDPOINT_ACTION, context=None):
    return Selection(context, None, None, reason, action)


def _describe_failure(output, command):
    if output is None:
        return f"{command} could not be run"
    if output.code is None:
        return f"{command} did not finish ({first_line(output.stderr) or 'timed out'})"
    return f"{command} exited with status {output.code}"


def context_endpoint(docker, name):
    """Only the Docker endpoint of one context: (host, None) or (None, reason)."""
    output = docker("context", "inspect", "--format", "{{json .Endpoints.docker.Host}}", name)
    if output is None or output.code != 0:
        return None, _describe_failure(output, "docker context inspect")
    try:
        host = json.loads(output.stdout)
    except ValueError:
        return None, "docker context inspect returned malformed output"
    if not isinstance(host, str) or not host:
        return None, "the context has no Docker endpoint"
    return host, None


def select_endpoint(docker, environ):
    """Establish which endpoint Docker commands in this environment would use.

    Docker is asked which context is selected, and only that context's Docker
    endpoint is read. No precedence between DOCKER_HOST and DOCKER_CONTEXT is
    assumed: every selector that is set must agree with what Docker reports,
    and when both are set they must independently identify the same endpoint.
    """
    env_host, env_context = environ.get("DOCKER_HOST") or None, environ.get("DOCKER_CONTEXT") or None
    both = bool(env_host and env_context)
    if both and not CONTEXT_NAME.fullmatch(env_context):
        return _refused("DOCKER_CONTEXT is not a valid context name", action=UNSET_ONE)
    shown = docker("context", "show")
    if shown is None or shown.code != 0:
        return _refused(_describe_failure(shown, "docker context show"), action=UNSET_ONE if both else CLI_ACTION)
    lines = shown.stdout.strip().splitlines()
    if len(lines) != 1 or not CONTEXT_NAME.fullmatch(lines[0].strip()):
        return _refused("docker context show returned malformed output", action=UNSET_ONE if both else CLI_ACTION)
    name = lines[0].strip()
    host, error = context_endpoint(docker, name)
    if error:
        return _refused(f"selected context {name}: {error}", context=name,
                        action=UNSET_ONE if both else ENDPOINT_ACTION)
    if both:
        named, error = context_endpoint(docker, env_context)
        if error or named != env_host or host != env_host:
            return _refused("DOCKER_HOST and DOCKER_CONTEXT are both set and do not identify the same endpoint"
                            + (f" ({error})" if error else ""), action=UNSET_ONE, context=name)
        source = "DOCKER_HOST and DOCKER_CONTEXT (same endpoint)"
    elif env_context:
        if name != env_context:
            return _refused("Docker reports a selected context other than DOCKER_CONTEXT", context=name,
                            action="Check DOCKER_CONTEXT and the docker CLI configuration, then rerun.")
        source = "DOCKER_CONTEXT"
    elif env_host:
        if host != env_host:
            return _refused("Docker reports an endpoint other than DOCKER_HOST", context=name,
                            action="Unset DOCKER_HOST and select the context with docker context use.")
        source = "DOCKER_HOST"
    else:
        source = "the docker CLI configuration"
    return Selection(name, host, source, None)


def check_docker(docker=None, environ=None, cli=None):
    """Docker CLI, endpoint and engine checks.

    docker(*args) runs the CLI and returns an Output, or None if it could not
    run; tests pass a simulation. Every call uses one snapshot of the
    environment. The endpoint selection is collected before and after the daemon
    queries and must be identical. No daemon is queried unless the selected
    endpoint is established as a local named pipe.
    """
    environ = dict(os.environ if environ is None else environ)
    cli = on_path("docker") if cli is None else cli
    if not cli:
        return [Result("docker", "cli", "FAIL", "docker.exe is in no absolute directory on PATH (the current directory "
                       "and relative PATH entries are never searched)", action="Install Docker Desktop.")], {}
    if docker is None:
        def docker(*args):
            return bounded(cli, *args, env=environ)

    def query(*args):
        output = docker(*args)
        if output is None or output.code != 0:
            detail = first_line(output.stderr) if output is not None and output.code else ""
            return None, detail or _describe_failure(output, f"docker {args[0]}")
        try:
            return json.loads(output.stdout), None
        except ValueError:
            return None, "unparseable output"

    results = []
    compose = docker("compose", "version", "--short")
    compose_version = compose.stdout.strip() if compose is not None and compose.code == 0 else ""
    if version_tuple(compose_version):
        results.append(Result("docker", "compose", "PASS", f"Compose {compose_version[:40]}"))
    else:
        results.append(Result("docker", "compose", "FAIL", "docker compose is unavailable",
                              action="Update Docker Desktop to provide Compose v2 or later."))

    overrides = [name for name in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH")
                 if environ.get(name)]
    noted = f"; environment variables set: {', '.join(overrides)} (values not shown)" if overrides else ""
    before = select_endpoint(docker, environ)
    summary, local = (None, False) if before.refusal else endpoint_summary(before.host)
    if not local:
        observed = (f"selection not established: {before.refusal}" if before.refusal
                    else f"context {before.context} selected by {before.source}: {summary}")
        results.insert(0, Result("docker", "cli", "PASS", f"{cli} (client details not queried)"))
        results.append(Result("docker", "endpoint", "FAIL", observed + noted, action=before.action or ENDPOINT_ACTION))
        results.append(Result("docker", "engine", "FAIL", "not queried: no daemon is contacted unless the "
                              "selected endpoint is established as a local named pipe"))
        return results, {}

    client, error = query("version", "--format", "{{json .Client}}")
    if isinstance(client, dict):
        results.insert(0, Result("docker", "cli", "PASS",
                                 f"{cli}; client {client.get('Version')} API {client.get('ApiVersion')} "
                                 f"{client.get('Os')}/{client.get('Arch')}"))
    else:
        results.insert(0, Result("docker", "cli", "FAIL", f"{cli}: {error or 'unexpected output'}"))
    server, error = query("version", "--format", "{{json .Server}}")
    template = "{" + ",".join(f'"{field}":{{{{json .{field}}}}}' for field in DOCKER_INFO_FIELDS) + "}"
    info, info_error = query("info", "--format", template)
    after = select_endpoint(docker, environ)
    if after != before:
        results.append(Result("docker", "endpoint", "FAIL",
                              "the endpoint selection changed while the daemon was queried" + noted,
                              inferred="the daemon answers cannot be attributed to the local endpoint; discarded",
                              action="Do not change Docker contexts or DOCKER_* variables during the check; rerun."))
        results.append(Result("docker", "engine", "FAIL", "daemon results discarded"))
        return results, {}
    results.append(Result("docker", "endpoint", "PASS",
                          f"context {before.context} selected by {before.source}: {summary}; "
                          f"unchanged before and after the daemon queries" + noted))
    if not isinstance(server, dict) or not isinstance(info, dict):
        results.append(Result("docker", "engine", "FAIL", f"daemon not reachable: {error or info_error}",
                              action="Start Docker Desktop and wait until the engine is running, then rerun."))
        return results, {}
    engine = version_tuple(server.get("Version", ""))
    platform_name = (server.get("Platform") or {}).get("Name", "")
    observed = (f"Engine {server.get('Version')} ({platform_name}), {server.get('Os')}/{server.get('Arch')}, "
                f"kernel {server.get('KernelVersion')}")
    results.append(Result("docker", "engine", "PASS" if engine and engine >= (28,) else "FAIL", observed,
                          action=None if engine and engine >= (28,) else "Docker Engine 28+ is required for isolated bridge mode."))
    linux = server.get("Os") == "linux" and info.get("OSType") == "linux"
    results.append(Result("docker", "container mode", "PASS" if linux else "FAIL",
                          f"daemon OSType {info.get('OSType')}",
                          inferred="Linux containers run inside Docker Desktop's VM; the daemon kernel is "
                                   "expected to differ from the Windows kernel." if linux else None,
                          action=None if linux else "Switch Docker Desktop to Linux containers."))
    options = info.get("SecurityOptions") or []
    seccomp = any(option.startswith("name=seccomp") for option in options)
    results.append(Result("docker", "security options", "PASS" if seccomp else "WARN",
                          f"{', '.join(options) or 'none'}; cgroup v{info.get('CgroupVersion')} "
                          f"({info.get('CgroupDriver')}); storage {info.get('Driver')}; runtime {info.get('DefaultRuntime')}",
                          action=None if seccomp else "The daemon reports no seccomp support."))
    memory = info.get("MemTotal") or 0
    results.append(Result("docker", "resources", "PASS" if memory >= 5_500_000_000 else "WARN",
                          f"{info.get('NCPU')} CPUs, {memory / 1024**3:.1f} GiB memory",
                          action=None if memory >= 5_500_000_000 else "Allocate about 6 GB to Docker; the browser alone is capped at 4 GB."))
    return results, {"server": server, "info": info}


def desktop_engine_setting():
    """Read only the engine-selection key from Docker Desktop settings, never other keys.

    Returns (description, uses_wsl2) where uses_wsl2 is True, False or None (unknown).
    """
    appdata = os.environ.get("APPDATA")
    if not appdata:
        return None, None
    # Newer releases store EngineTypeWindows; older ones a wslEngineEnabled boolean.
    for name, keys in (("settings-store.json", ("EngineTypeWindows", "WslEngineEnabled")),
                       ("settings.json", ("engineTypeWindows", "wslEngineEnabled"))):
        path = Path(appdata, "Docker", name)
        if not path.is_file():
            continue
        try:
            settings = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return f"{name}: unreadable", None
        for key in keys:
            value = settings.get(key) if isinstance(settings, dict) else None
            if isinstance(value, bool):
                return f"{name}: {key} = {value}", value
            if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", value):
                return f"{name}: {key} = {value}", {"wsl2": True, "hyperv": False}.get(value.lower())
        return f"{name}: no engine-selection key", None
    return None, None


def wsl_distributions():
    env = dict(os.environ, WSL_UTF8="1")
    output = bounded("wsl.exe", "--list", "--verbose", env=env)
    if not output or output.code != 0:
        return None
    rows = {}
    for line in output.stdout.replace("\0", "").splitlines()[1:]:
        fields = line.replace("*", " ").split()
        if len(fields) >= 3:
            rows[fields[0]] = {"state": fields[1], "version": fields[2]}
    return rows


def check_backend(docker):
    results, evidence = [], []
    server, info = docker.get("server") or {}, docker.get("info") or {}
    kernel = server.get("KernelVersion") or info.get("KernelVersion") or ""
    if kernel:
        wsl_kernel = "microsoft-standard-wsl2" in kernel.lower()
        results.append(Result("backend", "daemon kernel", "INFO", f"kernel string {kernel!r}",
                              inferred="Microsoft WSL2 kernel build string" if wsl_kernel else None))
        evidence.append(wsl_kernel)
    if info.get("OperatingSystem"):
        results.append(Result("backend", "daemon OS", "INFO", f"OperatingSystem {info['OperatingSystem']!r}"))
    setting, enabled = desktop_engine_setting()
    if setting:
        results.append(Result("backend", "desktop setting", "INFO", f"%APPDATA%\\Docker\\{setting}"))
        evidence.append(enabled)
    distributions = wsl_distributions()
    if distributions is None:
        results.append(Result("backend", "wsl", "INFO", "wsl.exe --list --verbose was unavailable"))
    else:
        desktop = distributions.get("docker-desktop")
        listed = ", ".join(f"{k} ({v['state']}, WSL {v['version']})" for k, v in distributions.items()) or "none"
        # Registration is the evidence; the listed state has been observed as Stopped
        # while the engine answered, so it is reported but not required.
        results.append(Result("backend", "wsl", "INFO", f"WSL distributions: {listed}"))
        evidence.append(bool(desktop) and desktop["version"] == "2")
    if enabled is False:
        results.append(Result("backend", "selected backend", "FAIL", "Docker Desktop settings select a non-WSL engine",
                              inferred="Hyper-V backend", action="Enable 'Use the WSL 2 based engine' in Docker Desktop."))
    elif evidence and all(item is True for item in evidence) and len(evidence) == 3:
        results.append(Result("backend", "selected backend", "PASS", "3 of 3 independent observations agree",
                              inferred="Docker Desktop's WSL2 backend (inference; no single observation proves it)"))
    else:
        results.append(Result("backend", "selected backend", "WARN",
                              f"{sum(item is True for item in evidence)} of {len(evidence)} observations support WSL2",
                              inferred="backend not established", action="Check Docker Desktop > Settings > General."))
    return results


SECRET_NAMES = (".env", ".runtime")  # generated credentials, runtime state and future VPN files
TRUSTED = "the current user, SYSTEM, Administrators and TrustedInstaller"
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
SID_TYPES = {1: "user", 2: "group", 3: "domain", 4: "local group", 5: "well-known group",
             6: "deleted account", 7: "invalid", 8: "unknown", 9: "computer", 10: "label"}
INTEGRITY_ACTION = ("Do not rely on this checkout. Clone SafeBrowse into a separately created directory whose "
                    "protected DACL grants only you, SYSTEM and Administrators, under parents that grant no one "
                    "else delete or permission rights, then verify it with: python scripts\\windows_check.py "
                    "--checkout <path>. This tool never changes ACLs.")


class Assessment(NamedTuple):
    scanned: int
    chain: list  # replacement exposures from the volume root to the checkout root
    tree: list  # modify/replacement exposures of the checkout root and everything below it
    secrets: list  # read exposures of .env and .runtime contents
    reparse: list
    incomplete: Optional[str]


def account_for_sid(sid):
    """Describe one offending SID: its account name and type, or that no account has it."""
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    convert = advapi32.ConvertStringSidToSidW
    convert.restype, convert.argtypes = wintypes.BOOL, (wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p))
    lookup = advapi32.LookupAccountSidW
    lookup.restype = wintypes.BOOL
    lookup.argtypes = (wintypes.LPCWSTR, ctypes.c_void_p, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
                       wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(ctypes.c_int))
    free = ctypes.WinDLL("kernel32").LocalFree
    free.restype, free.argtypes = ctypes.c_void_p, (ctypes.c_void_p,)
    psid = ctypes.c_void_p()
    if not sid or not convert(sid, ctypes.byref(psid)):
        return "unparseable SID"
    try:
        name, domain = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
        name_size, domain_size, use = wintypes.DWORD(256), wintypes.DWORD(256), ctypes.c_int()
        if not lookup(None, psid, name, ctypes.byref(name_size), domain, ctypes.byref(domain_size), ctypes.byref(use)):
            error = ctypes.get_last_error()
            if error == 1332:  # ERROR_NONE_MAPPED
                return "no current account has this SID (for example a deleted account)"
            return f"account lookup failed (winerror {error})"
        account = f"{domain.value}\\{name.value}" if domain.value else name.value
        return f"{account}, {SID_TYPES.get(use.value, 'type ' + str(use.value))}"
    finally:
        free(psid)


def assess_checkout(root, limit=100_000):
    """Read-only walk of the checkout; reparse points are recorded, never followed."""
    chain = windows_support.chain_exposures(root)
    tree = windows_support.path_exposures(root, windows_support.MODIFY_RIGHTS)
    secrets, reparse, scanned, incomplete, pending = [], [], 1, None, [str(root)]
    while pending and not incomplete:
        directory = pending.pop()
        try:
            with os.scandir(directory) as iterator:
                entries = list(iterator)
        except OSError as error:
            incomplete = f"could not list {directory}: {error.strerror}"
            break
        for entry in entries:
            scanned += 1
            if scanned > limit:
                incomplete = f"more than {limit} objects"
                break
            try:
                if entry.stat(follow_symlinks=False).st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT:
                    reparse.append(entry.path)
                    continue
                tree += windows_support.path_exposures(entry.path, windows_support.MODIFY_RIGHTS)
                if os.path.relpath(entry.path, root).split(os.sep)[0].lower() in SECRET_NAMES:
                    # Only the security descriptor is read; file contents are never opened.
                    secrets += windows_support.path_exposures(entry.path, windows_support.READ_RIGHTS)
            except OSError as error:
                incomplete = f"could not assess {entry.path}: {error}"
                break
            if entry.is_dir(follow_symlinks=False):
                pending.append(entry.path)
    return Assessment(scanned, chain, tree, secrets, reparse, incomplete)


def by_principal(exposures):
    grouped = {}
    for exposure in exposures:
        item = grouped.setdefault(exposure.sid, {"rights": set(), "paths": [], "explicit": []})
        item["rights"].update(exposure.rights)
        item["paths"].append(exposure.path)
        if not exposure.inherited:
            item["explicit"].append(exposure.path)
    return grouped


def ordered_rights(rights):
    order = [name for name, _ in windows_support.RIGHTS] + ["owner"]
    return ", ".join(sorted(rights, key=lambda r: order.index(r) if r in order else len(order)))


def check_checkout_integrity(root):
    root = str(root)
    try:
        assessment = assess_checkout(root)
    except OSError as error:
        return [Result("checkout", "integrity boundary", "FAIL", f"{root}: assessment could not complete: {error}",
                       inferred="checkout integrity not established", action=INTEGRITY_ACTION)]
    volume = os.path.splitdrive(root)[0] + "\\"
    offenders = by_principal(assessment.chain + assessment.tree)
    safe = not offenders and not assessment.reparse and not assessment.incomplete
    observed = (f"trusted principals: {TRUSTED}; checked replacement rights (delete, delete-children, "
                f"change-permissions, take-ownership, ownership) on every directory from {volume} to {root}, and "
                f"those plus modify rights on {assessment.scanned} objects in the checkout")
    results = [Result("checkout", "integrity boundary", "PASS" if safe else "FAIL", observed,
                      inferred=None if safe else "the checkout's integrity depends on principals outside the trusted set",
                      action=None if safe else INTEGRITY_ACTION)]
    for sid, item in offenders.items():
        ancestors = sorted({p for p in item["paths"] if os.path.normcase(p) != os.path.normcase(root)
                            and not os.path.normcase(p).startswith(os.path.normcase(root) + os.sep)}, key=len)
        inside = len({p for p in item["paths"] if p not in ancestors})
        origin = min(item["explicit"], key=len) if item["explicit"] else "no explicit grant found"
        try:
            authz = f"Authz effective rights on the checkout root: {ordered_rights(windows_support.effective_rights(root, sid)) or 'none'}"
        except OSError as error:
            authz = f"Authz could not evaluate this SID (winerror {getattr(error, 'winerror', '?')}); ACE analysis only"
        results.append(Result(
            "checkout", "untrusted principal", "FAIL",
            f"{sid or 'unevaluable ACE'} ({account_for_sid(sid) if sid else 'see ACE type'}): "
            f"{ordered_rights(item['rights'])}; explicit grant at {origin}; "
            f"{len(ancestors)} parent directories ({', '.join(ancestors[:3]) or 'none'}) and {inside} checkout objects",
            inferred=("a process holding this SID can modify SafeBrowse code (for example adding a module that "
                      "shadows an import, or a docker-compose.override.yml), or delete, rename or replace private "
                      "files and directories without reading them. " + authz)))
    for path in assessment.reparse:
        results.append(Result("checkout", "reparse point", "FAIL", f"{path} is a reparse point inside the checkout",
                              inferred="its target lies outside the checked boundary"))
    if assessment.incomplete:
        results.append(Result("checkout", "integrity scan", "FAIL", assessment.incomplete,
                              inferred="checkout integrity not established"))
    for sid, item in by_principal(assessment.secrets).items():
        results.append(Result(
            "checkout", "secret exposure", "FAIL",
            f"{sid} ({account_for_sid(sid)}) can read {len(item['paths'])} objects under .env/.runtime, "
            f"including {min(item['paths'], key=len)}",
            inferred="a password or key stored there may have been exposed to that principal (contents not read)",
            action="Treat the credentials as exposed: after moving to a verified private checkout, stop the old "
                   "session and let new credentials be generated. This check does not read, print or rotate them."))
    return results


def check_temp_directory():
    temp = tempfile.gettempdir()
    try:
        exposures = windows_support.chain_exposures(temp) + windows_support.path_exposures(temp)
    except OSError as error:
        return [Result("checkout", "temporary directory", "WARN", f"{temp}: not assessed ({error})")]
    if not exposures:
        return [Result("checkout", "temporary directory", "INFO", f"{temp}: only trusted principals can modify it")]
    principals = ", ".join(f"{sid} ({ordered_rights(item['rights'])})" for sid, item in by_principal(exposures).items())
    return [Result("checkout", "temporary directory", "WARN", f"{temp} can be modified or replaced by: {principals}",
                   action="Do not place credentials or generated configuration in the temporary directory.")]


def check_checkout(path):
    results = []
    try:
        windows_support.require_local_ntfs(path)
        results.append(Result("checkout", "filesystem", "PASS",
                              f"{path}: fixed local NTFS; no reparse points in existing path components"))
    except OSError as error:
        results.append(Result("checkout", "filesystem", "FAIL", f"{path}: {error}",
                              action="Clone into a plain directory on a fixed local NTFS drive (not OneDrive, a share or \\\\wsl$)."))
    resolved = str(path).lower()
    for variable in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
        folder = os.environ.get(variable)
        if folder and resolved.startswith(folder.lower().rstrip("\\") + "\\"):
            results.append(Result("checkout", "sync", "WARN", f"checkout is inside {variable}",
                                  action="Generated credentials would be synchronised; use a local folder."))
            break
    autocrlf = bounded("git", "-C", str(path), "config", "--get", "core.autocrlf")
    attributes = (Path(path) / ".gitattributes").exists()
    results.append(Result("checkout", "git line endings", "INFO",
                          f"core.autocrlf={first_line(autocrlf.stdout) if autocrlf and autocrlf.code == 0 else 'unset'}; "
                          f".gitattributes {'present' if attributes else 'absent'}"))
    crlf = [name for name in ("gateway/squid.conf", "gateway/blocklist.txt", "policies/firefox-policies.json")
            if (Path(path) / name).is_file() and b"\r\n" in (Path(path) / name).read_bytes()]
    if crlf:
        results.append(Result("checkout", "container inputs", "WARN",
                              f"CRLF line endings in files read by Linux containers: {', '.join(crlf)}",
                              inferred="Squid would read carriage returns as part of configuration and blocklist tokens",
                              action="Use a checkout with the shared branch's .gitattributes (LF for container "
                                     "inputs); renormalize or re-clone existing Windows checkouts."))
    return results + check_checkout_integrity(path) + check_temp_directory()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    parser.add_argument("--checkout", type=Path, default=ROOT, help="checkout to inspect (default: this one)")
    args = parser.parse_args()
    if sys.platform != "win32":
        print("windows_check.py diagnoses Windows hosts only.", file=sys.stderr)
        return 1
    results = check_windows() + check_python() + check_powershell()
    docker, details = check_docker()
    results += docker + check_backend(details) + check_checkout(Path(os.path.abspath(args.checkout)))
    failed = any(result.status == "FAIL" for result in results)
    if args.json:
        print(json.dumps({"ready": not failed, "results": [r._asdict() for r in results]}, indent=2))
    else:
        for result in results:
            print(f"{result.status:<5} {result.area}/{result.name}: {result.observed}")
            if result.inferred:
                print(f"      inferred: {result.inferred}")
            if result.action:
                print(f"      action:   {result.action}")
        print("\nWindows host prerequisites " + ("are NOT met." if failed else "are met.") +
              " This does not validate a SafeBrowse session.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
