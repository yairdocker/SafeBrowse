"""Disposable fixture directories and link helpers shared by the offline tests.

POSIX: fixtures live in the temporary directory, as they always have.

Windows: %TEMP% is inside the user profile, whose directories other accounts may
be able to replace (scripts/windows_check.py reports this), and SafeBrowse's
private storage correctly refuses anything below such a directory. Fixtures that
private storage must accept are therefore created inside one private parent
directory per test process: in SAFEBROWSE_TEST_TRUSTED_ROOT if set, otherwise in
%TEMP% if its whole chain is trusted, otherwise in %ProgramData%. The parent is
created with windows_support.ensure_private_directory (a protected DACL for this
user and SYSTEM) and removed, with everything in it, when the process exits.
No existing permission is changed.

Links: creating a symbolic link on Windows needs a privilege or Developer Mode,
which these tests never enable. Directory links are junctions instead (no
privilege needed), and file links fall back to hard links, the other way one
file can have a second name. Each helper says which kind it made, so a test can
assert the refusal that kind gets.
"""
import atexit
import os
from pathlib import Path
import secrets
import shutil
import stat
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))
import windows_support  # noqa: E402

WINDOWS = sys.platform == "win32"
_parent = None


def said(text):
    """A message as the launcher words it on this platform (.\\safebrowse.ps1 run on Windows)."""
    return windows_support.native_command_text(text) if WINDOWS else text


class CleanupError(OSError):
    """A fixture tree could not be removed completely. `problems` lists what failed."""

    def __init__(self, path, problems):
        shown = "; ".join(problems[:6]) + (f"; and {len(problems) - 6} more" if len(problems) > 6 else "")
        super().__init__(f"fixture tree was not removed completely: {path} ({shown or 'entries remain'})")
        self.path, self.problems = str(path), list(problems)


def _linked(info):
    """True for what lstat reports as a symlink or, on Windows, any reparse point (a junction, for example)."""
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _chmod(path, mode):
    if os.chmod in os.supports_follow_symlinks:
        os.chmod(path, mode, follow_symlinks=False)
    else:
        os.chmod(path, mode)


def remove_tree(path, problems=None):
    """Delete a fixture tree completely. Returns True when nothing is left.

    On Windows the tree is addressed with an extended-length path (long-path support
    is not assumed). Links and junctions are removed themselves, never followed.

    When an entry cannot be removed, it is inspected without following it (lstat) and the
    removal is tried once more after the one repair that fits, and only inside this tree:

      * a directory of the tree that cannot be opened, listed or written to is given the
        owner's read, write and search bits (its other mode bits are kept), which on
        Windows clears its read-only attribute;
      * on Windows an ordinary file with one name is made writable, because a read-only
        file (one of Git's object files, say) cannot be deleted there;
      * a symlink, junction or other reparse point is never chmod-ed and neither is what
        it points to: only the link itself is removed. A file with more than one hard
        link is never chmod-ed either, since that would change it under its other names.

    Only a removal, or opening or listing a directory, is tried again, each with its own
    arguments; any other failing operation is reported as it is. Every entry that is still
    there afterwards is described in `problems` (a list, if one is given), and the result
    is False. Without a `problems` list, remaining entries raise CleanupError instead:
    unittest.addCleanup and other callers that ignore a return value must still see a failure.
    Nothing outside the tree is changed.
    """
    target = os.path.abspath(str(path))
    if WINDOWS and not target.startswith("\\\\?\\"):
        target = "\\\\?\\" + target
    found = [] if problems is None else problems
    tried = set()

    def usable(directory):
        """Give the owner full use of one ordinary directory inside the tree. False if it is not one."""
        if directory != target and not directory.startswith(target + os.sep):
            return False
        info = os.lstat(directory)
        if not stat.S_ISDIR(info.st_mode) or _linked(info):
            return False
        mode = stat.S_IMODE(info.st_mode)
        if mode & stat.S_IRWXU != stat.S_IRWXU:
            _chmod(directory, mode | stat.S_IRWXU)
        return True

    def again(function, name, error):
        """shutil.rmtree's error handler: repair what may be repaired, retry that one operation, report the rest."""
        name = os.fspath(name)
        label = getattr(function, "__name__", str(function))
        try:
            if (function, name) in tried:
                raise error
            tried.add((function, name))
            parent = os.path.dirname(name)
            if function in (os.open, os.scandir):       # a directory that could not be opened or listed
                if not usable(name):
                    raise error
                shutil.rmtree(name, onexc=again)
            elif function in (os.unlink, os.rmdir):      # an entry that could not be removed
                usable(parent)
                info = os.lstat(name)
                if _linked(info):
                    remove_link(name)
                elif stat.S_ISDIR(info.st_mode):
                    usable(name)
                    os.rmdir(name)
                else:
                    mode = stat.S_IMODE(info.st_mode)
                    if WINDOWS and stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not mode & stat.S_IWRITE:
                        _chmod(name, mode | stat.S_IWRITE)
                    os.unlink(name)
            else:                                        # os.lstat, os.close, os.path.islink, anything new
                found.append(f"{label} {name}: not retried ({type(error).__name__})")
        except OSError as failure:
            found.append(f"{label} {name}: {type(failure).__name__}")

    for attempt in range(3 if WINDOWS else 1):           # Windows: a handle may be released a moment later
        if attempt:
            time.sleep(0.5)
            del found[:]
            tried.clear()
        try:
            if not os.path.lexists(target):
                break
            if _linked(os.lstat(target)):
                remove_link(target)                      # the link itself; rmtree refuses one, and rightly
            else:
                shutil.rmtree(target, onexc=again)
        except OSError as failure:
            found.append(f"{target}: {type(failure).__name__}")
        if not os.path.lexists(target):
            break
    if os.path.lexists(target):
        if not found:
            found.append(f"{target}: entries remain")
        if problems is None:
            raise CleanupError(path, found)
        return False
    del found[:]
    return True


def private_parent():
    """The per-process private directory that holds every Windows fixture (created on first use)."""
    global _parent
    if _parent is None:
        configured = os.environ.get("SAFEBROWSE_TEST_TRUSTED_ROOT")
        for candidate in [configured] if configured else [tempfile.gettempdir(), os.environ.get("ProgramData")]:
            try:
                if candidate and os.path.isdir(candidate) and not windows_support.chain_exposures(candidate):
                    break
            except OSError:
                continue
        else:
            raise RuntimeError("no directory whose chain only trusted principals can replace is available for test "
                               "fixtures; set SAFEBROWSE_TEST_TRUSTED_ROOT to one")
        path = Path(candidate, f"safebrowse-tests-{os.getpid()}-{secrets.token_hex(4)}")
        windows_support.ensure_private_directory(path)
        atexit.register(remove_tree, path)
        _parent = path
    return _parent


def mkdtemp(prefix="safebrowse-"):
    """A new empty directory: private and in a trusted chain on Windows, a plain temporary one elsewhere."""
    if not WINDOWS:
        return tempfile.mkdtemp(prefix=prefix)
    path = private_parent() / (prefix + secrets.token_hex(6))
    windows_support.ensure_private_directory(path)
    return str(path)


class TemporaryDirectory:
    """tempfile.TemporaryDirectory with mkdtemp's placement."""

    def __init__(self, prefix="safebrowse-"):
        self.name = mkdtemp(prefix)

    def __enter__(self):
        return self.name

    def __exit__(self, kind, error, traceback):
        try:
            self.cleanup()
        except CleanupError as failure:
            if error is None:
                raise
            # What failed inside the block is what the caller must see. The tree that was left
            # behind is reported with it (as a note) and at once (a top-level handler may print
            # only the error's own text).
            error.add_note(f"cleanup also failed: {failure}")
            print(f"WARN  {failure}", file=sys.stderr, flush=True)
        return False

    def cleanup(self):
        """Remove the directory and everything in it. Raises CleanupError if anything is left."""
        problems = []
        if not remove_tree(self.name, problems):
            raise CleanupError(self.name, problems)


def link_directory(link, target):
    """Make `link` point at directory `target` (which need not exist): a symlink, or a junction on Windows."""
    if WINDOWS:
        import _winapi
        target = Path(target).absolute()
        dangling = not os.path.lexists(target)
        if dangling:
            target.mkdir()  # CreateJunction needs an existing target; it is removed again at once
        try:
            _winapi.CreateJunction(str(target), str(link))
        finally:
            if dangling:
                target.rmdir()
        return "junction"
    Path(link).symlink_to(target)
    return "symlink"


def link_file(link, target):
    """Give file `target` a second name `link`: a symlink where it can be made, otherwise a hard link.

    A hard link needs the target to exist; returns "symlink" or "hardlink".
    """
    try:
        Path(link).symlink_to(target)
        return "symlink"
    except OSError:
        if not WINDOWS:
            raise
    os.link(target, link)
    return "hardlink"


def remove_link(path):
    """Remove a link itself (a symlink, junction or hard link), never what it points to."""
    path = Path(path)
    if WINDOWS and path.is_junction():
        os.rmdir(path)  # removes the junction, not its target
    else:
        path.unlink()


def is_link(path):
    """True for a symlink or (on Windows) a junction."""
    path = Path(path)
    return path.is_symlink() or bool(getattr(path, "is_junction", lambda: False)())


def permissions(path):
    """What decides who can use `path`: its mode bits on POSIX, its owner and DACL (as SDDL) on Windows."""
    if WINDOWS:
        return windows_support.security_descriptor_sddl(path)
    return oct(os.lstat(path).st_mode & 0o7777)


def private_trustees(sddl):
    import re
    return {match[1] for match in re.finditer(r"\(A;[^;]*;[^;]*;[^;]*;[^;]*;([^)]+)\)", sddl.split("D:", 1)[1])}


def assert_private_file(test, path, directory=False):
    """Mode 0600 (0700) on POSIX; on Windows a protected DACL for only this user and SYSTEM, owned by this user."""
    if WINDOWS:
        user = windows_support.current_user_sid()
        sddl = windows_support.security_descriptor_sddl(path)
        test.assertTrue(sddl.startswith(f"O:{user}D:P("), sddl)
        test.assertEqual(private_trustees(sddl), {user, "SY"}, sddl)
    else:
        test.assertEqual(os.lstat(path).st_mode & 0o777, 0o700 if directory else 0o600)


def write(path, text):
    """Write text as UTF-8 with exactly the line endings it has (never CRLF), as containers will read it."""
    Path(path).write_bytes(text.encode("utf-8"))


def command(*args, env=None, input=None, timeout=60, check=True):
    """Run a host command: input as UTF-8 bytes, output decoded as UTF-8. Raises on failure when check is set.

    The command line is never printed: commands and their output can contain credentials.
    """
    import subprocess
    data = input.encode("utf-8") if isinstance(input, str) else input
    # A program named without a directory (docker) is started from the launcher's own choice of file:
    # on Windows an absolute path from PATH, never one in the current directory.
    program = windows_support.host_executable(args[0])
    result = subprocess.run((program, *args[1:]), env=env, input=data,
                            stdin=None if data is not None else subprocess.DEVNULL, capture_output=True, timeout=timeout)
    result = subprocess.CompletedProcess(result.args, result.returncode, result.stdout.decode("utf-8", "replace"),
                                         result.stderr.decode("utf-8", "replace"))
    if check and result.returncode:
        raise RuntimeError(f"{Path(str(args[0])).name} operation failed (exit {result.returncode})")
    return result


def remove_containers(*names, env=None, check=True):
    """Remove test-created containers together with their anonymous volumes; return any such volume still present.

    An image that declares VOLUME gives each container an anonymous volume, and `docker rm`
    keeps it unless --volumes is passed. Named volumes are never removed (Docker keeps them
    even with --volumes) and are not reported. An absent container is skipped. With check set,
    a failed removal raises.
    """
    anonymous = []
    for name in names:
        mounts = command("docker", "inspect", "--type", "container", "--format",
                         '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}', name, env=env, check=False)
        if mounts.returncode:
            continue
        for volume in mounts.stdout.split():
            labels = command("docker", "volume", "inspect", "--format", "{{json .Labels}}", volume, env=env, check=False)
            if labels.returncode == 0 and "com.docker.volume.anonymous" in labels.stdout:
                anonymous.append(volume)
        command("docker", "rm", "--force", "--volumes", name, env=env, check=check)
    return [volume for volume in anonymous
            if command("docker", "volume", "inspect", volume, env=env, check=False).returncode == 0]


def anonymous_volumes(env=None):
    """The names of every anonymous Docker volume that exists now (a suite compares before and after itself)."""
    listed = command("docker", "volume", "ls", "--quiet", "--filter", "label=com.docker.volume.anonymous", env=env)
    return set(listed.stdout.split())


def pin_docker_endpoint(env):
    """On Windows, use only Docker Desktop's local named pipe, established with the launcher's rules.

    The selected endpoint is checked with scripts/windows_check.py's rules and then
    pinned as DOCKER_HOST, both in `env` and in this process's environment (which the
    verifier's own Docker calls inherit), so no fixture command reaches another daemon.
    Elsewhere nothing changes. Returns a description of the endpoint.
    """
    if not WINDOWS:
        return "the docker CLI configuration"
    import windows_check

    def docker(*args):
        try:
            result = command("docker", *args, env=env, check=False)
        except OSError:
            return None
        return windows_check.Output(result.returncode, result.stdout, result.stderr)
    selection = windows_check.select_endpoint(docker, env)
    summary, local = (None, False) if selection.refusal else windows_check.endpoint_summary(selection.host)
    if not local:
        raise RuntimeError(f"the Docker endpoint is not Docker Desktop's local named pipe ({selection.refusal or summary}); "
                           "no fixture was started")
    for environment in (env, os.environ):
        environment.pop("DOCKER_CONTEXT", None)
        environment["DOCKER_HOST"] = selection.host
    return summary


def make_certificate(directory, image, common_name, address, env):
    """A throwaway self-signed certificate for a fixture TLS server, made by openssl inside `image`.

    No host OpenSSL is needed. The container has no network, and writes only cert.pem and
    key.pem into `directory` (as the invoking user on POSIX hosts, which then makes the key
    readable for the fixture containers; the key is never used outside the test).
    """
    user = f"{os.getuid()}:{os.getgid()}" if hasattr(os, "getuid") else "0:0"
    command("docker", "run", "--rm", "--network", "none", "--user", user, "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--volume", f"{directory}:/out", "--entrypoint", "openssl",
            image, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=" + common_name,
            "-addext", "subjectAltName=IP:" + address, "-keyout", "/out/key.pem", "-out", "/out/cert.pem",
            env=env, timeout=120)
    if not WINDOWS:
        os.chmod(Path(directory, "key.pem"), 0o644)
    if not (Path(directory, "cert.pem").is_file() and Path(directory, "key.pem").is_file()):
        raise RuntimeError("the fixture certificate was not created")


def icacls(path, *arguments):
    """Change one fixture's own DACL (never anything outside a fixture). Raises if icacls fails."""
    import subprocess
    result = subprocess.run([windows_support.host_executable("icacls"), str(path), *arguments], capture_output=True,
                            stdin=subprocess.DEVNULL)
    if result.returncode:
        raise RuntimeError(f"icacls {arguments} failed with exit {result.returncode}")


def set_fixture_dacl(path, sddl):
    """Set the DACL of one Windows fixture without propagating changes to its children."""
    import ctypes
    from ctypes import wintypes

    set_security = ctypes.WinDLL("advapi32", use_last_error=True).SetFileSecurityW
    set_security.argtypes = wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p
    set_security.restype = wintypes.BOOL
    security = windows_support._SecurityAttributes(sddl[sddl.index("D:"):])
    with security:
        if not set_security(str(path), 0x4, security.descriptor):  # DACL_SECURITY_INFORMATION
            raise ctypes.WinError(ctypes.get_last_error(), "SetFileSecurityW")


def add_fixture_ace(path, ace):
    """Prepend one explicit ACE and return the original descriptor for restoration."""
    before = windows_support.security_descriptor_sddl(path)
    dacl = before[before.index("D:"):]
    start = dacl.find("(")
    if start < 0:
        start = len(dacl)
    set_fixture_dacl(path, dacl[:start] + ace + dacl[start:])
    return before


def deny_fixture_access(test, path, mask):
    """Deny the test user one operation and restore the original inherited and explicit ACEs."""
    user = windows_support.current_user_sid()
    before = add_fixture_ace(path, f"(D;;0x{mask:x};;;{user})")

    def restore():
        set_fixture_dacl(path, before)
        restored = windows_support._descriptor_from_sddl(windows_support.security_descriptor_sddl(path))
        original = windows_support._descriptor_from_sddl(before)
        test.assertEqual(restored, original, "DACL was not restored")

    test.addCleanup(restore)
    after = windows_support.security_descriptor_sddl(path)
    test.assertEqual(windows_support._descriptor_from_sddl(after).aces[0],
                     windows_support.Ace(windows_support.ACCESS_DENIED_ACE_TYPE, 0, mask, user),
                     f"deny ACE not first or not as expected; DACL before {before}, after {after}")
    return before, after
