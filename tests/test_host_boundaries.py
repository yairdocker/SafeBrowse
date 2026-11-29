"""Where host programs are started from, and which Docker endpoint the Windows smoke test may use.

windows_support.host_executable decides what is launched for a program named without a directory.
On Windows that must never be a file in the current directory, which CreateProcess (and
shutil.which) would search before PATH. The selection rule is plain string handling, so most of
this file runs everywhere against an injected PATH and file test; that shows the rule and that
every launch site uses it. It does not show what CreateProcess does: the classes marked as native
run real programs on Windows only.
"""
import ast
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]
import fixture_paths  # noqa: E402
import host_baseline  # noqa: E402
import network  # noqa: E402
import open_url  # noqa: E402
import pin  # noqa: E402
import safebrowse  # noqa: E402
import verify  # noqa: E402
import windows_check  # noqa: E402
import windows_smoke  # noqa: E402
import windows_support  # noqa: E402

WINDOWS = sys.platform == "win32"
DOCKER_DIRECTORY = r"C:\Program Files\Docker\Docker\resources\bin"
DOCKER = DOCKER_DIRECTORY + r"\docker.exe"
SYSTEM = r"C:\Windows\System32"
PIPE = "npipe:////./pipe/dockerDesktopLinuxEngine"
MODULES = (safebrowse, verify, network, pin, open_url, windows_check, fixture_paths, host_baseline, windows_smoke)


def executables(path, files, **options):
    """A resolver for a Windows host with this PATH on which exactly `files` exist. Records what it looked at."""
    probed = []

    def is_file(candidate):
        probed.append(candidate)
        return candidate in files
    resolver = windows_support.HostExecutables(windows=True, environ={"PATH": path}, is_file=is_file, **options)
    resolver.probed = probed
    return resolver


@contextlib.contextmanager
def windows_host(files=None, path=None):
    """Every module under test resolves programs as on a Windows host; subprocess.run is recorded, never run."""
    files = {DOCKER, SYSTEM + r"\icacls.exe", SYSTEM + r"\netstat.exe", SYSTEM + r"\tasklist.exe",
             SYSTEM + r"\wsl.exe"} if files is None else files
    resolver = executables(";".join([DOCKER_DIRECTORY, SYSTEM]) if path is None else path, files)
    calls = []

    def run(args, **options):
        calls.append((list(args), options))
        answer = b'[{"RepoDigests": ["alpine/socat@sha256:' + b"0" * 64 + b'"]}]'
        if "{{json .Config.Labels}}" in args:
            answer = json.dumps({windows_smoke.LABEL: "token"}).encode()
        text = options.get("text") or options.get("encoding")
        return subprocess.CompletedProcess(args, 0, answer.decode() if text else answer, "" if text else b"")
    with contextlib.ExitStack() as stack:
        supports = [module.windows_support for module in MODULES] + [windows_support]
        for module in {id(support): support for support in supports}.values():
            stack.enter_context(patch.object(module, "HOST_EXECUTABLES", resolver))
        stack.enter_context(patch.object(subprocess, "run", run))
        yield calls, resolver


class ExecutableSelectionRuleTests(unittest.TestCase):
    """The rule itself, with an injected PATH and file test (no program is run)."""

    def test_a_docker_exe_in_the_current_directory_loses_to_an_absolute_path_entry(self):
        # Everything a current-directory search could find exists; only the absolute entry is used.
        planted = {"docker.exe", r".\docker.exe", r"bin\docker.exe", r"C:docker.exe", r"\docker.exe", DOCKER}
        resolver = executables(";".join(["", ".", "bin", "C:", DOCKER_DIRECTORY]), planted)
        self.assertEqual(resolver.resolve("docker"), DOCKER)
        self.assertEqual(resolver.probed, [DOCKER])

    def test_empty_dot_and_relative_path_entries_are_never_searched(self):
        relative = ["", " ", ".", "..", r".\bin", "bin", r"bin\tools", "C:", "C:bin", r"\rooted but on no drive",
                    "/also/rooted", '""', '"."', "%SystemRoot%", "docker.exe"]
        for entry in relative:
            with self.subTest(entry=entry):
                resolver = executables(entry, set())
                resolver.is_file = lambda candidate: resolver.probed.append(candidate) or True   # anything exists
                with self.assertRaises(windows_support.ExecutableNotFoundError):
                    resolver.resolve("docker")
                self.assertEqual(resolver.probed, [], "a relative entry was searched")
        resolver = executables(";".join(relative + [DOCKER_DIRECTORY] + relative), {DOCKER})
        self.assertEqual(resolver.directories(), [DOCKER_DIRECTORY])
        self.assertEqual(resolver.resolve("docker"), DOCKER)

    def test_directories_with_spaces_unicode_quotes_and_a_trailing_separator(self):
        directory = "D:\\Outils de d\u00e9veloppement \u65e5\u672c\\Docker bin"
        for entry in (directory, directory + "\\", f'"{directory}"', f' "{directory}\\" ', directory.replace("\\", "/")):
            with self.subTest(entry=entry):
                resolver = executables(";".join([r".\x", entry]), {directory + r"\docker.exe"})
                self.assertEqual(resolver.resolve("docker"), directory + r"\docker.exe")
        share = r"\\server\tools share\bin"
        self.assertEqual(executables(share, {share + r"\docker.exe"}).resolve("docker"), share + r"\docker.exe")

    def test_only_the_exe_is_looked_for_and_the_first_absolute_entry_wins(self):
        first, second = r"C:\first", r"C:\second"
        files = {first + r"\docker.cmd", first + r"\docker.bat", first + r"\docker", second + r"\docker.exe",
                 r"C:\third\docker.exe"}
        resolver = executables(";".join([first, second, r"C:\third"]), files)
        self.assertEqual(resolver.resolve("docker"), second + r"\docker.exe")
        self.assertEqual(resolver.probed, [first + r"\docker.exe", second + r"\docker.exe"])
        self.assertEqual(executables(SYSTEM, {SYSTEM + r"\wsl.exe"}).resolve("wsl.exe"), SYSTEM + r"\wsl.exe")

    def test_a_missing_program_is_a_clear_file_not_found_and_is_not_remembered(self):
        files = set()
        resolver = executables(DOCKER_DIRECTORY, files)
        with self.assertRaises(windows_support.ExecutableNotFoundError) as caught:
            resolver.resolve("docker")
        self.assertIsInstance(caught.exception, FileNotFoundError)
        self.assertIn("docker.exe was not found in any absolute directory on PATH", str(caught.exception))
        self.assertIn("current directory", str(caught.exception))
        self.assertIsNone(resolver.find("docker"))
        files.add(DOCKER)   # installed since: the earlier failure was not kept
        self.assertEqual(resolver.resolve("docker"), DOCKER)

    def test_the_first_resolution_is_kept_whatever_changes_later(self):
        environ, files = {"Path": DOCKER_DIRECTORY}, {DOCKER}
        resolver = windows_support.HostExecutables(windows=True, environ=environ, is_file=lambda p: p in files)
        self.assertEqual(resolver.resolve("docker"), DOCKER)
        # PATH now leads with another directory holding a docker.exe, and the first file is gone.
        environ["Path"] = r"C:\Users\someone\Downloads;" + DOCKER_DIRECTORY
        files.clear()
        files.add(r"C:\Users\someone\Downloads\docker.exe")
        self.assertEqual(resolver.resolve("docker"), DOCKER)
        self.assertEqual(resolver.resolve("DOCKER"), DOCKER)   # the same program, as Windows names compare
        self.assertEqual(windows_support.HostExecutables(windows=True, environ=environ, is_file=lambda p: p in files)
                         .resolve("docker"), r"C:\Users\someone\Downloads\docker.exe")   # a new process starts anew

    def test_a_name_with_a_directory_is_the_callers_choice(self):
        resolver = executables(DOCKER_DIRECTORY, {DOCKER})
        for explicit in (r"C:\Python312\python.exe", r".\tool.exe", r"scripts\tool.exe", "/usr/bin/python3",
                         r"\\server\share\tool.exe"):
            self.assertEqual(resolver.resolve(explicit), explicit)
        self.assertEqual(resolver.resolve(Path("/usr/bin/python3")), str(Path("/usr/bin/python3")))
        self.assertEqual(resolver.probed, [])

    def test_no_other_variable_selects_the_program(self):
        environ = {"PATH": DOCKER_DIRECTORY, "DOCKER": r"C:\evil\docker.exe", "SAFEBROWSE_DOCKER": r"C:\evil\docker.exe",
                   "DOCKER_PATH": r"C:\evil", "PATHEXT": ".CMD;.EXE", "DOCKER_CLI": r"C:\evil\docker.exe"}
        files = {DOCKER, r"C:\evil\docker.exe", DOCKER_DIRECTORY + r"\docker.CMD"}
        resolver = windows_support.HostExecutables(windows=True, environ=environ, is_file=lambda p: p in files)
        self.assertEqual(resolver.resolve("docker"), DOCKER)

    def test_elsewhere_the_name_is_passed_on_unchanged(self):
        resolver = windows_support.HostExecutables(windows=False, environ={"PATH": "/nowhere"},
                                                   is_file=lambda path: self.fail("PATH was searched"))
        for name in ("docker", "git", "/usr/local/bin/docker"):
            self.assertEqual(resolver.resolve(name), name)

    @unittest.skipIf(WINDOWS, "the POSIX default")
    def test_posix_launches_are_exactly_what_they_were(self):
        self.assertEqual(windows_support.host_executable("docker"), "docker")
        with patch.object(subprocess, "run", lambda args, **options: subprocess.CompletedProcess(args, 0, b"", b"")):
            self.assertEqual(safebrowse.run_command(["docker", "compose", "version"], capture=True).args,
                             ["docker", "compose", "version"])
            self.assertEqual(verify.run("docker", "info").args, ("docker", "info"))
            self.assertEqual(fixture_paths.command("docker", "ps").args, ("docker", "ps"))


PROGRAM_FILES = r"C:\Program Files"
PWSH = PROGRAM_FILES + r"\PowerShell\7\pwsh.exe"
# ProgramFiles values that must contribute no PowerShell candidate: each is missing, not explicitly absolute, or
# still holds a variable reference. None means the variable is not set at all.
REFUSED_PROGRAM_FILES = {
    "missing": None, "empty": "", "relative": "Program Files", "dot": ".", "parent": r"..\Program Files",
    "drive-relative": "C:Program Files", "bare drive": "C:", "root-relative": r"\Program Files",
    "root-relative with a slash": "/Program Files", "unresolved placeholder": "%ProgramFiles%",
    "placeholder inside an absolute path": r"C:\%ProgramFiles%", "unresolved placeholder, other spelling": "%PROGRAMFILES%",
    "quoted": '"C:\\Program Files"', "leading space": r" C:\Program Files"}


def legacy_candidate(value):
    r"""What the removed construction, expandvars(r"%ProgramFiles%\PowerShell\7\pwsh.exe"), produced on Windows."""
    return ("%ProgramFiles%" if value is None else value) + r"\PowerShell\7\pwsh.exe"


def pwsh_host(program_files, files=(), path=SYSTEM, spelling="ProgramFiles"):
    """A Windows resolver whose environment holds this ProgramFiles (None: unset). Records every file it probes."""
    environ = {"PATH": path}
    if program_files is not None:
        environ[spelling] = program_files
    probed = []
    resolver = windows_support.HostExecutables(
        windows=True, environ=environ, is_file=lambda candidate: probed.append(candidate) or candidate in files)
    resolver.probed = probed
    return resolver


@contextlib.contextmanager
def readiness_host(resolver, exists):
    """windows_check as on a Windows host: this resolver, this existence test, and subprocess.run recorded, not run."""
    calls, looked = [], []

    def run(args, **options):
        calls.append(list(args))
        return subprocess.CompletedProcess(args, 0, b"7.4.6\nStandard\nRemoteSigned\n", b"")

    def recorded(candidate):
        looked.append(candidate)
        return exists(candidate)
    with patch.object(windows_support, "HOST_EXECUTABLES", resolver), patch.object(subprocess, "run", run), \
            patch.object(windows_check.os.path, "exists", recorded):
        yield calls, looked


class PowerShellDiscoveryTests(unittest.TestCase):
    """Where the readiness checker and the test suites look for PowerShell 7 (windows_support.pwsh_candidates).

    The PATH candidate keeps host_executable's rule. The ProgramFiles fallback is used only when the variable is an
    explicitly absolute directory; otherwise it is dropped before any existence check or launch, so it can never be
    completed from the current directory. Portable: plain string decisions, an injected environment and a recorded
    subprocess.run (and, in one case, files planted in a disposable current directory).
    """

    def test_only_an_explicitly_absolute_program_files_is_a_directory(self):
        for name, value in REFUSED_PROGRAM_FILES.items():
            with self.subTest(name=name):
                self.assertIsNone(pwsh_host(value).environment_directory("ProgramFiles"))
        accepted = {PROGRAM_FILES: PROGRAM_FILES, PROGRAM_FILES + "\\": PROGRAM_FILES, "C:/Program Files": PROGRAM_FILES,
                    "D:\\Program Files (x86)\\Outils \u00f1 \u65e5\u672c": "D:\\Program Files (x86)\\Outils \u00f1 \u65e5\u672c",
                    r"\\server\share\Program Files": r"\\server\share\Program Files"}
        for value, directory in accepted.items():
            with self.subTest(value=value):
                self.assertEqual(pwsh_host(value).environment_directory("ProgramFiles"), directory)
                self.assertEqual(pwsh_host(value, spelling="PROGRAMFILES").environment_directory("ProgramFiles"), directory)
        # PATH entries and the fallback share one absoluteness test.
        for entry in ("", ".", "bin", "C:", "C:bin", r"\bin", "/bin", '"C:\\x"'):
            self.assertIsNone(windows_support.absolute_directory(entry), entry)
        self.assertEqual(windows_support.absolute_directory("C:/a b/"), r"C:\a b")

    def test_a_refused_program_files_contributes_no_candidate_and_nothing_is_probed_for_it(self):
        for name, value in REFUSED_PROGRAM_FILES.items():
            with self.subTest(name=name):
                resolver = pwsh_host(value)
                self.assertEqual(windows_support.pwsh_candidates(resolver), [])
                self.assertEqual(resolver.probed, [SYSTEM + r"\pwsh.exe"])   # the PATH search only

    def test_path_comes_first_then_an_absolute_program_files_and_existence_is_left_to_the_caller(self):
        tools = "D:\\Tools with spaces \u00f1"
        resolver = pwsh_host(PROGRAM_FILES, files={tools + r"\pwsh.exe"}, path=";".join([".", "", tools, SYSTEM]))
        self.assertEqual(windows_support.pwsh_candidates(resolver), [tools + r"\pwsh.exe", PWSH])
        self.assertEqual(resolver.probed, [tools + r"\pwsh.exe"])   # the fallback is not looked at here
        spaced = "E:\\Program Files with spaces"
        self.assertEqual(windows_support.pwsh_candidates(pwsh_host(spaced)), [spaced + r"\PowerShell\7\pwsh.exe"])
        # The same file by both routes is tried once.
        same = pwsh_host(PROGRAM_FILES, files={PWSH}, path=PROGRAM_FILES + r"\PowerShell\7")
        self.assertEqual(windows_support.pwsh_candidates(same), [PWSH])
        self.assertEqual(windows_support.pwsh_candidates(windows_support.HostExecutables(
            windows=False, environ={"PATH": "/usr/bin", "ProgramFiles": PROGRAM_FILES})), [])

    def test_no_refused_candidate_is_looked_up_or_started_by_the_readiness_checker(self):
        for name, value in REFUSED_PROGRAM_FILES.items():
            with self.subTest(name=name), readiness_host(pwsh_host(value), lambda candidate: True) as (calls, looked):
                self.assertEqual(windows_check.find_pwsh(), [])   # however much "exists"
                results = windows_check.check_powershell()
                self.assertEqual(looked, [])
                self.assertEqual(calls, [])
                self.assertEqual([(r.name, r.status, r.observed) for r in results if r.name == "pwsh"],
                                 [("pwsh", "FAIL", "pwsh was not found")])

    def test_an_absolute_program_files_is_checked_for_existence_then_for_its_version(self):
        with readiness_host(pwsh_host(PROGRAM_FILES), lambda candidate: False) as (calls, looked):
            self.assertEqual(windows_check.find_pwsh(), [])   # absent: nothing is started
            windows_check.check_powershell()
        self.assertEqual((set(looked), calls), ({PWSH}, []))
        with readiness_host(pwsh_host(PROGRAM_FILES), lambda candidate: candidate == PWSH) as (calls, looked):
            results = windows_check.check_powershell()
        self.assertEqual([call[0] for call in calls], [PWSH])
        self.assertEqual([(r.name, r.status) for r in results if r.area == "powershell"][0], ("pwsh", "PASS"))
        self.assertIn(PWSH + "; PowerShell 7.4.6", results[0].observed)

    def test_a_pwsh_planted_where_the_old_expansion_pointed_is_never_found_or_run(self):
        base = Path(fixture_paths.mkdtemp("safebrowse-pwsh-"))
        self.addCleanup(fixture_paths.remove_tree, base)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(base)
        for name in ("missing", "relative", "drive-relative", "unresolved placeholder"):
            value = REFUSED_PROGRAM_FILES[name]
            legacy = legacy_candidate(value)
            planted = Path(os.path.abspath(legacy))   # on POSIX one file whose name holds the backslashes
            if base.resolve() not in planted.resolve().parents:
                continue   # a drive-relative name on another drive than the fixture's: nothing to plant
            with self.subTest(name=name):
                planted.parent.mkdir(parents=True, exist_ok=True)
                planted.write_bytes(b"a marker, not a program\r\n")
                self.assertTrue(os.path.exists(legacy), "the planted file is where the old construction looked")
                with readiness_host(pwsh_host(value), os.path.exists) as (calls, looked):
                    self.assertEqual(windows_check.find_pwsh(), [])
                    windows_check.check_powershell()
                self.assertEqual((looked, calls), ([], []))

    def test_every_powershell_search_uses_the_one_rule(self):
        """The readiness checker and both test suites take their candidates from pwsh_candidates; nothing rebuilds
        the ProgramFiles path with expandvars or completes one from the current directory."""
        for relative, function in (("scripts/windows_check.py", "find_pwsh"), ("tests/test_wrappers.py", "find_pwsh"),
                                   ("tests/test_windows_support.py", "find_pwsh")):
            tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))
            body = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == function)
            names = {node.attr for node in ast.walk(body) if isinstance(node, ast.Attribute)}
            self.assertIn("pwsh_candidates", names, relative)
            self.assertNotIn("expandvars", names, relative)
        for path in sorted((ROOT / "scripts").glob("*.py")) + sorted((ROOT / "tests").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            calls = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "expandvars"]
            self.assertEqual(calls, [], f"{path.name} expands environment variables into a path")


class LaunchSiteTests(unittest.TestCase):
    """Every place a host program is started hands CreateProcess the resolved absolute path."""

    def assertStarted(self, calls, *expected):
        self.assertEqual([call[0] for call in calls], [list(argv) for argv in expected])

    def test_the_launcher_and_compose(self):
        root = Path(fixture_paths.mkdtemp("safebrowse-launch-"))
        self.addCleanup(fixture_paths.remove_tree, root)
        with windows_host() as (calls, _):
            host = safebrowse.Host(session=safebrowse.Session(root=root), environ={"PATH": "ignored"},
                                   platform=safebrowse.Platform())
            host.docker("info", capture=True)
            host.compose("version", capture=True)
            host.use_session("vpn")
            host.compose("up", "--detach", "two words", "", capture=True)
            host.script("network.py", "current", capture=True)
        self.assertStarted(
            calls, [DOCKER, "info"], [DOCKER, "compose", "-f", "docker-compose.yml", "version"],
            [DOCKER, "compose", "-f", "docker-compose.vpn.yml", "up", "--detach", "two words", ""],
            [sys.executable, str(root / "scripts" / "network.py"), "current"])
        self.assertTrue(all(call[1]["cwd"] == str(root) for call in calls))   # the child's directory, as before

    def test_the_windows_endpoint_selection(self):
        root = Path(fixture_paths.mkdtemp("safebrowse-launch-"))
        self.addCleanup(fixture_paths.remove_tree, root)
        with windows_host() as (calls, _):
            host = safebrowse.Host(session=safebrowse.Session(root=root), environ={}, platform=safebrowse.WindowsPlatform())
            with self.assertRaises(safebrowse.Fatal):   # the recorded CLI answers nothing useful: refused, after one call
                host.platform.select_endpoint(host)
        self.assertStarted(calls, [DOCKER, "context", "show"])

    def test_the_standalone_helpers(self):
        with windows_host() as (calls, _), contextlib.redirect_stdout(io.StringIO()):
            verify.run("docker", "version", "--format", "{{.Server.Version}}")
            verify.docker_json("inspect", "a b")
            verify.execute("id", input="x")
            network.docker("network", "ls", "--quiet")
            pin.resolve("alpine/socat", True)
            open_url.open_url("https://example.com/?a=1&b=two words", "browser name")
        self.assertStarted(
            calls, [DOCKER, "version", "--format", "{{.Server.Version}}"], [DOCKER, "inspect", "a b"],
            [DOCKER, "exec", "-i", "--user", "1000:1000", verify.DEFAULT.browser, "id"],
            [DOCKER, "network", "ls", "--quiet"], [DOCKER, "pull", "alpine/socat:latest"],
            [DOCKER, "image", "inspect", "alpine/socat:latest"],
            [DOCKER, "exec", "-i", "--user", "1000:1000", "browser name", "python3", "-c", open_url.OPEN_PROBE,
             "https://example.com/?a=1&b=two words"])
        self.assertEqual(calls[2][1]["input"], b"x")                      # UTF-8 bytes in, as before
        self.assertEqual(calls[5][1]["stdin"], subprocess.DEVNULL)
        self.assertEqual(calls[6][1]["timeout"], 25)

    def test_the_readiness_checker(self):
        with windows_host() as (calls, _):
            windows_check.bounded("docker", "version")
            windows_check.bounded("wsl.exe", "--list", "--verbose")
            self.assertIsNone(windows_check.bounded("powershell.exe", "-NoLogo"))   # not installed: not started
            self.assertEqual(windows_check.on_path("docker"), DOCKER)
            self.assertIsNone(windows_check.on_path("pwsh"))
            self.assertEqual(windows_check.find_pwsh(), [])
            self.assertIn("not on PATH", windows_check.describe_command("python"))
            results, _ = windows_check.check_docker(docker=lambda *args: None, environ={})
            self.assertIn(DOCKER, results[0].observed)
        self.assertStarted(calls, [DOCKER, "version"], [SYSTEM + r"\wsl.exe", "--list", "--verbose"])
        with windows_host(files=set()) as (calls, _):
            results, _ = windows_check.check_docker(environ={})
            self.assertEqual([(r.status, r.name) for r in results], [("FAIL", "cli")])
            self.assertIn("no absolute directory on PATH", results[0].observed)
        self.assertEqual(calls, [])

    def test_the_test_suite_boundaries(self):
        with windows_host() as (calls, _):
            fixture_paths.command("docker", "rm", "--force", "--volumes", "a name", env={"X": "1"})
            fixture_paths.icacls(r"C:\fixture dir", "/grant", "*S-1-5-32-545:(R)")
            host_baseline.docker({"X": "1"}, "info", "--format", "{{.ID}}")
            windows_smoke.host_listeners(1)
        self.assertStarted(
            calls, [DOCKER, "rm", "--force", "--volumes", "a name"],
            [SYSTEM + r"\icacls.exe", r"C:\fixture dir", "/grant", "*S-1-5-32-545:(R)"],
            [DOCKER, "info", "--format", "{{.ID}}"], [SYSTEM + r"\netstat.exe", "-a", "-n", "-o", "-p", "TCP"])
        self.assertEqual(calls[0][1]["env"], {"X": "1"})

    def test_no_host_launch_names_a_bare_program_or_asks_shutil_which(self):
        """Structural: no literal such as subprocess.run(["docker", ...]) is left where a host program starts.

        Code that runs inside containers lives in string literals and is not seen here.
        """
        files = sorted((ROOT / "scripts").glob("*.py")) + [ROOT / "tests" / name for name in (
            "fixture_paths.py", "windows_smoke.py", "host_baseline.py", "integration.py", "cli_integration.py",
            "integration_vpn.py", "vpn_capture.py")]
        found = []
        for path in files:
            for node in ast.walk(ast.parse(path.read_bytes().decode("utf-8"))):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                owner = getattr(node.func.value, "id", None)
                if owner == "shutil" and node.func.attr == "which":
                    found.append(f"{path.name}:{node.lineno} shutil.which")
                if owner != "subprocess" or node.func.attr not in ("run", "Popen", "call", "check_call", "check_output"):
                    continue
                first = node.args[0] if node.args else None
                elements = first.elts if isinstance(first, (ast.List, ast.Tuple)) else []
                head = elements[0] if elements else None
                if isinstance(head, ast.Constant) and isinstance(head.value, str) and "/" not in head.value \
                        and "\\" not in head.value:
                    found.append(f"{path.name}:{node.lineno} starts {head.value!r} by bare name")
        self.assertEqual(found, [])
        self.assertGreater(len(files), 12)

    def test_the_checkout_fixture_resolves_git_before_starting_it_on_windows(self):
        import test_launch
        git = SYSTEM + r"\git.exe"
        with windows_host(files={git}) as (calls, resolver), patch.object(test_launch, "WINDOWS", True), \
                patch.object(test_launch.ws, "HOST_EXECUTABLES", resolver), \
                patch.object(test_launch.WindowsCheckoutTests, "env", {}, create=True):
            self.assertEqual(test_launch.checkout_git(), git)
            test_launch.WindowsCheckoutTests.git(Path("fixture"), "status", "--porcelain")
        self.assertStarted(calls, [git, "status", "--porcelain"])

    def test_the_fixture_verifier_driver_uses_the_verifiers_runner(self):
        import integration_vpn
        self.assertNotIn("subprocess", integration_vpn.VERIFY_DRIVER)
        self.assertIn('verify.run("docker", "inspect"', integration_vpn.VERIFY_DRIVER)
        ast.parse(integration_vpn.VERIFY_DRIVER)


class MissingDockerTests(unittest.TestCase):
    """Without a docker.exe in an absolute PATH directory the launcher stops before it creates or contacts anything."""

    class WindowsLike(safebrowse.WindowsPlatform):
        def elevated(self):
            return False

        def require_host(self, host, command):
            return None

    def setUp(self):
        self.root = Path(fixture_paths.mkdtemp("safebrowse-nodocker-"))
        self.addCleanup(fixture_paths.remove_tree, self.root)
        (self.root / "gateway").mkdir()
        for name in safebrowse.SECURITY_INPUTS:
            shutil.copyfile(ROOT / name, self.root / name)
        self.before = sorted(path.name for path in self.root.iterdir())

    def launch(self, *arguments, platform=None):
        output = io.StringIO()
        with windows_host(files=set(), path=";".join(["", ".", "bin", r"C:\empty"])) as (calls, resolver), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            host = safebrowse.Host(session=safebrowse.Session(root=self.root), environ={"PATH": "unused"},
                                   platform=platform or self.WindowsLike(), euid=lambda: 1000)
            code = safebrowse.main(list(arguments), host=host)
        return code, output.getvalue(), calls, resolver

    def test_run_stop_logs_and_verify_refuse_and_leave_nothing(self):
        for arguments in (("run",), ("run", "--fresh", "--direct"), ("stop",), ("logs",), ("verify",)):
            with self.subTest(arguments=arguments):
                code, output, calls, resolver = self.launch(*arguments)
                self.assertEqual(code, 1, output)
                self.assertIn("docker.exe was not found in any absolute directory on PATH", output)
                self.assertIn("No Docker daemon was contacted and nothing was changed", output)
                self.assertEqual(calls, [], "a process was started")
                self.assertEqual(resolver.probed, [r"C:\empty\docker.exe"])   # never a relative candidate
                self.assertEqual(sorted(path.name for path in self.root.iterdir()), self.before)   # no .env, no .runtime

    def test_a_later_launch_site_reports_the_same_rule(self):
        with windows_host(files=set()) as (calls, _):
            host = safebrowse.Host(session=safebrowse.Session(root=self.root), environ={}, platform=safebrowse.Platform())
            with self.assertRaises(safebrowse.Fatal) as caught:
                host.docker("info", capture=True)
        self.assertIn("docker.exe was not found in any absolute directory on PATH", str(caught.exception))
        self.assertEqual(calls, [])

    def test_help_and_validation_need_no_docker(self):
        with windows_host(files=set()) as (calls, resolver):
            for arguments in (["--help"], ["run", "--help"], ["stop", "--help"]):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(safebrowse.main(arguments, host=safebrowse.Host(
                        session=safebrowse.Session(root=self.root), environ={}, platform=self.WindowsLike())), 0)
            self.assertEqual(open_url.validate_url("https://example.com/"), "https://example.com/")
            self.assertEqual(pin.inventory(ROOT)[1], [])
        self.assertEqual((calls, resolver.probed), ([], []))


class Cli:
    """A model of how the docker CLI selects its endpoint, and a record of everything asked of it.

    DOCKER_HOST overrides every context (the CLI then reports the context "default", whose endpoint is
    DOCKER_HOST); otherwise DOCKER_CONTEXT selects, otherwise the stored current context.
    """

    def __init__(self, contexts, current):
        self.contexts, self.current, self.calls = dict(contexts), current, []

    def selected(self, env):
        return "default" if env.get("DOCKER_HOST") else env.get("DOCKER_CONTEXT") or self.current

    def endpoint(self, env, name=None):
        name = name or self.selected(env)
        return env["DOCKER_HOST"] if name == "default" and env.get("DOCKER_HOST") else self.contexts.get(name)

    def command(self, program, *args, env=None, check=True, **_):
        """Stands in for fixture_paths.command during endpoint selection: context metadata only."""
        self.calls.append(args)
        if args == ("context", "show"):
            return subprocess.CompletedProcess(args, 0, self.selected(env) + "\n", "")
        if args[:2] == ("context", "inspect"):
            host = self.endpoint(env, args[-1])
            return subprocess.CompletedProcess(args, 0 if host else 1, json.dumps(host) if host else "", "")
        raise AssertionError(f"a daemon command ran before the endpoint was established: {args}")


class SmokeEndpointTests(unittest.TestCase):
    """tests/windows_smoke.py reaches Docker only through the local named pipe it established and pinned."""

    LOCAL = {"desktop-linux": PIPE, "default": "npipe:////./pipe/docker_engine", "remote": "tcp://203.0.113.5:2376",
             "over-ssh": "ssh://user@203.0.113.6", "other-machine": "npipe:////server/pipe/docker_engine"}

    def setUp(self):
        self.addCleanup(setattr, windows_smoke, "ENVIRONMENT", None)
        windows_smoke.ENVIRONMENT = None

    @contextlib.contextmanager
    def host(self, current="desktop-linux", **selectors):
        cli = Cli(self.LOCAL, current)
        environ = dict({"PATH": DOCKER_DIRECTORY, "USERPROFILE": r"C:\Users\someone"}, **selectors)
        with windows_host() as (calls, _), patch.object(fixture_paths, "WINDOWS", True), \
                patch.object(fixture_paths, "command", cli.command), patch.dict(os.environ, environ, clear=True):
            yield cli, calls

    def assertReachesOnlyThePipe(self, cli, calls):
        self.assertTrue(calls)
        for argv, options in calls:
            self.assertEqual(argv[0], DOCKER)
            env = options["env"]
            self.assertEqual(env.get("DOCKER_HOST"), PIPE)
            self.assertNotIn("DOCKER_CONTEXT", env)
            self.assertEqual(cli.endpoint(env), PIPE)   # where the modelled CLI would connect with this environment

    def test_a_local_endpoint_is_pinned_for_every_later_call(self):
        with self.host() as (cli, calls):
            summary = windows_smoke.pin_endpoint()
            self.assertIn("dockerDesktopLinuxEngine", summary)
            self.assertEqual(cli.calls, [("context", "show"),
                                         ("context", "inspect", "--format", "{{json .Endpoints.docker.Host}}", "desktop-linux")])
            self.assertEqual(calls, [])   # nothing but context metadata was asked before the decision
            windows_smoke.docker("version", "--format", "{{.Server.Os}}")
            windows_smoke.docker("pull", "--quiet", "image", timeout=600)
            fixture = windows_smoke.Fixture("token", "image")
            with patch.object(windows_smoke.Fixture, "create", lambda self, name, *args: "0" * 64):
                for text in (False, True):
                    with contextlib.suppress(ValueError):   # the recorded answer is not a hex dump
                        windows_smoke.stdin_round_trip(fixture, "stdin", b"payload\n", text=text)
            fixture.containers.append("0" * 64)
            with contextlib.redirect_stdout(io.StringIO()):
                fixture.cleanup(windows_smoke.Report())   # the labelled container is removed, then checked by label
            self.assertEqual([argv[1] for argv, _ in calls],
                             ["version", "pull", "start", "start", "inspect", "rm", "ps"])
            self.assertEqual(calls[2][0][1:], ["start", "--attach", "--interactive", "0" * 64])
            self.assertEqual(calls[2][1]["input"], b"payload\n")
            self.assertReachesOnlyThePipe(cli, calls)

    def test_a_context_switched_after_pinning_does_not_redirect_the_run(self):
        with self.host() as (cli, calls):
            windows_smoke.pin_endpoint()
            cli.current = "remote"                              # docker context use remote, from another window
            os.environ["DOCKER_CONTEXT"] = "over-ssh"           # and this process's own environment changed
            os.environ.pop("DOCKER_HOST", None)
            windows_smoke.docker("image", "inspect", "image", check=False)
            windows_smoke.docker("rm", "--force", "--volumes", "0" * 64, check=False)
            self.assertReachesOnlyThePipe(cli, calls)

    def test_a_docker_host_naming_the_local_pipe_is_accepted(self):
        with self.host(current="remote", DOCKER_HOST=PIPE) as (cli, calls):
            windows_smoke.pin_endpoint()
            windows_smoke.docker("version")
            self.assertReachesOnlyThePipe(cli, calls)

    def test_remote_endpoints_and_conflicting_selectors_are_refused_before_any_daemon_call(self):
        cases = {
            "the selected context is remote (tcp)": ("remote", {}),
            "the selected context is remote (ssh)": ("over-ssh", {}),
            "the selected context is a pipe on another machine": ("other-machine", {}),
            "DOCKER_HOST is remote": ("desktop-linux", {"DOCKER_HOST": "tcp://203.0.113.5:2376"}),
            "DOCKER_CONTEXT is remote": ("desktop-linux", {"DOCKER_CONTEXT": "remote"}),
            "DOCKER_CONTEXT is unknown": ("desktop-linux", {"DOCKER_CONTEXT": "no-such-context"}),
            "DOCKER_HOST is local but DOCKER_CONTEXT names another endpoint":
                ("desktop-linux", {"DOCKER_HOST": PIPE, "DOCKER_CONTEXT": "remote"}),
            "DOCKER_HOST and DOCKER_CONTEXT name different local pipes":
                ("desktop-linux", {"DOCKER_HOST": "npipe:////./pipe/docker_engine", "DOCKER_CONTEXT": "desktop-linux"}),
            "DOCKER_HOST is remote and DOCKER_CONTEXT is local":
                ("desktop-linux", {"DOCKER_HOST": "ssh://user@203.0.113.6", "DOCKER_CONTEXT": "desktop-linux"}),
        }
        for label, (current, selectors) in cases.items():
            with self.subTest(label), self.host(current, **selectors) as (cli, calls):
                with self.assertRaises(RuntimeError) as caught:
                    windows_smoke.pin_endpoint()
                self.assertIn("no fixture was started", str(caught.exception))
                self.assertNotIn("203.0.113", str(caught.exception))        # a refused address is not repeated
                self.assertIsNone(windows_smoke.ENVIRONMENT)
                self.assertTrue(all(call[0] == "context" for call in cli.calls), cli.calls)
                # Nothing can be started afterwards either: not a query, a pull, a creation or a removal.
                for later in (("version",), ("image", "inspect", "x"), ("pull", "x"), ("create", "x"), ("rm", "x")):
                    self.assertRaises(RuntimeError, windows_smoke.docker, *later)
                fixture = windows_smoke.Fixture("token", "image")
                self.assertRaises(RuntimeError, windows_smoke.stdin_round_trip, fixture, "stdin", b"x", False)
                self.assertEqual(calls, [], "a Docker command was started after the refusal")

    def test_a_refused_endpoint_clears_an_earlier_pin(self):
        with self.host() as (cli, calls):
            windows_smoke.pin_endpoint()
            cli.current = "remote"
            os.environ.pop("DOCKER_HOST", None)   # as a fresh process would be
            self.assertRaises(RuntimeError, windows_smoke.pin_endpoint)
            self.assertRaises(RuntimeError, windows_smoke.docker, "version")
            self.assertEqual(calls, [])

    def test_the_smoke_test_itself_stops_at_a_remote_endpoint(self):
        with self.host("remote") as (cli, calls), patch.object(sys, "platform", "win32"), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertRaises(RuntimeError, windows_smoke.main)
            self.assertTrue(all(call[0] == "context" for call in cli.calls), cli.calls)
            self.assertEqual(calls, [])

    def test_the_first_docker_call_of_the_smoke_test_comes_after_the_pin(self):
        tree = ast.parse((ROOT / "tests" / "windows_smoke.py").read_bytes().decode("utf-8"))
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        names = [(node.lineno, node.func.id) for node in ast.walk(main)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                 and node.func.id in ("pin_endpoint", "docker", "pinned_helper_image", "Fixture", "stdin_round_trip")]
        self.assertEqual(min(names)[1], "pin_endpoint", sorted(names)[:3])
        # And no Docker command is started anywhere in the file except through start().
        starts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Attribute) and getattr(node.func.value, "id", "") == "subprocess"
                  and node.func.attr == "run" and "docker" in ast.unparse(node.args[0])]
        self.assertEqual(len(starts), 1)


@unittest.skipUnless(WINDOWS, "native Windows process creation")
class NativeExecutableSelectionTests(unittest.TestCase):
    """Real files and real processes: a marker in the current directory is neither chosen nor run.

    The program under an absolute PATH entry is a copy of whoami.exe, which is harmless; the file
    planted in the current directory is not a program at all, so starting it could only fail.
    """

    def setUp(self):
        self.base = Path(fixture_paths.mkdtemp("safebrowse-exe-"))
        self.addCleanup(fixture_paths.remove_tree, self.base)
        self.system = os.path.join(os.environ["SystemRoot"], "System32")
        self.tools = self.base / "tools with spaces \u00f1 \u65e5\u672c"
        self.tools.mkdir()
        shutil.copyfile(os.path.join(self.system, "whoami.exe"), self.tools / "docker.exe")
        self.planted = self.base / "current directory"
        (self.planted / "relative").mkdir(parents=True)
        for marker in (self.planted / "docker.exe", self.planted / "relative" / "docker.exe"):
            marker.write_bytes(b"a marker, not a program\r\n")
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.planted)

    def resolver(self, *entries):
        return windows_support.HostExecutables(environ={"PATH": ";".join(entries)})

    def test_the_absolute_path_entry_is_chosen_and_is_what_runs(self):
        resolver = self.resolver("", ".", "relative", str(self.tools), self.system)
        chosen = resolver.resolve("docker")
        self.assertEqual(os.path.normcase(chosen), os.path.normcase(str(self.tools / "docker.exe")))
        expected = subprocess.run([resolver.resolve("whoami")], capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
        result = subprocess.run([chosen], capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
        self.assertEqual((result.returncode, result.stdout), (0, expected.stdout))
        self.assertTrue(expected.stdout.strip())

    def test_without_an_absolute_entry_the_planted_file_is_not_found(self):
        for entries in (("", ".", "relative"), (".",), ("",), ("relative",)):
            with self.subTest(entries=entries), self.assertRaises(windows_support.ExecutableNotFoundError):
                self.resolver(*entries).resolve("docker")

    def test_resolution_survives_a_change_of_directory_and_of_path(self):
        environ = {"PATH": ";".join([str(self.tools), self.system])}
        resolver = windows_support.HostExecutables(environ=environ)
        chosen = resolver.resolve("docker")
        os.chdir(self.planted / "relative")
        environ["PATH"] = "."
        self.assertEqual(resolver.resolve("docker"), chosen)
        self.assertEqual(subprocess.run([resolver.resolve("docker")], capture_output=True, stdin=subprocess.DEVNULL,
                                        timeout=30).returncode, 0)

    def test_program_files_decides_the_fallback_and_a_planted_relative_pwsh_is_never_chosen(self):
        for relative in ("%ProgramFiles%", "relative", "Program Files"):
            marker = self.planted / relative / "PowerShell" / "7" / "pwsh.exe"
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.write_bytes(b"a marker, not a program\r\n")
        for value in (None, "", "relative", "Program Files", "%ProgramFiles%", "C:relative", "\\relative"):
            environ = {"PATH": self.system} if value is None else {"PATH": self.system, "ProgramFiles": value}
            with self.subTest(value=value):
                self.assertEqual(windows_support.pwsh_candidates(windows_support.HostExecutables(environ=environ)), [])
        program_files = self.base / "program files \u00f1 \u65e5\u672c"
        (program_files / "PowerShell" / "7").mkdir(parents=True)
        shutil.copyfile(os.path.join(self.system, "whoami.exe"), program_files / "PowerShell" / "7" / "pwsh.exe")
        resolver = windows_support.HostExecutables(environ={"PATH": self.system, "ProgramFiles": str(program_files)})
        candidates = windows_support.pwsh_candidates(resolver)
        self.assertEqual([os.path.normcase(c) for c in candidates],
                         [os.path.normcase(str(program_files / "PowerShell" / "7" / "pwsh.exe"))])
        expected = subprocess.run([resolver.resolve("whoami")], capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
        result = subprocess.run(candidates, capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
        self.assertEqual((result.returncode, result.stdout), (0, expected.stdout))

    def test_the_process_wide_resolver_finds_system_tools(self):
        for tool in ("icacls", "netstat", "tasklist"):
            path = windows_support.host_executable(tool)
            self.assertTrue(os.path.isabs(path) and os.path.isfile(path), path)
            self.assertNotEqual(os.path.normcase(os.path.dirname(path)), os.path.normcase(os.getcwd()))


if __name__ == "__main__":
    unittest.main()
