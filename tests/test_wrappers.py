"""Smoke tests for the shell wrappers. The launcher itself is tested in test_launch.py."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
WRAPPERS = ('run', 'stop', 'verify', 'logs', 'pin')
BASH = shutil.which('bash') if os.name == 'posix' else None  # never discover or start WSL's bash on Windows
# Stands in for scripts/safebrowse.py: records exactly what the wrapper passed on.
STUB = '''import json, os, sys
with open(os.environ["WRAPPER_LOG"], "w") as f:
    json.dump(sys.argv[1:], f)
sys.exit(int(os.environ.get("WRAPPER_EXIT", "0")))
'''
AWKWARD = ['--url', 'https://example.com/?x=$(id);&quote="hello"&backtick=`id`', 'two words', '', '*', "it's", '-n', '\\']


@unittest.skipUnless(BASH and os.name == 'posix', 'the wrappers are Bash scripts')
class WrapperTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(tempfile.mkdtemp(prefix='safebrowse wrappers '))
        self.addCleanup(shutil.rmtree, self.temp, True)
        self.root = self.temp / 'check out (copy)'
        (self.root / 'scripts').mkdir(parents=True)
        for name in WRAPPERS:
            shutil.copy(ROOT / (name + '.sh'), self.root / (name + '.sh'))
        (self.root / 'scripts/safebrowse.py').write_text(STUB, encoding="utf-8", newline="\n")
        self.elsewhere = self.temp / 'another directory'
        self.elsewhere.mkdir()
        # Any Docker use by a wrapper smoke test is a failure, not a real action.
        self.bin = self.temp / 'bin'
        self.bin.mkdir()
        (self.bin / 'docker').write_text('#!/bin/sh\necho called >> "$DOCKER_LOG"\nexit 97\n', encoding="utf-8", newline="\n")
        (self.bin / 'docker').chmod(0o755)
        self.env = dict(os.environ, WRAPPER_LOG=str(self.temp / 'arguments.json'), DOCKER_LOG=str(self.temp / 'docker.log'),
                        PATH=str(self.bin) + os.pathsep + os.environ['PATH'])
        self.env.pop('WRAPPER_EXIT', None)

    def forwarded(self, script, *args, cwd=None, **env):
        result = subprocess.run([str(script), *args], cwd=str(cwd or self.elsewhere), env=dict(self.env, **env),
                                capture_output=True, text=True, timeout=30)
        log = Path(self.env['WRAPPER_LOG'])
        arguments = json.loads(log.read_text(encoding="utf-8")) if log.exists() else None
        log.unlink() if log.exists() else None
        return result, arguments

    def test_arguments_and_exit_status_pass_through_unchanged(self):
        for name in WRAPPERS:
            for code in (0, 1, 2, 7):
                with self.subTest(wrapper=name, code=code):
                    result, arguments = self.forwarded(self.root / (name + '.sh'), *AWKWARD, WRAPPER_EXIT=str(code))
                    self.assertEqual(arguments, [name] + AWKWARD)
                    self.assertEqual(result.returncode, code, result.stderr)

    def test_wrappers_work_through_relative_paths_and_bash(self):
        for command, cwd in (([BASH, 'run.sh'], self.root), (['./run.sh'], self.root),
                             ([BASH, '../check out (copy)/run.sh'], self.elsewhere)):
            with self.subTest(command=command):
                result = subprocess.run(command + ['--fresh'], cwd=str(cwd), env=self.env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(Path(self.env['WRAPPER_LOG']).read_text(encoding="utf-8")), ['run', '--fresh'])

    def test_missing_python_is_an_actionable_error(self):
        empty = self.temp / 'empty'
        empty.mkdir()
        for name in WRAPPERS:
            with self.subTest(wrapper=name):
                result = subprocess.run([BASH, str(self.root / (name + '.sh'))], env=dict(self.env, PATH=str(empty)),
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertIn('python3 was not found', result.stderr)
                self.assertIn('Install Python 3.12 or newer', result.stderr)
                self.assertFalse(Path(self.env['WRAPPER_LOG']).exists())

    def test_committed_wrappers_are_executable_and_parse(self):
        for name in WRAPPERS:
            with self.subTest(wrapper=name):
                path = ROOT / (name + '.sh')
                self.assertTrue(os.access(path, os.X_OK))
                self.assertEqual(subprocess.run([BASH, '-n', str(path)], capture_output=True).returncode, 0)

    def test_real_help_needs_no_docker_from_any_directory(self):
        for name, expected in (('run', '--resume'), ('pin', '--refresh'), ('verify', '--wait-browser'),
                               ('stop', 'Usage:'), ('logs', 'Usage:')):
            with self.subTest(wrapper=name):
                result = subprocess.run([str(ROOT / (name + '.sh')), '--help'], cwd=str(self.elsewhere), env=self.env,
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected, result.stdout)
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/safebrowse.py'), 'run', '--help'],
                                cwd=str(self.elsewhere), env=self.env, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(Path(self.env['DOCKER_LOG']).exists())

    def test_real_argument_errors_exit_1_without_docker(self):
        for name, args in (('run', ['--fresh', '--resume']), ('run', ['--url', 'file:///etc/passwd']),
                           ('logs', ['0']), ('stop', ['now'])):
            with self.subTest(wrapper=name, args=args):
                result = subprocess.run([str(ROOT / (name + '.sh')), *args], cwd=str(self.elsewhere), env=self.env,
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 1)
        self.assertFalse(Path(self.env['DOCKER_LOG']).exists())


def on_path(name):
    """Where a host tool named without a directory is started from, or None.

    On Windows this is the launcher's own rule (windows_support.host_executable): an absolute
    directory on PATH, never the current directory, which shutil.which and CreateProcess search first.
    """
    if sys.platform != 'win32':
        return shutil.which(name)
    if str(ROOT / 'scripts') not in sys.path:
        sys.path.insert(0, str(ROOT / 'scripts'))
    import windows_support
    try:
        return windows_support.host_executable(name)
    except windows_support.ExecutableNotFoundError:
        return None


def find_pwsh():
    """PowerShell 7.3+ for running safebrowse.ps1, or None.

    The candidates are the launcher's own (windows_support.pwsh_candidates): absolute paths only, so a missing or
    relative ProgramFiles never names a pwsh.exe under the current directory.
    """
    if str(ROOT / 'scripts') not in sys.path:
        sys.path.insert(0, str(ROOT / 'scripts'))
    import windows_support
    for candidate in windows_support.pwsh_candidates():
        try:
            result = subprocess.run([candidate, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
                                     '$PSVersionTable.PSVersion.ToString()'], capture_output=True, timeout=60,
                                    stdin=subprocess.DEVNULL)
        except OSError:
            continue
        version = result.stdout.decode('utf-8', 'replace').strip().split('.')
        if result.returncode == 0 and len(version) >= 2 and version[0].isdigit() and version[1].isdigit() \
                and (int(version[0]), int(version[1])) >= (7, 3):
            return candidate
    return None


@unittest.skipUnless(sys.platform == 'win32', 'native Windows command lines')
class NativeCommandLineTests(unittest.TestCase):
    """The real scripts/safebrowse.py and safebrowse.ps1, run as processes on Windows, with no Docker on PATH.

    Nothing here can start, stop or change a session: Docker is unreachable, so each case shows
    what the real command line does before (or instead of) contacting Docker.
    """
    FILES = ('safebrowse.ps1', 'compose.services.yml', 'docker-compose.yml', 'docker-compose.vpn.yml', 'PINS.txt',
             'Dockerfile', 'gateway/squid.conf', 'gateway/blocklist.txt', 'security/gluetun-auth.toml',
             'security/seccomp-firefox.json', 'policies/firefox-policies.json')

    @classmethod
    def setUpClass(cls):
        sys.path[:0] = [str(ROOT / 'tests')]
        import fixture_paths
        cls.pwsh = find_pwsh()
        cls.base = Path(fixture_paths.mkdtemp('safebrowse-cli-'))
        cls.addClassCleanup(fixture_paths.remove_tree, cls.base)
        cls.root = cls.base / 'check out \u00f1 \u65e5\u672c'
        cls.root.mkdir()
        for name in cls.FILES + tuple('scripts/' + path.name for path in (ROOT / 'scripts').glob('*.py')):
            (cls.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, cls.root / name)
        cls.elsewhere = cls.base / 'another directory'
        cls.elsewhere.mkdir()
        # Every command below runs with this directory as its current directory. The file is not a
        # program: CreateProcess, which searches the current directory before PATH for a bare name,
        # could only fail on it. The launcher must never look at it.
        (cls.elsewhere / 'docker.exe').write_bytes(b'a marker, not a program\r\n')
        empty = cls.base / 'no docker here'
        empty.mkdir()
        cls.tools = cls.base / 'tools with spaces \u00f1 \u65e5\u672c'
        cls.tools.mkdir()
        system = os.path.join(os.environ['SystemRoot'], 'System32')
        cls.env = {key: value for key, value in os.environ.items() if not key.startswith(('DOCKER_', 'COMPOSE_'))}
        cls.env.update(PATH=os.pathsep.join([str(empty), system]), SAFEBROWSE_PYTHON=sys.executable)

    def python(self, *args, **env):
        return subprocess.run([sys.executable, str(self.root / 'scripts/safebrowse.py'), *args], cwd=str(self.elsewhere),
                              env=dict(self.env, **env), capture_output=True, stdin=subprocess.DEVNULL, timeout=120)

    def wrapper(self, *args, **env):
        if not self.pwsh:
            self.skipTest('NOT VERIFIED: PowerShell 7.3+ is not available')
        return subprocess.run([self.pwsh, '-NoLogo', '-NoProfile', '-NonInteractive', '-File',
                               str(self.root / 'safebrowse.ps1'), *args], cwd=str(self.elsewhere),
                              env=dict(self.env, **env), capture_output=True, stdin=subprocess.DEVNULL, timeout=120)

    def assertNothingCreated(self):
        self.assertEqual(sorted(path.name for path in self.root.iterdir()),
                         sorted({name.split('/')[0] for name in self.FILES} | {'scripts'}))

    def test_help_needs_no_docker_and_names_windows_commands(self):
        for invoke in (self.python, self.wrapper):
            for args, expected in ((('--help',), r'.\safebrowse.ps1 <command>'), (('run', '--help'), '--vpn-config PATH'),
                                   (('stop', '--help'), 'Usage:'), (('logs', '--help'), 'Usage:'),
                                   (('verify', '--help'), '--wait-browser'), (('pin', '--help'), '--refresh')):
                with self.subTest(command=invoke.__name__, args=args):
                    result = invoke(*args)
                    output = result.stdout.decode('utf-8')
                    self.assertEqual(result.returncode, 0, result.stderr.decode('utf-8', 'replace'))
                    self.assertIn(expected, output)
                    self.assertNotIn('./run.sh', output)
        self.assertNothingCreated()

    def test_argument_errors_exit_1_and_change_nothing(self):
        for args in (('run', '--fresh', '--resume'), ('run', '--url', 'file:///C:/Windows/win.ini'), ('logs', '0'),
                     ('stop', 'now'), ('run', '--allow-private-endpoint'), ('run', '--vpn', 'mullvad', '--private'),
                     ('run', '--vpn-config', r'C:\nowhere.conf'), ('nonsense',)):
            for invoke in (self.python, self.wrapper):
                with self.subTest(command=invoke.__name__, args=args):
                    result = invoke(*args)
                    self.assertEqual(result.returncode, 1)
                    self.assertNotIn('Traceback', result.stderr.decode('utf-8', 'replace'))
        self.assertNothingCreated()

    def test_without_an_established_docker_endpoint_nothing_is_created_or_contacted(self):
        import windows_support
        elevated = windows_support.token_elevated()   # hosted CI runners, for example, run elevated
        for invoke in (self.python, self.wrapper):
            for env in ({}, {'DOCKER_HOST': 'tcp://203.0.113.5:2376'}, {'DOCKER_CONTEXT': 'remote'}):
                for args in (('run',), ('run', '--fresh', '--direct'), ('stop',), ('logs',), ('verify',)):
                    with self.subTest(command=invoke.__name__, env=env, args=args):
                        result = invoke(*args, **env)
                        stderr = result.stderr.decode('utf-8', 'replace')
                        self.assertEqual(result.returncode, 1, stderr)
                        if elevated and args[0] == 'run':
                            self.assertIn("do not run 'run' elevated", stderr)
                        else:
                            self.assertIn('No Docker daemon was contacted and nothing was changed', stderr)
                            # The docker.exe in the current directory was not chosen and not started:
                            # starting it would have read "could not be run" instead.
                            self.assertIn('docker.exe was not found in any absolute directory on PATH', stderr)
                            self.assertNotIn('could not be run', stderr)
                        self.assertNotIn('203.0.113.5', stderr)
        self.assertNothingCreated()   # no .env, no .runtime

    def test_docker_is_started_from_the_absolute_path_entry_not_the_current_directory(self):
        # A harmless stand-in for Docker under an absolute PATH entry with spaces and non-ASCII
        # characters: a copy of whoami.exe, which rejects Docker's arguments and exits non-zero.
        # PATH also carries the entries that could stand for the current directory.
        system = os.path.join(os.environ['SystemRoot'], 'System32')
        shutil.copyfile(os.path.join(system, 'whoami.exe'), self.tools / 'docker.exe')
        self.addCleanup((self.tools / 'docker.exe').unlink)
        path = os.pathsep.join(['', '.', 'relative', str(self.tools), system])
        for invoke in (self.python, self.wrapper):
            for args in (('stop',), ('logs',), ('verify',)):
                with self.subTest(command=invoke.__name__, args=args):
                    result = invoke(*args, PATH=path)
                    stderr = result.stderr.decode('utf-8', 'replace')
                    self.assertEqual(result.returncode, 1, stderr)
                    self.assertIn('No Docker daemon was contacted and nothing was changed', stderr)
                    # The stand-in ran and answered: neither "not found" nor a failure to start the marker.
                    self.assertIn('docker context show exited with status', stderr)
                    self.assertNotIn('was not found', stderr)
                    self.assertNotIn('could not be run', stderr)
        self.assertNothingCreated()

    def test_the_wrapper_runs_the_launcher_from_another_directory_and_keeps_its_status(self):
        result = self.wrapper('pin', '--help')
        self.assertEqual(result.returncode, 0)
        self.assertIn('--refresh', result.stdout.decode('utf-8'))
        result = self.wrapper('logs', 'x')
        self.assertEqual(result.returncode, 1)
        self.assertIn(r'.\safebrowse.ps1 logs', result.stderr.decode('utf-8'))

    def test_fixture_settings_are_not_reachable_from_the_command_line_or_environment(self):
        source = (ROOT / 'scripts/safebrowse.py').read_text(encoding='utf-8')
        for name in ('private_vpn_endpoint', 'fixture_services'):
            uses = [line.strip() for line in source.splitlines() if name in line]
            self.assertTrue(all('host.session.' + name in line or line.startswith((name, '#')) or 'Session' in line
                                for line in uses), uses)
        self.assertNotIn('environ.get("SAFEBROWSE', source)
        self.assertNotIn("environ.get('SAFEBROWSE", source)


WORKFLOW = ROOT / '.github/workflows/checks.yml'
EXIT_CHECK = 'if ($LASTEXITCODE) { exit $LASTEXITCODE }'


def pwsh_steps():
    """(name, body lines) for every `shell: pwsh` step in checks.yml, read without a YAML library."""
    lines, steps = WORKFLOW.read_text(encoding='utf-8').splitlines(), []
    for index, line in enumerate(lines):
        if line.strip() == 'shell: pwsh':
            name = next(lines[j].split('name:', 1)[1].strip() for j in range(index, -1, -1) if '- name:' in lines[j])
            start = next(j for j in range(index, len(lines)) if lines[j].strip() == 'run: |') + 1
            indent = len(lines[start]) - len(lines[start].lstrip())
            body = []
            for text in lines[start:]:
                if text.strip() and len(text) - len(text.lstrip()) < indent:
                    break
                body.append(text[indent:])
            steps.append((name, [text for text in body if text.strip()]))
    return steps


class WorkflowExitStatusTests(unittest.TestCase):
    """GitHub runs a pwsh step with $ErrorActionPreference = 'stop', which does not stop on a failing native
    command, and exits with the status of the last command only. A failure must not be hidden by a later success."""

    def test_every_native_command_in_a_pwsh_step_is_followed_by_an_exit_status_check(self):
        steps = pwsh_steps()
        self.assertGreaterEqual(len(steps), 2)
        for name, body in steps:
            with self.subTest(step=name):
                if 'diagnostic only' in name:          # deliberately never fails the job; says so in its name
                    self.assertEqual(body[-1], 'exit 0')
                    continue
                commands = [index for index, text in enumerate(body) if not text.startswith(('if (', 'exit', '#'))]
                self.assertTrue(commands)
                for index in commands:
                    self.assertLess(index + 1, len(body), f'{body[index]!r} is the last line without a check')
                    self.assertEqual(body[index + 1], EXIT_CHECK, f'no exit status check after {body[index]!r}')

    def test_the_native_linux_baseline_gate_stays_last_and_always_runs(self):
        text = WORKFLOW.read_text(encoding='utf-8')
        integration = text.split('\n  integration:\n', 1)[1]
        last = integration.rsplit('- name:', 1)[1]
        self.assertIn('if: always()', last)
        self.assertIn('run: python3 tests/host_baseline.py --require-linux-baseline', last)
        self.assertNotIn('continue-on-error', text)

    def test_capture_evidence_is_uploaded_whatever_the_suites_did_and_changes_no_result(self):
        text = WORKFLOW.read_text(encoding='utf-8')
        integration = text.split('\n  integration:\n', 1)[1]
        steps = ['- name:' + step for step in integration.split('- name:')[1:]]
        names = [step.splitlines()[0] for step in steps]
        suite = names.index('- name: Real launcher in VPN mode against a controlled WireGuard peer')
        marker = names.index('- name: Note when the VPN suite left no capture record')
        upload = names.index('- name: Upload VPN capture diagnostics')
        # After the suite that writes it, before the baseline gate, which stays last.
        self.assertEqual((marker, upload, len(steps) - 1), (suite + 1, suite + 2, suite + 3))
        directory = '${{ runner.temp }}/safebrowse-vpn-diagnostics'
        self.assertIn(f'SAFEBROWSE_VPN_DIAGNOSTICS_DIR: {directory}\n        run: python3 tests/integration_vpn.py', steps[suite])
        self.assertNotIn('if:', steps[suite])                       # the suite's own failure propagates as before
        for step in (steps[marker], steps[upload]):
            self.assertIn('if: always()', step)
            self.assertIn(directory, step)
        self.assertIn('NOT-RUN.txt', steps[marker])                 # missing evidence is said to be missing
        self.assertIn('if-no-files-found: error', steps[upload])
        self.assertIn('name: vpn-capture-diagnostics-${{ github.run_id }}-${{ github.run_attempt }}', steps[upload])
        self.assertRegex(steps[upload], r'uses: actions/upload-artifact@[0-9a-f]{40} # v\d')
        for action in re.findall(r'uses: (\S+)', text):             # every action stays pinned to a full commit
            self.assertRegex(action, r'^actions/[a-z-]+@[0-9a-f]{40}$')
        self.assertNotIn('SAFEBROWSE_VPN_DIAGNOSTICS_DIR', text.split('\n  integration:\n', 1)[0])

    @unittest.skipUnless(on_path('pwsh'), 'needs PowerShell 7 (pwsh) to run the step as GitHub does')
    def test_a_failing_first_command_fails_the_windows_step_as_github_runs_it(self):
        name, body = next(step for step in pwsh_steps() if step[0].startswith('Offline failure-path regressions'))
        script = '\n'.join(body)
        self.assertIn("sys.platform == 'win32'", script)
        # As on a runner whose interpreter is not native CPython: the assertion fails; a later command succeeds.
        script = script.replace("sys.platform == 'win32'", "sys.platform == 'forced-failure'")
        script = script.replace('python -m unittest discover -s tests -v', 'python -c "pass"')
        sys.path[:0] = [str(ROOT / 'tests')]
        import fixture_paths
        with fixture_paths.TemporaryDirectory() as directory:   # private on Windows: a script is run from it
            path = Path(directory, 'step.ps1')
            path.write_text(f"function python {{ & '{sys.executable}' @args }}\n$ErrorActionPreference = 'stop'\n"
                            f"{script}\nif ((Test-Path -LiteralPath variable:\\LASTEXITCODE)) {{ exit $LASTEXITCODE }}\n",
                            encoding='utf-8', newline='\n')
            result = subprocess.run([on_path('pwsh'), '-NoProfile', '-NonInteractive', '-command', f". '{path}'"],
                                    capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
