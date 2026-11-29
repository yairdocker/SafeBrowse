"""Cleanup of disposable fixture trees (tests/fixture_paths.py): what it may repair, and what it must report.

Every path here is created by the test in a fresh temporary directory and removed by it; nothing
that existed before a test is touched. Each test's scratch directory is removed by a registered
cleanup that is itself checked (discard_scratch): whatever it cannot remove fails the test.
"""
import contextlib
import io
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tests")]
import fixture_paths  # noqa: E402

WINDOWS = sys.platform == "win32"
ROOT_USER = hasattr(os, "geteuid") and os.geteuid() == 0   # root is not stopped by mode bits


REAL_MKDTEMP, REAL_SLEEP = fixture_paths.mkdtemp, time.sleep


def machinery():
    """What removing a scratch directory relies on, as it is right now.

    A test may replace one of these for a while. By the time its scratch directory is removed,
    everything it replaced after the directory was registered must be back (see discard_scratch).
    """
    return {"os.unlink": os.unlink, "os.rmdir": os.rmdir, "os.chmod": os.chmod, "os.lstat": os.lstat,
            "os.open": os.open, "os.scandir": os.scandir, "shutil.rmtree": shutil.rmtree, "time.sleep": time.sleep,
            "fixture_paths.remove_tree": fixture_paths.remove_tree, "fixture_paths.mkdtemp": fixture_paths.mkdtemp}


def discard_scratch(scratch, registered_with):
    """The registered cleanup of one test's scratch directory: all of it goes, or the test fails.

    Removal is fixture_paths.remove_tree's: entries are inspected with lstat before any repair, only
    ordinary directories inside the scratch directory (and, on Windows, read-only files with a single
    name) have permission bits added, and a symlink, junction or other reparse point is removed itself,
    never followed or chmod-ed. A file with more than one name is never chmod-ed here: a test that
    makes hard links releases them itself (ScratchCase.own_hard_link). Nothing is ignored: entries that
    remain raise CleanupError, which unittest reports as an error of the test beside any failure of
    the test's own.

    `registered_with` is machinery() from when this cleanup was registered. Cleanups run last in,
    first out, so a mock started later has been undone by now if its own cleanup was registered; one
    that is still in place is reported, after the directory has been removed as well as it can be.
    """
    replaced = sorted(name for name, function in machinery().items() if function is not registered_with[name])
    problems = []
    fixture_paths.remove_tree(scratch, problems)
    order = (f"{scratch}: its cleanup ran while {', '.join(replaced)} was still replaced by the test; "
             "start a mock after the scratch directory is registered, and register its end")
    if problems:
        raise fixture_paths.CleanupError(scratch, problems + ([order] if replaced else []))
    if replaced:
        raise RuntimeError(order)


def inside(roots, path):
    """True when `path` names an entry of one of the directories `roots` (its own name is not resolved)."""
    parent = os.path.realpath(os.path.dirname(os.path.abspath(os.fspath(path))))
    return any(parent == root or parent.startswith(root + os.sep) for root in map(os.path.realpath, roots))


def release_hard_links(roots, names):
    """Explicit teardown of a hard-link fixture made by a test: `names` are the names it gave one file.

    Every name must be inside one of the test's own directories (`roots`) and be the same ordinary
    file. Windows cannot delete a read-only file, and its read-only attribute belongs to the file, not
    to a name; so the file is made writable only when `names` are ALL of its names, which the link
    count shows. If it has a name this test does not know, its mode is left alone and the names are
    removed as they are, or the failure is raised.
    """
    names = [os.fspath(name) for name in names]
    for name in names:
        if not inside(roots, name):
            raise ValueError(f"not inside the test's own directories: {name}")
    present = [name for name in names if os.path.lexists(name)]
    details = [os.lstat(name) for name in present]
    for name, info in zip(present, details):
        if not stat.S_ISREG(info.st_mode) or fixture_paths._linked(info) \
                or (info.st_dev, info.st_ino) != (details[0].st_dev, details[0].st_ino):
            raise ValueError(f"not a name of the one ordinary file this fixture linked: {name}")
    if present and details[0].st_nlink == len(present):
        mode = stat.S_IMODE(details[0].st_mode)
        if WINDOWS and not mode & stat.S_IWRITE:
            os.chmod(present[0], mode | stat.S_IWRITE)
    for name in present:
        os.unlink(name)


class ScratchCase(unittest.TestCase):
    """A test with a scratch directory of its own that a registered, checked cleanup removes completely."""

    def setUp(self):
        self.scratch = Path(tempfile.mkdtemp(prefix="safebrowse-cleanup-test-"))
        # Registered first, so it runs last: after the end of every mock and fixture registered later.
        self.addCleanup(discard_scratch, self.scratch, machinery())

    def own_hard_link(self, existing, name):
        """A second name, inside the scratch directory, for a file inside it; released before the directory goes."""
        os.link(existing, name)
        self.addCleanup(release_hard_links, (self.scratch,), (existing, name))


class FixtureTreeCleanupTests(ScratchCase):
    def setUp(self):
        super().setUp()
        self.tree = self.scratch / "tree"
        self.tree.mkdir()
        self.outside = self.scratch / "outside.txt"
        self.outside.write_bytes(b"not part of the fixture\n")
        os.chmod(self.outside, 0o640 if not WINDOWS else stat.S_IREAD)

    def sentinel(self):
        info = os.lstat(self.outside)
        return self.outside.read_bytes(), stat.S_IMODE(info.st_mode), info.st_nlink

    @unittest.skipIf(WINDOWS or ROOT_USER, "POSIX mode bits, as an ordinary user")
    def test_a_link_in_an_unwritable_directory_is_removed_and_its_target_is_untouched(self):
        # Regression: the handler ran os.chmod(link), which follows the link, and so changed the mode
        # of a file outside the fixture.
        held = self.tree / "read only"
        held.mkdir()
        (held / "link").symlink_to(self.outside)
        (held / "dangling").symlink_to(self.scratch / "nothing here")
        os.chmod(held, 0o500)
        before = self.sentinel()
        problems = []
        self.assertTrue(fixture_paths.remove_tree(self.tree, problems), problems)
        self.assertEqual(problems, [])
        self.assertFalse(os.path.lexists(self.tree))
        self.assertEqual(self.sentinel(), before)

    @unittest.skipIf(WINDOWS, "symbolic links without a privilege")
    def test_a_link_that_cannot_be_removed_is_reported_and_its_target_is_untouched(self):
        (self.tree / "link").symlink_to(self.outside)
        (self.tree / "kept.txt").write_bytes(b"x")
        link = str(self.tree / "link")
        before = self.sentinel()
        real_unlink, real_chmod, changed = os.unlink, os.chmod, []

        def unlink(path, *args, **kwargs):
            if os.path.basename(os.fspath(path)) == "link":
                raise PermissionError(13, "simulated: the link cannot be removed", os.fspath(path))
            return real_unlink(path, *args, **kwargs)

        def chmod(path, *args, **kwargs):
            changed.append(os.fspath(path))
            return real_chmod(path, *args, **kwargs)

        problems = []
        with patch.object(os, "unlink", unlink), patch.object(os, "chmod", chmod):
            removed = fixture_paths.remove_tree(self.tree, problems)
        self.assertFalse(removed)
        self.assertTrue(os.path.islink(link), "the link itself is what was left")
        self.assertTrue(any("link" in problem and "PermissionError" in problem for problem in problems), problems)
        self.assertEqual(self.sentinel(), before, "the link's target was changed")
        self.assertNotIn(link, changed)
        self.assertNotIn(str(self.outside), changed)
        self.assertFalse((self.tree / "kept.txt").exists(), "the rest of the tree is still removed")

    @unittest.skipIf(WINDOWS or ROOT_USER, "POSIX mode bits, as an ordinary user")
    def test_a_directory_that_cannot_be_opened_is_removed_without_a_type_error(self):
        # Regression: shutil.rmtree reports this as (os.open, path, error); the handler called
        # os.open(path) with no flags, and the TypeError escaped and replaced the caller's own failure.
        closed = self.tree / "closed"
        (closed / "inner").mkdir(parents=True)
        (closed / "inner" / "file.txt").write_bytes(b"x")
        (closed / "file.txt").write_bytes(b"x")
        os.chmod(closed, 0)
        problems = []
        self.assertTrue(fixture_paths.remove_tree(self.tree, problems), problems)
        self.assertFalse(os.path.lexists(self.tree))

    @unittest.skipIf(WINDOWS or ROOT_USER, "POSIX mode bits, as an ordinary user")
    def test_ordinary_read_only_fixture_entries_are_removed(self):
        nested = self.tree / "a" / "b"
        nested.mkdir(parents=True)
        for path in (self.tree / "a" / "one.txt", nested / "two.txt"):
            path.write_bytes(b"x")
            os.chmod(path, 0o400)
        os.chmod(nested, 0o500)
        os.chmod(self.tree / "a", 0o500)
        os.chmod(self.tree, 0o500)
        self.assertTrue(fixture_paths.remove_tree(self.tree))
        self.assertFalse(os.path.lexists(self.tree))

    @unittest.skipIf(WINDOWS or ROOT_USER, "POSIX mode bits, as an ordinary user")
    def test_repair_keeps_a_directorys_other_mode_bits_and_stays_inside_the_tree(self):
        held = self.tree / "held"
        held.mkdir()
        (held / "file.txt").write_bytes(b"x")
        os.chmod(held, 0o2050)   # request setgid, group r-x, nothing for the owner
        # A filesystem or execution sandbox may clear setgid. Preserve the mode that
        # was actually granted, including its group bits, rather than assuming it stuck.
        before = stat.S_IMODE(os.lstat(held).st_mode)
        os.chmod(self.scratch, 0o700)
        real_chmod, changes = os.chmod, []

        def chmod(path, mode, *args, **kwargs):
            changes.append((os.fspath(path), mode))
            return real_chmod(path, mode, *args, **kwargs)

        with patch.object(os, "chmod", chmod):
            self.assertTrue(fixture_paths.remove_tree(self.tree))
        self.assertEqual(changes, [(str(held), before | stat.S_IRWXU)])
        self.assertEqual(changes[0][1] & ~stat.S_IRWXU, before & ~stat.S_IRWXU)

    def test_a_file_with_a_second_name_outside_the_tree_is_never_chmoded(self):
        shared = self.tree / "shared.txt"
        self.own_hard_link(self.outside, shared)   # both names are in the scratch directory
        before = self.sentinel()[:2]
        real_unlink, real_chmod, changed = os.unlink, os.chmod, []

        def unlink(path, *args, **kwargs):
            if os.path.basename(os.fspath(path)) == "shared.txt":
                raise PermissionError(13, "simulated: the entry cannot be removed", os.fspath(path))
            return real_unlink(path, *args, **kwargs)

        def chmod(path, *args, **kwargs):
            changed.append(os.fspath(path))
            return real_chmod(path, *args, **kwargs)

        problems = []
        with patch.object(os, "unlink", unlink), patch.object(os, "chmod", chmod), \
                patch.object(fixture_paths.time, "sleep", lambda seconds: None):
            self.assertFalse(fixture_paths.remove_tree(self.tree, problems))
        self.assertEqual(self.sentinel()[:2], before)
        self.assertEqual([path for path in changed if path.endswith("shared.txt")], [])
        self.assertTrue(problems)

    def test_an_operation_that_is_not_a_removal_is_reported_and_never_called_again(self):
        (self.tree / "file.txt").write_bytes(b"x")
        seen = []

        def rmtree(path, onexc):
            # As shutil.rmtree does when closing a directory descriptor fails.
            def close(descriptor):
                seen.append(descriptor)
                raise AssertionError("the failing operation was called again")
            close.__name__ = "close"
            onexc(os.close, os.path.join(path, "file.txt"), OSError(9, "simulated"))
            onexc(close, os.path.join(path, "file.txt"), OSError(9, "simulated"))

        problems = []
        with patch.object(fixture_paths.shutil, "rmtree", rmtree), \
                patch.object(fixture_paths.time, "sleep", lambda seconds: None):
            self.assertFalse(fixture_paths.remove_tree(self.tree, problems))
        self.assertEqual(seen, [])
        self.assertTrue(all("not retried" in problem for problem in problems) and len(problems) == 2, problems)

    def test_a_tree_that_is_itself_a_link_is_removed_as_a_link(self):
        target = self.scratch / "target directory"
        target.mkdir()
        (target / "kept.txt").write_bytes(b"kept")
        link = self.scratch / "the link"
        try:
            kind = fixture_paths.link_directory(link, target)
        except OSError:
            self.skipTest("NOT VERIFIED: no directory link can be made here")
        self.assertTrue(fixture_paths.remove_tree(link), kind)
        self.assertFalse(os.path.lexists(link))
        self.assertEqual((target / "kept.txt").read_bytes(), b"kept")

    @unittest.skipUnless(WINDOWS, "Windows junctions and the read-only attribute")
    def test_windows_junctions_and_read_only_files_are_removed_without_touching_a_junctions_target(self):
        elsewhere = self.scratch / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "kept.txt").write_bytes(b"kept")
        os.chmod(elsewhere / "kept.txt", stat.S_IREAD)
        (self.tree / "inner").mkdir()
        self.assertEqual(fixture_paths.link_directory(self.tree / "inner" / "junction", elsewhere), "junction")
        read_only = self.tree / "inner" / "read only.txt"
        read_only.write_bytes(b"x")
        os.chmod(read_only, stat.S_IREAD)
        problems = []
        self.assertTrue(fixture_paths.remove_tree(self.tree, problems), problems)
        self.assertEqual((elsewhere / "kept.txt").read_bytes(), b"kept")
        self.assertFalse(os.access(elsewhere / "kept.txt", os.W_OK), "the junction's target was made writable")
        os.chmod(elsewhere / "kept.txt", stat.S_IWRITE)


class TemporaryDirectoryCleanupTests(ScratchCase):
    """A fixture that cannot be removed is a failure of the suite, never a silent leftover."""

    def setUp(self):
        super().setUp()   # the scratch directory first: its removal then runs after both mocks below have ended
        patcher = patch.object(fixture_paths, "mkdtemp", lambda prefix="safebrowse-": tempfile.mkdtemp(
            prefix=prefix, dir=self.scratch))
        patcher.start()
        self.addCleanup(patcher.stop)
        sleeper = patch.object(fixture_paths.time, "sleep", lambda seconds: None)
        sleeper.start()
        self.addCleanup(sleeper.stop)

    @staticmethod
    def stuck(name="stuck.txt"):
        real = os.unlink

        def unlink(path, *args, **kwargs):
            if os.path.basename(os.fspath(path)) == name:
                raise PermissionError(13, "simulated: in use", os.fspath(path))
            return real(path, *args, **kwargs)
        return patch.object(os, "unlink", unlink)

    def test_a_removed_tree_is_no_failure(self):
        with fixture_paths.TemporaryDirectory(prefix="ok-") as directory:
            Path(directory, "file.txt").write_bytes(b"x")
        self.assertFalse(os.path.lexists(directory))

    def test_residual_entries_fail_visibly(self):
        with self.stuck(), self.assertRaises(fixture_paths.CleanupError) as caught:
            with fixture_paths.TemporaryDirectory(prefix="left-") as directory:
                Path(directory, "stuck.txt").write_bytes(b"x")
        error = caught.exception
        self.assertIsInstance(error, OSError)   # so the integration suites' handlers print it and exit 1
        self.assertEqual(error.path, directory)
        self.assertIn("stuck.txt", str(error))
        self.assertIn("PermissionError", str(error))
        self.assertTrue(Path(directory, "stuck.txt").exists())

    def test_cleanup_called_directly_raises_too(self):
        holder = fixture_paths.TemporaryDirectory(prefix="direct-")
        Path(holder.name, "stuck.txt").write_bytes(b"x")
        with self.stuck():
            self.assertRaises(fixture_paths.CleanupError, holder.cleanup)
        holder.cleanup()   # with the obstacle gone, the same call removes the tree
        self.assertFalse(os.path.lexists(holder.name))

    def test_remove_tree_without_a_problem_collector_raises_on_leftovers(self):
        directory = fixture_paths.mkdtemp(prefix="direct-removal-")
        Path(directory, "stuck.txt").write_bytes(b"x")
        with self.stuck(), self.assertRaises(fixture_paths.CleanupError) as caught:
            fixture_paths.remove_tree(directory)
        self.assertEqual(caught.exception.path, directory)
        self.assertIn("stuck.txt", str(caught.exception))
        fixture_paths.remove_tree(directory)

    def test_unittest_registered_cleanup_reports_leftovers_as_an_error(self):
        directory = fixture_paths.mkdtemp(prefix="registered-cleanup-")
        Path(directory, "stuck.txt").write_bytes(b"x")

        class Case(unittest.TestCase):
            def runTest(self):
                self.addCleanup(fixture_paths.remove_tree, directory)

        result = unittest.TestResult()
        with self.stuck():
            Case().run(result)
        self.assertFalse(result.wasSuccessful())
        self.assertEqual(len(result.errors), 1)
        self.assertIn("CleanupError", result.errors[0][1])
        self.assertIn("stuck.txt", result.errors[0][1])
        fixture_paths.remove_tree(directory)

    def test_a_failure_in_the_block_is_kept_and_the_cleanup_failure_is_reported_with_it(self):
        class BodyFailure(Exception):
            pass

        shown = io.StringIO()
        with self.stuck(), contextlib.redirect_stderr(shown), self.assertRaises(BodyFailure) as caught:
            with fixture_paths.TemporaryDirectory(prefix="both-") as directory:
                Path(directory, "stuck.txt").write_bytes(b"x")
                raise BodyFailure("the suite's own failure")
        self.assertEqual(str(caught.exception), "the suite's own failure")
        notes = getattr(caught.exception, "__notes__", [])
        self.assertTrue(any("cleanup also failed" in note and "stuck.txt" in note for note in notes), notes)
        self.assertIn("fixture tree was not removed completely", shown.getvalue())
        self.assertIn(directory, shown.getvalue())

    def test_an_exit_request_in_the_block_is_kept(self):
        with self.stuck(), self.assertRaises(SystemExit) as caught:
            with contextlib.redirect_stderr(io.StringIO()):
                with fixture_paths.TemporaryDirectory(prefix="exit-") as directory:
                    Path(directory, "stuck.txt").write_bytes(b"x")
                    sys.exit(143)
        self.assertEqual(caught.exception.code, 143)


def state(path):
    """What must not change: a file's bytes or a directory's listing, with the mode and link count lstat reports."""
    info = os.lstat(path)
    content = sorted(os.listdir(path)) if stat.S_ISDIR(info.st_mode) else Path(path).read_bytes()
    return content, stat.S_IMODE(info.st_mode), info.st_nlink


class RegisteredCleanupTests(ScratchCase):
    """The cleanup this file registers for a scratch directory, driven the way unittest drives it.

    Every case below is a real TestCase with a scratch directory of its own, run to its end with its
    registered cleanups. This test's own scratch directory holds what has to survive that. What the
    operating system does with a read-only file, a junction or an open file is shown only where a test
    creates the real thing: nothing here stands in for Windows.
    """

    def run_case(self, body):
        class Case(ScratchCase):
            def runTest(case):
                body(case)
        case, result = Case(), unittest.TestResult()
        case.run(result)
        # Whatever a case was meant to leave is removed, and checked, before this test's own directory.
        self.addCleanup(fixture_paths.remove_tree, case.scratch)
        return case, result

    @contextlib.contextmanager
    def chmod_recorded(self):
        real, calls = os.chmod, []

        def chmod(path, mode, *args, **kwargs):
            calls.append(os.fspath(path))
            return real(path, mode, *args, **kwargs)
        with patch.object(os, "chmod", chmod):
            yield calls

    @staticmethod
    def read_only_tree(case):
        """The sentinel beside the tree, as FixtureTreeCleanupTests has it, and read-only entries below."""
        nested, closed = case.scratch / "tree" / "a" / "b", case.scratch / "tree" / "closed"
        nested.mkdir(parents=True)
        closed.mkdir()
        for path in (case.scratch / "outside.txt", nested.parent / "one.txt", nested / "two.txt", closed / "three.txt"):
            path.write_bytes(b"x")
            os.chmod(path, stat.S_IREAD)                      # on Windows: the read-only attribute
        for directory, mode in ((nested, 0o500), (nested.parent, 0o500), (closed, 0)):
            os.chmod(directory, mode)

    def test_read_only_files_and_restrictive_directories_go_with_the_whole_scratch_directory(self):
        case, result = self.run_case(self.read_only_tree)
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
        self.assertEqual(result.testsRun, 1)
        self.assertFalse(os.path.lexists(case.scratch))

    @unittest.skipUnless(WINDOWS, "the Windows read-only attribute")
    def test_windows_the_read_only_sentinel_the_earlier_teardown_left_behind_is_removed(self):
        # Control: what this file's teardown used to do (deletion errors ignored) leaves a read-only
        # file, and so its directory, on Windows. If this no longer holds, the premise needs restating.
        left = Path(tempfile.mkdtemp(prefix="left-", dir=self.scratch))
        (left / "outside.txt").write_bytes(b"x")
        os.chmod(left / "outside.txt", stat.S_IREAD)
        shutil.rmtree(left, True)
        self.assertTrue((left / "outside.txt").exists(), "control: a read-only file was deleted without repair")
        case, result = self.run_case(self.read_only_tree)
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
        self.assertFalse(os.path.lexists(case.scratch))

    def test_an_entry_that_cannot_be_removed_is_a_cleanup_error_not_a_pass(self):
        def body(case):
            (case.scratch / "tree").mkdir()
            (case.scratch / "tree" / "stuck.txt").write_bytes(b"x")
            (case.scratch / "tree" / "removed.txt").write_bytes(b"x")
        with TemporaryDirectoryCleanupTests.stuck(), patch.object(time, "sleep", lambda seconds: None):
            case, result = self.run_case(body)
        self.assertFalse(result.wasSuccessful())
        self.assertEqual((len(result.errors), result.failures), (1, []))
        self.assertIn("CleanupError", result.errors[0][1])
        self.assertIn("stuck.txt", result.errors[0][1])
        self.assertTrue((case.scratch / "tree" / "stuck.txt").exists())
        self.assertFalse((case.scratch / "tree" / "removed.txt").exists(), "the rest is still removed")
        discard_scratch(case.scratch, machinery())   # the obstacle is gone: the same cleanup now removes it
        self.assertFalse(os.path.lexists(case.scratch))

    def test_a_file_the_operating_system_refuses_to_delete_is_a_cleanup_error(self):
        # No stand-in: on macOS a file with the immutable flag, on Windows a file that is open.
        if not WINDOWS and not (sys.platform == "darwin" and hasattr(os, "chflags")):
            self.skipTest("NOT VERIFIED here: no undeletable file can be made without a privilege")
        held = []

        def body(case):
            path = case.scratch / "kept by the system.txt"
            path.write_bytes(b"x")
            if WINDOWS:
                held.append(open(path, "rb"))
            else:
                try:
                    os.chflags(path, stat.UF_IMMUTABLE)
                except OSError as error:
                    case.skipTest(f"NOT VERIFIED: this filesystem has no immutable flag ({type(error).__name__})")
                held.append(path)
        try:
            case, result = self.run_case(body)
        finally:
            for item in held:
                item.close() if WINDOWS else os.chflags(item, 0)
        if result.skipped:
            self.skipTest(result.skipped[0][1])
        self.assertEqual((len(result.errors), result.failures), (1, []))
        self.assertIn("CleanupError", result.errors[0][1])
        self.assertIn("kept by the system.txt", result.errors[0][1])
        self.assertTrue((case.scratch / "kept by the system.txt").exists())

    def test_a_failure_of_the_test_itself_stays_visible_beside_the_cleanup_error(self):
        def failing(case):
            (case.scratch / "stuck.txt").write_bytes(b"x")
            case.fail("the test's own failure")

        def raising(case):
            (case.scratch / "stuck.txt").write_bytes(b"x")
            raise LookupError("the test's own error")

        for body, own in ((failing, "failures"), (raising, "errors")):
            with self.subTest(body=body.__name__):
                with TemporaryDirectoryCleanupTests.stuck(), patch.object(time, "sleep", lambda seconds: None):
                    case, result = self.run_case(body)
                reports = [text for _, text in result.failures + result.errors]
                self.assertEqual(len(reports), 2, reports)
                self.assertIn(f"the test's own {own[:-1]}", getattr(result, own)[0][1])
                self.assertIn("CleanupError", result.errors[-1][1])
                self.assertIn("stuck.txt", result.errors[-1][1])

    def test_what_links_point_to_outside_the_scratch_directory_is_left_exactly_as_it_was(self):
        external = self.scratch / "external"
        (external / "directory").mkdir(parents=True)
        (external / "directory" / "inside.txt").write_bytes(b"inside\n")
        (external / "file.txt").write_bytes(b"outside\n")
        os.chmod(external / "file.txt", stat.S_IREAD)
        os.chmod(external / "directory" / "inside.txt", stat.S_IREAD)
        if not WINDOWS:
            os.chmod(external / "directory", 0o500)
        watched = [external / "file.txt", external / "directory", external / "directory" / "inside.txt"]
        before = [state(path) for path in watched]
        made = {}

        def body(case):
            held = case.scratch / "held"
            held.mkdir()
            (held / "ordinary.txt").write_bytes(b"x")
            os.chmod(held / "ordinary.txt", stat.S_IREAD)
            made["to the directory"] = fixture_paths.link_directory(held / "to the directory", external / "directory")
            for name, target in (("to the file", external / "file.txt"), ("dangling", external / "nothing here")):
                try:
                    (held / name).symlink_to(target)
                    made[name] = "symlink"
                except OSError:                     # Windows without the symbolic-link privilege
                    made[name] = None
            if not WINDOWS:
                os.chmod(held, 0o500)               # removal fails first and goes through the repair

        with self.chmod_recorded() as changed:
            case, result = self.run_case(body)
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
        self.assertEqual(made["to the directory"], "junction" if WINDOWS else "symlink")
        if not WINDOWS:
            self.assertEqual((made["to the file"], made["dangling"]), ("symlink", "symlink"))
        self.assertFalse(os.path.lexists(case.scratch))
        self.assertEqual([state(path) for path in watched], before)
        self.assertEqual([path for path in changed if "external" in path or os.path.basename(path) in made], [])

    def test_a_file_with_a_name_outside_the_scratch_directory_is_never_made_writable(self):
        external = self.scratch / "external.txt"
        external.write_bytes(b"shared\n")
        os.chmod(external, stat.S_IREAD if WINDOWS else 0o440)
        before = state(external)[:2]
        names = []

        def body(case):
            held = case.scratch / "held"
            held.mkdir()
            names.append(held / "second name.txt")
            os.link(external, names[0])             # not own_hard_link: the other name is not the case's own
            if not WINDOWS:
                os.chmod(held, 0o500)

        with self.chmod_recorded() as changed:
            case, result = self.run_case(body)
        # This test owns both names: its explicit teardown, before either directory is removed.
        self.addCleanup(release_hard_links, (self.scratch, case.scratch), (external, names[0]))
        self.assertEqual(state(external)[:2], before, "the file was changed under its other name")
        self.assertEqual([path for path in changed if os.path.basename(path) != "held"], [])
        if WINDOWS:   # a read-only file cannot be deleted there, and making it writable would show outside
            self.assertEqual((len(result.errors), result.failures), (1, []))
            self.assertIn("second name.txt", result.errors[0][1])
            self.assertTrue(os.path.lexists(names[0]))
        else:
            self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
            self.assertFalse(os.path.lexists(case.scratch))
            self.assertEqual(os.lstat(external).st_nlink, 1)

    def test_a_hard_link_fixture_inside_the_scratch_directory_is_released_by_its_own_teardown(self):
        def body(case):
            original = case.scratch / "outside.txt"
            original.write_bytes(b"x")
            os.chmod(original, stat.S_IREAD)
            (case.scratch / "tree").mkdir()
            case.own_hard_link(original, case.scratch / "tree" / "shared.txt")
            self.assertEqual(os.lstat(original).st_nlink, 2)
        case, result = self.run_case(body)
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
        self.assertFalse(os.path.lexists(case.scratch))

    def test_the_hard_link_teardown_changes_no_file_that_has_a_name_it_was_not_given(self):
        # The decision itself, with the Windows branch switched on so that it can be watched anywhere.
        # What Windows then does with a read-only file is not shown by this.
        native = WINDOWS
        own = self.scratch / "own"
        own.mkdir()
        external, second = self.scratch / "external.txt", own / "second name.txt"
        external.write_bytes(b"shared\n")
        os.chmod(external, stat.S_IREAD)
        os.link(external, second)
        self.addCleanup(release_hard_links, (self.scratch,), (external, second))
        both = own / "a.txt", own / "b.txt"
        both[0].write_bytes(b"x")
        os.chmod(both[0], stat.S_IREAD)
        os.link(*both)
        before = state(external)
        with patch.object(sys.modules[__name__], "WINDOWS", True), self.chmod_recorded() as changed:
            self.assertRaises(ValueError, release_hard_links, (own,), (external, second))   # a name outside `own`
            self.assertRaises(ValueError, release_hard_links, (own,), (second, both[0]))     # two different files
            self.assertEqual((state(external), changed), (before, []))
            try:
                release_hard_links((own,), (second,))   # one of its two names: the mode is not this fixture's to change
            except PermissionError:
                self.assertTrue(native, "only Windows refuses to delete a read-only file")
            self.assertEqual((state(external)[:2], changed), (before[:2], []))
            release_hard_links((own,), both)            # every name is known and inside: made writable, removed
            self.assertEqual(changed, [str(both[0])])
        self.assertEqual([os.path.lexists(name) for name in both], [False, False])

    def test_a_mock_that_outlives_its_test_is_reported_by_the_cleanup(self):
        started = []

        def careless(case):
            started.append(patch.object(time, "sleep", lambda seconds: None))
            started[-1].start()                     # and nothing registered to end it

        def careful(case):
            patcher = patch.object(time, "sleep", lambda seconds: None)
            patcher.start()
            case.addCleanup(patcher.stop)
        try:
            case, result = self.run_case(careless)
        finally:
            for patcher in started:
                patcher.stop()
        self.assertEqual((len(result.errors), result.failures), (1, []))
        self.assertIn("time.sleep was still replaced", result.errors[0][1])
        self.assertFalse(os.path.lexists(case.scratch), "the directory is removed all the same")
        case, result = self.run_case(careful)
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
        self.assertIs(time.sleep, REAL_SLEEP)

    def test_this_files_scratch_directories_are_removed_after_its_own_mocks_have_ended(self):
        real, seen = discard_scratch, []

        def recording(scratch, registered_with):
            seen.append((fixture_paths.mkdtemp is REAL_MKDTEMP, time.sleep is REAL_SLEEP, os.path.lexists(scratch)))
            real(scratch, registered_with)
            seen.append(os.path.lexists(scratch))
        result = unittest.TestResult()
        with patch.object(sys.modules[__name__], "discard_scratch", recording):
            for name in ("test_residual_entries_fail_visibly",
                         "test_a_failure_in_the_block_is_kept_and_the_cleanup_failure_is_reported_with_it"):
                TemporaryDirectoryCleanupTests(name).run(result)
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
        self.assertEqual(seen, [(True, True, True), False] * 2)


if __name__ == "__main__":
    unittest.main()
