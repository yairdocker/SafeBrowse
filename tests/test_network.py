"""Subnet selection and generated Squid ACL, without contacting Docker."""
import importlib.util
import ipaddress
import json
from pathlib import Path
import os
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tests")]
import fixture_paths  # noqa: E402
spec = importlib.util.spec_from_file_location("network", ROOT / "scripts/network.py")
network = importlib.util.module_from_spec(spec)
spec.loader.exec_module(network)
WINDOWS = sys.platform == "win32"


class NetworkTests(unittest.TestCase):
    def test_existing_supernet_is_not_selected(self):
        used = [ipaddress.ip_network("172.28.0.0/16"), ipaddress.ip_network("172.31.0.0/24")]
        self.assertEqual(str(network.choose(used)), "172.31.1.0/24")

    def test_skip_after_docker_rejects_candidate(self):
        skipped = [ipaddress.ip_network("172.31.0.0/24")]
        self.assertEqual(str(network.choose([], skipped)), "172.31.1.0/24")

    def test_generated_acl_and_state_agree(self):
        with fixture_paths.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "gateway").mkdir()
            (root / "gateway/squid.conf").write_text(
                "acl sandbox src 172.28.0.0/24 # source\nhttp_access allow sandbox\n", encoding="utf-8", newline="\n")
            runtime = root / ".runtime"
            with patch.object(network, "RUNTIME", runtime), patch.object(network, "STATE", runtime / "network.json"), \
                 patch.object(network, "SQUID", runtime / "squid.conf"), \
                 patch.object(network, "SOURCE", root / "gateway/squid.conf"), \
                 patch.object(network, "docker_subnets", return_value=[ipaddress.ip_network("172.28.0.0/16")]):
                self.assertEqual(str(network.select()), "172.31.0.0/24")
                self.assertEqual(str(network.current()), "172.31.0.0/24")
                self.assertIn("acl sandbox src 172.31.0.0/24", network.SQUID.read_text(encoding="utf-8"))
                network.SQUID.write_text("acl sandbox src 0.0.0.0/0\n", encoding="utf-8", newline="\n")
                with self.assertRaises(ValueError):
                    network.current()


class GeneratedFileTests(unittest.TestCase):
    """Generated Squid configuration and state: UTF-8, LF only, and consistent with their source."""
    SOURCE = "# r\u00e8gles\nacl sandbox src 172.28.0.0/24 # source\nhttp_access allow sandbox\n"

    def setUp(self):
        directory = fixture_paths.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "gateway").mkdir()
        self.source = self.root / "gateway/squid.conf"
        self.source.write_bytes(self.SOURCE.encode("utf-8"))
        runtime = self.root / ".runtime"
        for name, value in (("RUNTIME", runtime), ("STATE", runtime / "network.json"), ("SQUID", runtime / "squid.conf"),
                            ("SOURCE", self.source)):
            patcher = patch.object(network, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(network, "docker_subnets", return_value=[])
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_generated_files_are_utf8_with_lf_only_and_keep_their_modes(self):
        opened, written, replaced = [], [], []
        real, write, replace = tempfile.NamedTemporaryFile, network.windows_support.atomic_write_file, os.replace

        def recording(*args, **options):
            opened.append(options)
            file = real(*args, **options)
            files.append(file)
            return file

        def recording_replace(source, target):
            replaced.append(all(file.closed for file in files))  # the temporary file was closed first
            return replace(source, target)

        def recording_write(path, data, *, private):
            written.append((Path(path).name, private))
            return write(path, data, private=private)
        files = []
        with patch.object(network.tempfile, "NamedTemporaryFile", side_effect=recording), \
                patch.object(network.os, "replace", side_effect=recording_replace), \
                patch.object(network.windows_support, "atomic_write_file", side_effect=recording_write):
            self.assertEqual(str(network.select()), "172.31.0.0/24")
        squid, state = network.SQUID.read_bytes(), network.STATE.read_bytes()
        self.assertEqual(squid, self.SOURCE.replace("172.28.0.0/24", "172.31.0.0/24").encode("utf-8"))
        self.assertEqual(state, b'{"subnet": "172.31.0.0/24"}\n')
        self.assertEqual(json.loads(state), {"subnet": "172.31.0.0/24"})
        for data in (squid, state):
            self.assertNotIn(b"\r", data)
            self.assertTrue(data.endswith(b"\n"))
        if WINDOWS:
            # Private state gets the private descriptor at creation; squid.conf inherits .runtime's (private) ACL.
            self.assertEqual((opened, written), ([], [("squid.conf", False), ("network.json", True)]))
            fixture_paths.assert_private_file(self, network.RUNTIME, directory=True)
            fixture_paths.assert_private_file(self, network.STATE)
            squid = network.windows_support.security_descriptor_sddl(network.SQUID)
            user = network.windows_support.current_user_sid()
            self.assertTrue(squid.startswith(f"O:{user}D:"), squid)
            self.assertEqual(fixture_paths.private_trustees(squid), {user, "SY"}, squid)
        else:
            # Bytes are written as they are, so no newline translation can happen on any platform.
            self.assertEqual([options["mode"] for options in opened], ["wb"] * 2)
            self.assertEqual(replaced, [True, True])
            self.assertEqual(stat.S_IMODE(network.SQUID.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(network.STATE.stat().st_mode), 0o600)
        self.assertEqual(sorted(path.name for path in network.RUNTIME.iterdir()), ["network.json", "squid.conf"])
        self.assertEqual(str(network.current()), "172.31.0.0/24")

    def test_carriage_returns_in_the_source_are_refused_and_nothing_is_written(self):
        for damaged in (self.SOURCE.replace("\n", "\r\n"), self.SOURCE + "http_access deny all\r\n", self.SOURCE + "\r"):
            with self.subTest(damaged=damaged[-12:]):
                self.source.write_bytes(damaged.encode("utf-8"))
                with self.assertRaisesRegex(RuntimeError, "carriage returns"):
                    network.select()
                self.assertFalse(network.SQUID.exists() or network.STATE.exists())

    def test_a_failed_write_keeps_the_previous_file_and_leaves_no_temporary_file(self):
        network.select()
        before = {path.name: path.read_bytes() for path in network.RUNTIME.iterdir()}
        target = network.windows_support if WINDOWS else network.os

        def failing(*args, **options):
            raise OSError("injected failure")
        with patch.object(target, "atomic_write_file" if WINDOWS else "replace", side_effect=failing), \
                patch.object(network, "docker_subnets", return_value=[__import__("ipaddress").ip_network("172.31.0.0/24")]):
            with self.assertRaises(OSError):
                network.select()
        self.assertEqual({path.name: path.read_bytes() for path in network.RUNTIME.iterdir()}, before)
        self.assertEqual(str(network.current()), "172.31.0.0/24")

    @unittest.skipUnless(WINDOWS, "Windows reparse points and descriptors")
    def test_runtime_state_is_read_only_through_checked_paths_on_windows(self):
        network.select()
        # A junction in place of .runtime, or state that other accounts can change, is not current state.
        elsewhere = self.root / "elsewhere"
        network.RUNTIME.rename(elsewhere)
        fixture_paths.link_directory(network.RUNTIME, elsewhere)
        with self.assertRaises(OSError):
            network.current()
        with self.assertRaises(OSError):
            network.select()
        self.assertEqual(sorted(path.name for path in elsewhere.iterdir()), ["network.json", "squid.conf"])
        fixture_paths.remove_link(network.RUNTIME)
        elsewhere.rename(network.RUNTIME)
        self.assertEqual(str(network.current()), "172.31.0.0/24")
        fixture_paths.icacls(network.STATE, "/grant", "*S-1-5-32-545:(M)")
        with self.assertRaises(OSError):
            network.current()

    def test_runtime_configuration_with_other_line_endings_is_not_current(self):
        network.select()
        expected = network.SQUID.read_bytes()
        for damaged in (expected.replace(b"\n", b"\r\n"), expected + b"\r"):
            with self.subTest(damaged=damaged[-4:]):
                network.SQUID.write_bytes(damaged)
                with self.assertRaises(ValueError):
                    network.current()
        network.SQUID.write_bytes(expected)
        self.assertEqual(str(network.current()), "172.31.0.0/24")
        self.source.write_bytes(self.SOURCE.replace("\n", "\r\n").encode("utf-8"))
        with self.assertRaises(RuntimeError):
            network.current()


if __name__ == "__main__":
    unittest.main()
