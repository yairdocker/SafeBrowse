"""Windows DACL primitives, the checkout boundary check and the PowerShell wrapper.

Tests use the real filesystem with disposable fixtures and synthetic secrets.
Windows-only classes are skipped elsewhere, so discovery on macOS/Linux stays
harmless. A case that needs privileges this process lacks is skipped with a
NOT VERIFIED reason.

Fixtures that must pass need a directory whose whole chain only trusted
principals can replace: %TEMP% if that holds, otherwise %ProgramData%, or
SAFEBROWSE_TEST_TRUSTED_ROOT if set. A uniquely named private subdirectory is
created there and removed afterwards; no existing permission is changed.

What the evidence establishes:
  * access_granted(..., BROAD_SIDS) runs Windows AccessCheck with a token
    restricted to Everyone, Users, Authenticated Users and INTERACTIVE. A
    denial shows that no ACE grants those groups the access. It does not show
    that every real second account is denied: an account named explicitly by
    SID, or reached through another group, is outside that token. Those cases
    are covered by the descriptor analysis with an explicitly granted,
    synthetic unrelated SID.
  * No second account is created and no real account membership is changed.
"""
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # windows_check imports windows_support by name; share one instance
    spec.loader.exec_module(module)
    return module


ws = load("windows_support")
check = load("windows_check")

WINDOWS = sys.platform == "win32"
BROAD_SIDS = ("S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-5-4")  # Everyone, Users, Authenticated Users, INTERACTIVE
UNRELATED = "S-1-5-21-1000000001-2000000002-3000000003-4242"  # synthetic account SID that no account holds
FILE_READ_DATA, FILE_WRITE_DATA = 0x1, 0x2
SECRET = b"SANDBOX_USER=synthetic\nSANDBOX_PASSWORD=not-a-real-secret-0123\n"
ALL_MODIFY = ("modify", "delete-children", "delete", "change-permissions", "take-ownership")


def run(*args, timeout=30, **kwargs):
    # A tool named without a directory (icacls, whoami) is started from an absolute PATH directory only.
    return subprocess.run((ws.host_executable(args[0]), *args[1:]), capture_output=True, timeout=timeout, **kwargs)


def on_path(name):
    """The file a bare tool name stands for under the launcher's rule, or None."""
    try:
        return ws.host_executable(name)
    except ws.ExecutableNotFoundError:
        return None


def trusted_root():
    configured = os.environ.get("SAFEBROWSE_TEST_TRUSTED_ROOT")
    for candidate in [configured] if configured else [tempfile.gettempdir(), os.environ.get("ProgramData")]:
        try:
            if candidate and os.path.isdir(candidate) and not ws.chain_exposures(candidate):
                return candidate
        except OSError:
            continue
    return None


if WINDOWS:
    import ctypes
    from ctypes import wintypes

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _GENERIC_MAPPING(ctypes.Structure):
        _fields_ = [("GenericRead", wintypes.DWORD), ("GenericWrite", wintypes.DWORD),
                    ("GenericExecute", wintypes.DWORD), ("GenericAll", wintypes.DWORD)]

    def _function(library, name, restype, *argtypes):
        function = getattr(library, name)
        function.restype, function.argtypes = restype, argtypes
        return function

    _HANDLE_P = ctypes.POINTER(wintypes.HANDLE)
    _VOID_P = ctypes.POINTER(ctypes.c_void_p)
    _OpenProcessToken = _function(_advapi32, "OpenProcessToken", wintypes.BOOL, wintypes.HANDLE, wintypes.DWORD, _HANDLE_P)
    _CreateRestrictedToken = _function(_advapi32, "CreateRestrictedToken", wintypes.BOOL, wintypes.HANDLE, wintypes.DWORD,
                                       wintypes.DWORD, ctypes.POINTER(_SID_AND_ATTRIBUTES), wintypes.DWORD,
                                       ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_SID_AND_ATTRIBUTES), _HANDLE_P)
    _DuplicateTokenEx = _function(_advapi32, "DuplicateTokenEx", wintypes.BOOL, wintypes.HANDLE, wintypes.DWORD,
                                  ctypes.c_void_p, ctypes.c_int, ctypes.c_int, _HANDLE_P)
    _ConvertStringSidToSidW = _function(_advapi32, "ConvertStringSidToSidW", wintypes.BOOL, wintypes.LPCWSTR, _VOID_P)
    _ConvertStringSecurityDescriptorToSecurityDescriptorW = _function(
        _advapi32, "ConvertStringSecurityDescriptorToSecurityDescriptorW", wintypes.BOOL, wintypes.LPCWSTR,
        wintypes.DWORD, _VOID_P, ctypes.POINTER(wintypes.ULONG))
    _SetFileSecurityW = _function(_advapi32, "SetFileSecurityW", wintypes.BOOL, wintypes.LPCWSTR, wintypes.DWORD,
                                  ctypes.c_void_p)
    _GetNamedSecurityInfoW = _function(_advapi32, "GetNamedSecurityInfoW", wintypes.DWORD, wintypes.LPCWSTR, ctypes.c_int,
                                       wintypes.DWORD, _VOID_P, _VOID_P, _VOID_P, _VOID_P, _VOID_P)
    _AccessCheck = _function(_advapi32, "AccessCheck", wintypes.BOOL, ctypes.c_void_p, wintypes.HANDLE, wintypes.DWORD,
                             ctypes.POINTER(_GENERIC_MAPPING), ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
                             ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.BOOL))
    _CloseHandle = _function(_kernel32, "CloseHandle", wintypes.BOOL, wintypes.HANDLE)
    _LocalFree = _function(_kernel32, "LocalFree", ctypes.c_void_p, ctypes.c_void_p)
    _GetCurrentProcess = _function(_kernel32, "GetCurrentProcess", wintypes.HANDLE)

    def _check(ok, name):
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error(), name)

    def access_granted(path, desired, restricting=()):
        """Evaluate path's real security descriptor with Windows AccessCheck (see module docstring)."""
        token, restricted, impersonation = wintypes.HANDLE(), wintypes.HANDLE(), wintypes.HANDLE()
        sids, descriptor = [], ctypes.c_void_p()
        try:
            _check(_OpenProcessToken(_GetCurrentProcess(), 0x0002 | 0x0008, ctypes.byref(token)), "OpenProcessToken")
            source = token
            if restricting:
                for text in restricting:
                    sid = ctypes.c_void_p()
                    _check(_ConvertStringSidToSidW(text, ctypes.byref(sid)), "ConvertStringSidToSidW")
                    sids.append(sid)
                array = (_SID_AND_ATTRIBUTES * len(sids))(*[(sid, 0) for sid in sids])
                _check(_CreateRestrictedToken(token, 0, 0, None, 0, None, len(sids), array, ctypes.byref(restricted)),
                       "CreateRestrictedToken")
                source = restricted
            # SecurityImpersonation (2), TokenImpersonation (2); TOKEN_QUERY | TOKEN_IMPERSONATE.
            _check(_DuplicateTokenEx(source, 0x0008 | 0x0004, None, 2, 2, ctypes.byref(impersonation)), "DuplicateTokenEx")
            status = _GetNamedSecurityInfoW(str(path), 1, 0x7, None, None, None, None, ctypes.byref(descriptor))
            if status:
                raise ctypes.WinError(status, "GetNamedSecurityInfoW")
            mapping = _GENERIC_MAPPING(0x120089, 0x120116, 0x1200A0, 0x1F01FF)
            privileges, length = ctypes.create_string_buffer(256), wintypes.DWORD(256)
            granted, result = wintypes.DWORD(), wintypes.BOOL()
            _check(_AccessCheck(descriptor, impersonation, desired, ctypes.byref(mapping), privileges,
                                ctypes.byref(length), ctypes.byref(granted), ctypes.byref(result)), "AccessCheck")
            return bool(result.value)
        finally:
            for handle in (impersonation, restricted, token):
                if handle.value:
                    _CloseHandle(handle)
            for pointer in (*sids, descriptor):
                if pointer.value:
                    _LocalFree(pointer)

    def add_ace(path, ace):
        """Put one explicit ACE first in a fixture's DACL (SetFileSecurityW: no propagation)."""
        sddl = ws.security_descriptor_sddl(path)
        dacl = sddl[sddl.index("D:"):]
        start = dacl.index("(") if "(" in dacl else len(dacl)
        new = dacl[:start] + ace + dacl[start:]
        descriptor = ctypes.c_void_p()
        _check(_ConvertStringSecurityDescriptorToSecurityDescriptorW(new, 1, ctypes.byref(descriptor), None),
               "ConvertStringSecurityDescriptorToSecurityDescriptorW")
        try:
            _check(_SetFileSecurityW(str(path), 0x4, descriptor), "SetFileSecurityW")  # DACL_SECURITY_INFORMATION
        finally:
            _LocalFree(descriptor)

    class _LUID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG), ("Attributes", wintypes.DWORD)]

    _GetTokenInformation = _function(_advapi32, "GetTokenInformation", wintypes.BOOL, wintypes.HANDLE, ctypes.c_int,
                                     ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
    _LookupPrivilegeNameW = _function(_advapi32, "LookupPrivilegeNameW", wintypes.BOOL, wintypes.LPCWSTR,
                                      ctypes.c_void_p, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))
    _LookupPrivilegeValueW = _function(_advapi32, "LookupPrivilegeValueW", wintypes.BOOL, wintypes.LPCWSTR,
                                       wintypes.LPCWSTR, ctypes.c_void_p)
    _AdjustTokenPrivileges = _function(_advapi32, "AdjustTokenPrivileges", wintypes.BOOL, wintypes.HANDLE,
                                       wintypes.BOOL, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p)
    _SetThreadToken = _function(_advapi32, "SetThreadToken", wintypes.BOOL, ctypes.c_void_p, wintypes.HANDLE)
    _OpenThreadToken = _function(_advapi32, "OpenThreadToken", wintypes.BOOL, wintypes.HANDLE, wintypes.DWORD,
                                 wintypes.BOOL, _HANDLE_P)
    _GetCurrentThread = _function(_kernel32, "GetCurrentThread", wintypes.HANDLE)
    BYPASS_PRIVILEGES = ("SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege",
                         "SeSecurityPrivilege", "SeChangeNotifyPrivilege")

    def _token_information(token, information_class):
        size = wintypes.DWORD()
        _GetTokenInformation(token, information_class, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(max(size.value, 4))
        _check(_GetTokenInformation(token, information_class, buffer, size, ctypes.byref(size)), "GetTokenInformation")
        return buffer

    def token_context(thread=False):
        """Read-only summary of the effective token: elevation, integrity and DACL-bypassing privileges."""
        token = wintypes.HANDLE()
        if thread:
            _check(_OpenThreadToken(_GetCurrentThread(), 0x0008, True, ctypes.byref(token)), "OpenThreadToken")
        else:
            _check(_OpenProcessToken(_GetCurrentProcess(), 0x0008, ctypes.byref(token)), "OpenProcessToken")
        try:
            # TokenElevationType (18), TokenElevation (20), TokenIntegrityLevel (25), TokenPrivileges (3).
            elevation_type = {1: "default", 2: "full", 3: "limited"}.get(
                wintypes.DWORD.from_buffer(_token_information(token, 18)).value, "?")
            elevated = bool(wintypes.DWORD.from_buffer(_token_information(token, 20)).value)
            label = _token_information(token, 25)
            integrity = ws._sid_string(ctypes.c_void_p.from_buffer(label).value)
            privileges = _token_information(token, 3)
            count = wintypes.DWORD.from_buffer(privileges).value
            entries = (_LUID_AND_ATTRIBUTES * count).from_buffer(privileges, 4)
            held = {}
            for entry in entries:
                name, size = ctypes.create_unicode_buffer(64), wintypes.DWORD(64)
                if _LookupPrivilegeNameW(None, ctypes.addressof(entry), name, ctypes.byref(size)) and \
                        name.value in BYPASS_PRIVILEGES:
                    held[name.value] = "enabled" if entry.Attributes & 0x2 else "disabled"
            return {"elevation type": elevation_type, "elevated": elevated, "integrity": integrity,
                    "privileges": {name: held.get(name, "absent") for name in BYPASS_PRIVILEGES}}
        finally:
            _CloseHandle(token)

    @contextlib.contextmanager
    def thread_privileges(*names):
        """Impersonate, on this thread only, a copy of the process token with `names` enabled.

        Yields False without impersonating if the token does not hold them all. The
        process token, other threads and the machine configuration are unchanged.
        """
        token, duplicate = wintypes.HANDLE(), wintypes.HANDLE()
        _check(_OpenProcessToken(_GetCurrentProcess(), 0x0002 | 0x0008, ctypes.byref(token)), "OpenProcessToken")
        try:
            # TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_ADJUST_PRIVILEGES; SecurityImpersonation, TokenImpersonation.
            _check(_DuplicateTokenEx(token, 0x0008 | 0x0004 | 0x0020, None, 2, 2, ctypes.byref(duplicate)),
                   "DuplicateTokenEx")

            class _TOKEN_PRIVILEGES(ctypes.Structure):
                _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", _LUID_AND_ATTRIBUTES * len(names))]

            request = _TOKEN_PRIVILEGES(len(names))
            for entry, name in zip(request.Privileges, names):
                _check(_LookupPrivilegeValueW(None, name, ctypes.addressof(entry)), "LookupPrivilegeValueW")
                entry.Attributes = 0x2  # SE_PRIVILEGE_ENABLED
            adjusted = _AdjustTokenPrivileges(duplicate, False, ctypes.byref(request), 0, None, None)
            error = ctypes.get_last_error()
            if not adjusted or error == 1300:  # ERROR_NOT_ALL_ASSIGNED: the token does not hold them
                yield False
                return
            _check(_SetThreadToken(None, duplicate), "SetThreadToken")
            try:
                yield True
            finally:
                _check(_SetThreadToken(None, None), "SetThreadToken(revert)")
        finally:
            for handle in (duplicate, token):
                if handle.value:
                    _CloseHandle(handle)


TRUSTED_ROOT = trusted_root() if WINDOWS else None


def trustees(sddl):
    """Trustees of allowed ACEs in SDDL, independent of the module's ACE parser."""
    return {match[1] for match in re.finditer(r"\(A;[^;]*;[^;]*;[^;]*;[^;]*;([^)]+)\)", sddl.split("D:", 1)[1])}


def icacls(*args):
    result = run("icacls", *map(str, args))
    if result.returncode:
        raise RuntimeError(f"icacls {args[1:]} failed with exit {result.returncode}")


def same_path(a, b):
    return os.path.normcase(str(a)) == os.path.normcase(str(b))


@unittest.skipUnless(WINDOWS, "Windows DACL tests require Windows")
class WindowsDaclTests(unittest.TestCase):
    def setUp(self):
        if not TRUSTED_ROOT:
            self.skipTest("NOT VERIFIED: no candidate directory has a chain only trusted principals can replace; "
                          "set SAFEBROWSE_TEST_TRUSTED_ROOT to a verified one")
        self.user = ws.current_user_sid()
        self.base = Path(TRUSTED_ROOT, f"safebrowse wintest {secrets.token_hex(5)} \u00f1")
        ws.ensure_private_directory(self.base)
        self.addCleanup(self.remove_base)
        # Hands broad access to everything created inside, without granting it on the directory itself.
        self.inheriting = self.base / "inheriting parent"
        self.inheriting.mkdir()
        icacls(self.inheriting, "/grant", "*S-1-1-0:(OI)(CI)(IO)(RX)", "*S-1-5-32-545:(OI)(CI)(IO)(M)",
               "*S-1-5-11:(OI)(CI)(IO)(M)")

    def remove_base(self):
        shutil.rmtree(self.base, ignore_errors=True)
        self.assertFalse(self.base.exists(), f"fixture was not removed: {self.base}")

    def assert_private(self, path, *, directory=False):
        sddl = ws.security_descriptor_sddl(path)
        self.assertTrue(sddl.startswith(f"O:{self.user}D:P("), sddl)
        self.assertEqual(trustees(sddl), {self.user, "SY"}, sddl)
        inherit = "OICI" if directory else ""
        self.assertIn(f"(A;{inherit};FA;;;{self.user})", sddl)
        self.assertTrue(access_granted(path, FILE_READ_DATA | FILE_WRITE_DATA), "current user lost access")
        self.assertFalse(access_granted(path, FILE_READ_DATA, BROAD_SIDS), f"broad groups can read {path}: {sddl}")
        self.assertFalse(access_granted(path, FILE_WRITE_DATA, BROAD_SIDS), f"broad groups can write {path}: {sddl}")
        return sddl

    def no_temporaries(self, directory):
        return [name for name in os.listdir(directory) if name.endswith(".tmp")]

    def snapshot(self, root):
        state = {}
        for directory, names, files in os.walk(root):
            for name in [*names, *files]:
                path = Path(directory, name)
                state[path] = (ws.security_descriptor_sddl(path), path.read_bytes() if path.is_file() else None)
        state[Path(root)] = (ws.security_descriptor_sddl(root), None)
        return state

    def test_current_user_sid_matches_whoami(self):
        result = run("whoami", "/user", "/fo", "csv", "/nh", text=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.user, result.stdout.strip().rsplit(",", 1)[1].strip('"'))
        self.assertRegex(self.user, r"^S-1-5-21-\d+-\d+-\d+-\d+$")

    def test_restricted_token_oracle_detects_broad_access(self):
        # Positive control: the AccessCheck oracle does report inherited broad access.
        control = self.inheriting / "control.txt"
        control.write_bytes(b"x")
        self.assertTrue(access_granted(control, FILE_READ_DATA, BROAD_SIDS))
        self.assertTrue(access_granted(control, FILE_WRITE_DATA, BROAD_SIDS))
        self.assertIn(";BU)", ws.security_descriptor_sddl(control))

    def test_protected_private_file_denies_broad_groups_from_creation(self):
        target = self.inheriting / "secret.env"
        observed = {}
        real_write = ws._write_all

        def observe_then_write(handle, data):
            # The creating handle has share mode 0; READ_CONTROL opens are still allowed.
            observed["sddl"] = ws.security_descriptor_sddl(target)
            observed["size"] = target.stat().st_size
            observed["broad"] = access_granted(target, FILE_READ_DATA, BROAD_SIDS)
            return real_write(handle, data)

        with patch.object(ws, "_write_all", observe_then_write):
            ws.create_private_file(target, SECRET)
        self.assertEqual(observed["size"], 0)
        self.assertFalse(observed["broad"])
        self.assertEqual(trustees(observed["sddl"]), {self.user, "SY"})
        self.assertEqual(self.assert_private(target), observed["sddl"])
        self.assertEqual(target.read_bytes(), SECRET)

    def test_private_directory_under_inheriting_parent(self):
        target = self.inheriting / "private dir"
        ws.ensure_private_directory(target)
        self.assert_private(target, directory=True)
        ws.ensure_private_directory(target)  # idempotent; verified, not modified
        child = target / "inherits.txt"
        child.write_bytes(b"plain open() inside the private directory")
        self.assertFalse(access_granted(child, FILE_READ_DATA, BROAD_SIDS))
        self.assertEqual(trustees(ws.security_descriptor_sddl(child)), {self.user, "SY"})

    def test_acceptable_private_fixture_passes(self):
        self.assertEqual(ws.chain_exposures(self.base), [])
        checkout = self.base / "checkout fixture \u65e5\u672c"
        ws.ensure_private_directory(checkout)
        (checkout / "scripts").mkdir()
        (checkout / "scripts" / "tool.py").write_bytes(b"print('fixture')\n")
        ws.create_private_file(checkout / ".env", SECRET)
        ws.atomic_write_file(checkout / "state.json", b"{}\n", private=True)
        self.assertEqual(ws.read_private_file(checkout / ".env"), SECRET)
        results = check.check_checkout_integrity(checkout)
        self.assertEqual([(r.name, r.status) for r in results], [("integrity boundary", "PASS")], results)
        self.assertIn("on 5 objects in the checkout", results[0].observed)

    def test_unsafe_parent_remains_unsafe_with_protected_child(self):
        parent = self.base / "parent made unsafe later"
        parent.mkdir()
        secret = parent / "secret.env"
        ws.create_private_file(secret, SECRET)
        icacls(parent, "/grant", "*S-1-5-32-545:(M)")  # effective on the directory itself only
        before = self.snapshot(parent)
        for operation in (lambda: ws.read_private_file(secret),
                          lambda: ws.atomic_write_file(secret, b"replacement\n", private=True),
                          lambda: ws.create_private_file(parent / "other.env", SECRET),
                          lambda: ws.ensure_private_directory(parent / "private")):
            with self.assertRaises(ws.InsecurePermissionsError) as caught:
                operation()
            self.assertIn("S-1-5-32-545", str(caught.exception))
            self.assertIn("delete", str(caught.exception))
        self.assert_private(secret)  # the child's own DACL still denies the broad groups
        self.assertEqual(self.snapshot(parent), before)
        results = check.check_checkout_integrity(parent)
        self.assertEqual(results[0].status, "FAIL")
        self.assertTrue(any(r.name == "untrusted principal" and r.observed.startswith("S-1-5-32-545")
                            and "delete" in r.observed for r in results), results)
        self.assertEqual(self.snapshot(parent), before)

    def test_explicit_unrelated_sid_detected_where_it_compromises_the_boundary(self):
        cases = {"read": (0x1200A9, False), "modify": (0x100006, False), "delete-children": (0x100040, True),
                 "delete": (0x10000, True), "change-permissions": (0x40000, True), "take-ownership": (0x80000, True)}
        for right, (mask, compromises) in cases.items():
            with self.subTest(right=right):
                parent = self.base / f"granted {right}"
                parent.mkdir()
                add_ace(parent, f"(A;;0x{mask:x};;;{UNRELATED})")
                self.assertIn(UNRELATED, ws.security_descriptor_sddl(parent))
                target = parent / "secret.env"
                exposures = [e for e in ws.chain_exposures(parent) if e.sid == UNRELATED]
                if compromises:
                    self.assertEqual([(e.rights, e.inherited) for e in exposures], [((right,), False)])
                    with self.assertRaises(ws.InsecurePermissionsError) as caught:
                        ws.create_private_file(target, SECRET)
                    self.assertIn(f"{UNRELATED} {right}", str(caught.exception))
                    self.assertFalse(target.exists())
                else:
                    # Reading the listing or adding new names cannot replace an existing private file.
                    self.assertEqual(exposures, [])
                    ws.create_private_file(target, SECRET)
                    self.assertEqual(ws.read_private_file(target), SECRET)
                    found = [e for e in ws.path_exposures(parent, ws.MODIFY_RIGHTS | ws.READ_RIGHTS)
                             if e.sid == UNRELATED]
                    self.assertEqual([e.rights for e in found], [(right,)])

    def test_inherited_unrelated_grant_is_traced_to_its_origin(self):
        grandparent = self.base / "grandparent"
        grandparent.mkdir()
        add_ace(grandparent, f"(A;OICI;FA;;;{UNRELATED})")
        child = grandparent / "child"
        child.mkdir()  # inherits the grant
        found = [(e.path, e.rights, e.inherited) for e in ws.chain_exposures(child) if e.sid == UNRELATED]
        self.assertEqual(len(found), 2)
        self.assertTrue(same_path(found[0][0], grandparent) and not found[0][2])
        self.assertTrue(same_path(found[1][0], child) and found[1][2])
        self.assertEqual(found[1][1], ("delete-children", "delete", "change-permissions", "take-ownership"))
        with self.assertRaises(ws.InsecurePermissionsError):
            ws.ensure_private_directory(child / "private")
        results = check.check_checkout_integrity(child)
        principal = next(r for r in results if r.name == "untrusted principal")
        self.assertIn(f"explicit grant at {grandparent}", principal.observed)
        self.assertIn("Authz could not evaluate this SID (winerror 1332)", principal.inferred)

    def test_unrelated_sid_on_private_file_is_refused_unchanged(self):
        target = self.base / "granted.env"
        ws.create_private_file(target, SECRET)
        add_ace(target, f"(A;;0x1200a9;;;{UNRELATED})")
        before = ws.security_descriptor_sddl(target)
        with self.assertRaises(ws.InsecurePermissionsError) as caught:
            ws.read_private_file(target)
        self.assertIn(UNRELATED, str(caught.exception))
        self.assertEqual(ws.security_descriptor_sddl(target), before)
        self.assertEqual(target.read_bytes(), SECRET)

    def test_checking_an_unsafe_fixture_changes_nothing_and_never_reads_secrets(self):
        checkout = self.base / "unsafe checkout"
        ws.ensure_private_directory(checkout)
        (checkout / "scripts").mkdir()
        tool = checkout / "scripts" / "tool.py"
        tool.write_bytes(b"print('fixture')\n")
        env = checkout / ".env"
        ws.create_private_file(env, SECRET)
        add_ace(tool, f"(A;;0x120116;;;{UNRELATED})")  # FILE_GENERIC_WRITE
        add_ace(env, f"(A;;0x120089;;;{UNRELATED})")  # FILE_GENERIC_READ
        before = self.snapshot(checkout)
        # With a share-mode-0 handle held, any attempt to open .env for data would fail.
        handle = ws._open(str(env), ws._GENERIC_READ, 0, ws._OPEN_EXISTING, 0)
        try:
            results = check.check_checkout_integrity(checkout)
        finally:
            ws._CloseHandle(handle)
        self.assertEqual(self.snapshot(checkout), before)
        self.assertEqual(results[0].status, "FAIL")
        principal = next(r for r in results if r.name == "untrusted principal")
        self.assertTrue(principal.observed.startswith(UNRELATED) and "modify" in principal.observed, principal)
        exposure = next(r for r in results if r.name == "secret exposure")
        self.assertTrue(exposure.observed.startswith(UNRELATED) and ".env" in exposure.observed, exposure)
        self.assertIn("may have been exposed", exposure.inferred)
        text = json.dumps([r._asdict() for r in results])
        self.assertNotIn("not-a-real-secret", text)
        with self.assertRaises(ws.InsecurePermissionsError):
            ws.read_private_file(env)
        self.assertEqual(self.snapshot(checkout), before)

    def test_exposure_rules_on_synthetic_descriptors(self):
        user, other = self.user, UNRELATED

        def exposures(sddl):
            return [(e.sid, e.rights) for e in
                    ws._exposures(ws._descriptor_from_sddl(sddl), "x", user, ws.MODIFY_RIGHTS)]

        cases = {
            f"O:{other}D:P(A;;FA;;;{user})": [(other, ("owner",))],
            f"O:{user}D:P(A;;FA;;;{user})(A;;0x1200a9;;;{other})": [],
            f"O:{user}D:P(D;;SD;;;{other})(A;;FA;;;{other})":
                [(other, ("modify", "delete-children", "change-permissions", "take-ownership"))],
            f"O:{user}D:P(A;;FA;;;{other})(D;;SD;;;{other})": [(other, ALL_MODIFY)],
            f"O:{user}D:P(D;;FA;;;WD)(A;;FA;;;{other})": [],
            f"O:{other}D:P(A;;FA;;;OW)": [(other, ("owner",)), (other, ALL_MODIFY)],
            f"O:{user}D:P(A;;FA;;;OW)": [],
            f"O:{user}D:P(A;;GA;;;{other})": [(other, ALL_MODIFY)],
            f"O:{user}D:P(A;OICIIO;FA;;;{other})": [],
            f"O:{user}D:P(A;;FA;;;CO)": [],
            f"O:{user}D:NO_ACCESS_CONTROL": [(ws.EVERYONE_SID, ALL_MODIFY)],
            f"O:{user}D:P(A;;FA;;;{ws.TRUSTED_INSTALLER_SID})(A;;FA;;;SY)(A;;FA;;;BA)": [],
            f"O:{user}D:P(XA;;FA;;;WD;(Member_of {{SID(BA)}}))": [(None, ("unverifiable ACE type 9",))],
        }
        for sddl, expected in cases.items():
            with self.subTest(sddl=sddl):
                self.assertEqual(exposures(sddl), expected)

    def test_policy_on_synthetic_descriptors(self):
        # Real descriptors parsed by Win32; covers owners this process cannot assign.
        user = self.user
        cases = {
            f"O:SYD:P(A;;FA;;;{user})": "owner is S-1-5-18",
            f"O:{user}D:NO_ACCESS_CONTROL": "NULL DACL",
            f"O:{user}D:P(A;;FA;;;{user})(A;;FR;;;WD)": "S-1-1-0 is granted",
            f"O:{user}D:P(A;;FA;;;{user})(OA;;CR;00299570-246d-11d0-a768-00aa006e0529;;WD)": "unsupported ACE type",
        }
        for sddl, problem in cases.items():
            with self.subTest(sddl=sddl):
                for created in (False, True):
                    violations = ws._policy_violations(ws._descriptor_from_sddl(sddl), user, created=created)
                    self.assertTrue(any(problem in v for v in violations), violations)
        existing_ok = f"O:{user}D:(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(D;;FA;;;WD)"
        self.assertEqual(ws._policy_violations(ws._descriptor_from_sddl(existing_ok), user, created=False), [])
        created_problems = ws._policy_violations(ws._descriptor_from_sddl(existing_ok), user, created=True)
        self.assertTrue(any("not protected" in v for v in created_problems))
        self.assertTrue(any("S-1-5-32-544" in v for v in created_problems))

    def test_effective_rights_via_authz(self):
        self.assertTrue({"read", "modify", "delete", "change-permissions"} <=
                        set(ws.effective_rights(self.base, self.user)))
        with self.assertRaises(OSError) as caught:
            ws.effective_rights(self.base, UNRELATED)
        self.assertEqual(caught.exception.winerror, 1332)

    def test_existing_directory_is_verified_never_repaired(self):
        broad_child = self.inheriting / "already broad"
        broad_child.mkdir()  # inherits effective Users/Authenticated Users modify
        before = ws.security_descriptor_sddl(broad_child)
        with self.assertRaises(ws.InsecurePermissionsError):
            ws.ensure_private_directory(broad_child)
        self.assertEqual(ws.security_descriptor_sddl(broad_child), before)
        ws.ensure_private_directory(self.base)
        python_private = self.base / "python mkdir"
        os.mkdir(python_private, 0o700)  # 3.13+: SYSTEM, Administrators, OWNER RIGHTS
        ws.ensure_private_directory(python_private)
        with self.assertRaises(FileNotFoundError):
            ws.ensure_private_directory(self.base / "missing parent" / "child")
        (self.base / "a file").write_bytes(b"")
        with self.assertRaises(ws.UnsafePathError):
            ws.ensure_private_directory(self.base / "a file")

    def test_exclusive_creation_preserves_existing_file(self):
        target = self.base / "existing.env"
        target.write_bytes(b"ORIGINAL=1\n")
        before = ws.security_descriptor_sddl(target)
        with self.assertRaises(FileExistsError):
            ws.create_private_file(target, SECRET)
        self.assertEqual(target.read_bytes(), b"ORIGINAL=1\n")
        self.assertEqual(ws.security_descriptor_sddl(target), before)
        with self.assertRaises(FileExistsError):
            ws.create_private_file(self.inheriting, SECRET)

    def test_private_read_round_trip_is_byte_exact(self):
        target = self.base / "exact.bin"
        data = b"A=1\nB=2\n\r\nC=\x00\xff\n"
        ws.create_private_file(target, data)
        self.assertEqual(ws.read_private_file(target), data)
        lf = self.base / "lf.env"
        ws.create_private_file(lf, b"X=1\nY=2\n")
        self.assertEqual(lf.read_bytes(), b"X=1\nY=2\n")
        self.assertNotIn(b"\r", ws.read_private_file(lf))
        with self.assertRaises(ws.WindowsSecurityError):
            ws.read_private_file(target, max_size=4)

    def test_private_read_refuses_unsafe_acl_without_repair(self):
        inherited = self.inheriting / "inherited.env"
        inherited.write_bytes(SECRET)
        explicit = self.base / "explicit.env"
        ws.create_private_file(explicit, SECRET)
        icacls(explicit, "/grant", "*S-1-5-32-545:(R)")
        for path in (inherited, explicit):
            with self.subTest(path=path.name):
                before = ws.security_descriptor_sddl(path)
                with self.assertRaises(ws.InsecurePermissionsError) as caught:
                    ws.read_private_file(path)
                self.assertIn("S-1-5-32-545", str(caught.exception))
                self.assertEqual(ws.security_descriptor_sddl(path), before)
                self.assertTrue(access_granted(path, FILE_READ_DATA, BROAD_SIDS))

    def test_atomic_private_replacement_does_not_keep_old_acl(self):
        target = self.inheriting / "state.json"
        target.write_bytes(b'{"old": true}\n')
        self.assertTrue(access_granted(target, FILE_READ_DATA, BROAD_SIDS))
        ws.atomic_write_file(target, b'{"subnet": "172.31.0.0/24"}\n', private=True)
        self.assertEqual(target.read_bytes(), b'{"subnet": "172.31.0.0/24"}\n')
        self.assert_private(target)
        self.assertEqual(ws.read_private_file(target), b'{"subnet": "172.31.0.0/24"}\n')
        self.assertEqual(self.no_temporaries(self.inheriting), [])

    def test_atomic_non_private_write_inherits_destination_acl(self):
        private_dir = self.base / "runtime"
        ws.ensure_private_directory(private_dir)
        for directory, broad in ((private_dir, False), (self.inheriting, True)):
            with self.subTest(directory=directory.name):
                target = directory / "squid.conf"
                ws.atomic_write_file(target, b"acl sandbox src 172.31.0.0/24\n", private=False)
                ws.atomic_write_file(target, b"acl sandbox src 172.31.1.0/24\n", private=False)
                self.assertEqual(target.read_bytes(), b"acl sandbox src 172.31.1.0/24\n")
                self.assertNotIn("D:P", ws.security_descriptor_sddl(target))
                self.assertEqual(access_granted(target, FILE_READ_DATA, BROAD_SIDS), broad)
                self.assertEqual(self.no_temporaries(directory), [])

    def test_replacement_failure_preserves_original(self):
        for private in (True, False):
            with self.subTest(private=private):
                target = self.base / f"locked-{private}.json"
                ws.atomic_write_file(target, b"original\n", private=True)
                with open(target, "rb"):  # CPython opens without FILE_SHARE_DELETE, blocking replacement
                    with self.assertRaises(PermissionError):
                        ws.atomic_write_file(target, b"replacement\n", private=private)
                self.assertEqual(target.read_bytes(), b"original\n")
                self.assertEqual(self.no_temporaries(self.base), [])

    def test_cleanup_after_write_failure(self):
        real_write = ws._write_all

        def partial_then_fail(handle, data):
            real_write(handle, data[:5])
            raise OSError("simulated disk failure after a partial write")

        target = self.base / "partial.env"
        replaced = self.base / "replaced.json"
        replaced.write_bytes(b"original\n")
        with patch.object(ws, "_write_all", partial_then_fail):
            with self.assertRaisesRegex(OSError, "simulated"):
                ws.create_private_file(target, SECRET)
            for private in (True, False):
                with self.assertRaisesRegex(OSError, "simulated"):
                    ws.atomic_write_file(replaced, SECRET, private=private)
        self.assertFalse(target.exists())
        self.assertEqual(replaced.read_bytes(), b"original\n")
        self.assertEqual(self.no_temporaries(self.base), [])

    def test_cleanup_after_permission_verification_failure(self):
        def refuse(handle, path, user):
            raise ws.InsecurePermissionsError(f"simulated verification failure for {path}")

        def refuse_directory(handle, path, user, *, created):
            raise ws.InsecurePermissionsError("simulated directory verification failure")

        target = self.base / "unverified.env"
        replaced = self.base / "replaced.json"
        replaced.write_bytes(b"original\n")
        with patch.object(ws, "_verify_new_private", refuse):
            with self.assertRaises(ws.InsecurePermissionsError):
                ws.create_private_file(target, SECRET)
            with self.assertRaises(ws.InsecurePermissionsError):
                ws.atomic_write_file(replaced, SECRET, private=True)
        with patch.object(ws, "_verify", refuse_directory):
            with self.assertRaises(ws.InsecurePermissionsError):
                ws.ensure_private_directory(self.base / "unverified dir")
        self.assertFalse(target.exists())
        self.assertFalse((self.base / "unverified dir").exists())
        self.assertEqual(replaced.read_bytes(), b"original\n")
        self.assertEqual(self.no_temporaries(self.base), [])

    def deny_additions(self):
        """A fixture directory whose DACL denies the current user adding files and subdirectories."""
        denied = self.base / "no new files"
        denied.mkdir()
        existing = denied / "state.json"
        existing.write_bytes(b"original\n")
        before = ws.security_descriptor_sddl(denied)
        icacls(denied, "/deny", f"*{self.user}:(WD,AD)")
        self.addCleanup(self.allow_additions, denied, before)  # runs before the fixture is removed
        after = ws.security_descriptor_sddl(denied)
        aces = ws._descriptor_from_sddl(after).aces
        self.assertEqual(aces[0], ws.Ace(ws.ACCESS_DENIED_ACE_TYPE, 0, 0x6, self.user),
                         f"deny ACE not first or not as expected; DACL before {before}, after {after}")
        self.evidence = {"DACL before deny": before, "DACL after deny": after}
        return denied, existing

    def allow_additions(self, denied, before):
        icacls(denied, "/remove:d", f"*{self.user}")
        # icacls also sets the auto-inherited control flag (D:AI); owner and ACEs must match exactly.
        restored, original = (ws._descriptor_from_sddl(sddl) for sddl in (ws.security_descriptor_sddl(denied), before))
        self.assertEqual((restored.owner, restored.aces), (original.owner, original.aces), "DACL was not restored")

    def assert_additions_denied(self, denied, existing, context):
        operations = {
            "create_private_file (CreateFileW CREATE_NEW)": lambda: ws.create_private_file(denied / "secret.env", SECRET),
            "atomic_write_file private=True (temporary file)": lambda: ws.atomic_write_file(
                existing, b"replacement\n", private=True),
            "atomic_write_file private=False (temporary file)": lambda: ws.atomic_write_file(
                existing, b"replacement\n", private=False),
            "ensure_private_directory (NtCreateFile FILE_CREATE)": lambda: ws.ensure_private_directory(
                denied / "private"),
        }
        for label, operation in operations.items():
            with self.subTest(label):
                try:
                    operation()
                except PermissionError as error:
                    self.assertEqual(error.winerror, 5, f"{label}: unexpected {error!r}")
                else:
                    self.fail(f"{label} succeeded despite the deny ACE; token {context}; {self.evidence}; "
                              f"directory now holds {sorted(os.listdir(denied))}")
        self.assertEqual(sorted(os.listdir(denied)), ["state.json"], f"token {context}; {self.evidence}")
        self.assertEqual(existing.read_bytes(), b"original\n")

    def test_real_access_denied_leaves_nothing_behind(self):
        denied, existing = self.deny_additions()
        self.assert_additions_denied(denied, existing, token_context())

    def test_access_denial_holds_with_backup_and_restore_privileges_enabled(self):
        # An administrator's token can hold these privileges; enabling them is the worst case.
        denied, existing = self.deny_additions()
        with thread_privileges("SeBackupPrivilege", "SeRestorePrivilege") as enabled:
            if not enabled:
                self.skipTest("NOT VERIFIED here: this token does not hold SeBackupPrivilege and SeRestorePrivilege "
                              f"(process token {token_context()}); run elevated to exercise it")
            context = token_context(thread=True)
            # Evidence, not an assertion: CreateDirectoryW (used by os.mkdir) requests backup intent.
            control = denied / "control via CreateDirectoryW"
            try:
                os.mkdir(control)
            except PermissionError:
                outcome = "was denied"
            else:
                outcome = "SUCCEEDED, bypassing the deny ACE"
                os.rmdir(control)
            sys.stderr.write(f"\nevidence: with backup and restore privileges enabled, os.mkdir {outcome}\n")
            self.assert_additions_denied(denied, existing, context)

    def test_creation_never_requests_backup_intent(self):
        recorded = []
        real_nt, real_create = ws._NtCreateFile, ws._CreateFileW

        def nt_create(*args):
            recorded.append(("NtCreateFile", args[7], args[8]))  # disposition, create options
            return real_nt(*args)

        def create_file(path, access, share, security, disposition, flags, template):
            recorded.append(("CreateFileW", disposition, flags))
            return real_create(path, access, share, security, disposition, flags, template)

        with patch.object(ws, "_NtCreateFile", nt_create), patch.object(ws, "_CreateFileW", create_file):
            ws.ensure_private_directory(self.base / "created")
            ws.ensure_private_directory(self.base / "created")  # existing: verified only
            ws.create_private_file(self.base / "created" / "new.env", SECRET)
            ws.atomic_write_file(self.base / "created" / "new.env", SECRET + b"X=1\n", private=True)
            ws.atomic_write_file(self.base / "created" / "plain.conf", b"x\n", private=False)
        directories = [entry for entry in recorded if entry[0] == "NtCreateFile"]
        creations = [entry for entry in recorded if entry[0] == "CreateFileW" and entry[1] == 1]  # CREATE_NEW
        self.assertEqual([entry[1] for entry in directories], [2, 2, 1], recorded)  # FILE_CREATE, collision, FILE_OPEN
        self.assertEqual(len(creations), 3, recorded)
        for kind, _, options in directories:
            self.assertFalse(options & 0x4000, f"{kind} requested FILE_OPEN_FOR_BACKUP_INTENT: {recorded}")
        for kind, _, flags in creations:
            self.assertFalse(flags & 0x02000000, f"{kind} requested FILE_FLAG_BACKUP_SEMANTICS: {recorded}")
        self.assert_private(self.base / "created", directory=True)

    def test_overlong_directory_names_are_rejected_before_native_calls(self):
        # Regression: 32,769 units is 65,538 bytes, which wrapped to 2 in UNICODE_STRING.Length
        # and created base\"x" instead of failing.
        sentinel = self.base / "keep.env"
        ws.create_private_file(sentinel, SECRET)
        snapshot = lambda: (sorted(os.listdir(self.base)), ws.security_descriptor_sddl(self.base),
                            ws.security_descriptor_sddl(sentinel), sentinel.read_bytes())
        before = snapshot()
        invalid = {"32769 ASCII (65538 bytes)": "x" * 32769, "256 ASCII": "x" * 256,
                   "128 supplementary characters (256 units)": "\U0001F600" * 128,
                   "254 ASCII + 1 supplementary (256 units)": "x" * 254 + "\U0001F600"}
        calls = []
        real = ws._NtCreateFile

        def record(*args):
            calls.append(args)
            return real(*args)

        with patch.object(ws, "_NtCreateFile", record):
            for label, name in invalid.items():
                with self.subTest(label):
                    with self.assertRaisesRegex(ws.UnsafePathError, "UTF-16 code units") as caught:
                        ws.ensure_private_directory(self.base / name)
                    self.assertLess(len(str(caught.exception)), 200, "message should not echo the name")
                    # The native boundary refuses on its own, for any future caller.
                    with self.assertRaises(ws.UnsafePathError):
                        ws._nt_directory(None, name, ws._READ_CONTROL, ws._FILE_OPEN)
        self.assertEqual(calls, [], "an invalid name reached NtCreateFile")
        self.assertNotIn("x", os.listdir(self.base))
        self.assertEqual(snapshot(), before)

    def test_directory_names_at_the_255_unit_limit_are_created_privately(self):
        names = {"255 ASCII": "x" * 255,
                 "127 supplementary + 1 ASCII (255 units, 128 characters)": "\U0001F600" * 127 + "y"}
        options = []
        real = ws._NtCreateFile

        def record(*args):
            options.append(args[8])
            return real(*args)

        for label, name in names.items():
            with self.subTest(label):
                target = self.base / name
                extended = "\\\\?\\" + str(target)  # the full path exceeds MAX_PATH; long paths may be disabled
                self.addCleanup(lambda path=extended: os.path.isdir(path) and os.rmdir(path))
                with patch.object(ws, "_NtCreateFile", record):
                    ws.ensure_private_directory(target)
                    ws.ensure_private_directory(target)  # existing: reopened relative to the parent and verified
                self.assertIn(name, os.listdir(self.base))
                self.assertTrue(access_granted(extended, FILE_READ_DATA | FILE_WRITE_DATA))
                self.assertFalse(access_granted(extended, FILE_READ_DATA, BROAD_SIDS))
        self.assertEqual(len(options), 6)  # per name: create, name collision, open existing
        self.assertFalse(any(option & 0x4000 for option in options), "backup intent was requested")

    def test_private_directory_requires_a_directory(self):
        occupied = self.base / "occupied"
        occupied.write_bytes(b"x")
        with self.assertRaisesRegex(ws.UnsafePathError, "not a directory"):
            ws.ensure_private_directory(occupied)
        self.assertEqual(occupied.read_bytes(), b"x")

    def test_spaces_and_non_ascii_paths(self):
        directory = self.base / "dir with spaces \u00f1 \u65e5\u672c \u03a9"
        ws.ensure_private_directory(directory)
        target = directory / "file name \u00e9.env"
        ws.create_private_file(target, SECRET)
        ws.atomic_write_file(target, SECRET + b"EXTRA=1\n", private=True)
        self.assertEqual(ws.read_private_file(str(target)), SECRET + b"EXTRA=1\n")
        self.assert_private(directory, directory=True)
        self.assert_private(target)

    def test_junction_is_rejected_without_touching_target(self):
        target = self.base / "junction target"
        target.mkdir()
        sentinel = target / "sentinel.env"
        sentinel.write_bytes(b"UNTOUCHED=1\n")
        snapshot = (ws.security_descriptor_sddl(target), ws.security_descriptor_sddl(sentinel))
        link = self.base / "junction link"
        result = run("cmd", "/d", "/c", "mklink", "/J", str(link), str(target), text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.addCleanup(lambda: os.path.lexists(link) and os.rmdir(link))  # removes only the junction
        operations = {
            "directory is junction": lambda: ws.ensure_private_directory(link),
            "directory below junction": lambda: ws.ensure_private_directory(link / "new"),
            "create below junction": lambda: ws.create_private_file(link / "new.env", SECRET),
            "read below junction": lambda: ws.read_private_file(link / "sentinel.env"),
            "private replace below junction": lambda: ws.atomic_write_file(link / "sentinel.env", SECRET, private=True),
            "plain replace below junction": lambda: ws.atomic_write_file(link / "sentinel.env", SECRET, private=False),
            "read junction itself": lambda: ws.read_private_file(link),
            "ntfs check": lambda: ws.require_local_ntfs(link / "x"),
            "exposure check": lambda: ws.path_exposures(link),
            "chain check": lambda: ws.chain_exposures(link / "sentinel.env"),
        }
        for name, operation in operations.items():
            with self.subTest(name), self.assertRaises(ws.UnsafePathError):
                operation()
        self.assertEqual(sorted(os.listdir(target)), ["sentinel.env"])
        self.assertEqual(sentinel.read_bytes(), b"UNTOUCHED=1\n")
        self.assertEqual((ws.security_descriptor_sddl(target), ws.security_descriptor_sddl(sentinel)), snapshot)
        # The checkout assessment records a junction inside the checkout instead of following it.
        results = check.check_checkout_integrity(self.base)
        self.assertTrue(any(r.name == "reparse point" and r.status == "FAIL" for r in results), results)

    def test_symbolic_links_are_rejected(self):
        real = self.base / "real.env"
        ws.create_private_file(real, SECRET)
        link = self.base / "link.env"
        try:
            os.symlink(real, link)
        except OSError as error:
            if getattr(error, "winerror", None) == 1314:
                self.skipTest("NOT VERIFIED: creating symbolic links needs SeCreateSymbolicLinkPrivilege "
                              "(Developer Mode or elevation); junction rejection covers reparse handling")
            raise
        for operation in (lambda: ws.read_private_file(link),
                          lambda: ws.atomic_write_file(link, b"x", private=True),
                          lambda: ws.create_private_file(link, b"x")):
            with self.assertRaises((ws.UnsafePathError, FileExistsError)):
                operation()
        self.assertEqual(real.read_bytes(), SECRET)

    def test_hard_links_and_non_regular_paths_are_rejected(self):
        real = self.base / "linked.env"
        ws.create_private_file(real, SECRET)
        os.link(real, self.base / "second name.env")
        with self.assertRaisesRegex(ws.UnsafePathError, "hard links"):
            ws.read_private_file(real)
        with self.assertRaisesRegex(ws.UnsafePathError, "hard links"):
            ws.atomic_write_file(real, b"x", private=True)
        with self.assertRaisesRegex(ws.UnsafePathError, "not a regular file"):
            ws.read_private_file(self.base)
        with self.assertRaises(ws.UnsafePathError):
            ws.atomic_write_file(self.inheriting, b"x", private=False)
        with self.assertRaises(FileNotFoundError):
            ws.read_private_file(self.base / "absent.env")

    def test_unsafe_path_syntax_is_rejected_before_filesystem_access(self):
        unsafe = {
            str(self.base / "file.env:stream"): ws.UnsafePathError,
            str(self.base / "trailing."): ws.UnsafePathError,
            str(self.base / "trailing "): ws.UnsafePathError,
            str(self.base / "NUL"): ws.UnsafePathError,
            str(self.base / "com1.txt"): ws.UnsafePathError,
            "\\\\server\\share\\secret.env": ws.UnsupportedFilesystemError,
            "\\\\?\\" + str(self.base / "x.env"): ws.UnsupportedFilesystemError,
            "\\\\.\\PhysicalDrive0": ws.UnsupportedFilesystemError,
            "C:\\": ws.UnsafePathError,
        }
        for path, error in unsafe.items():
            with self.subTest(path=path), self.assertRaises(error):
                ws.create_private_file(path, b"x")
        self.assertEqual(sorted(os.listdir(self.base)), ["inheriting parent"])

    def test_text_is_rejected(self):
        with self.assertRaises(TypeError):
            ws.create_private_file(self.base / "text.env", "A=1\n")
        with self.assertRaises(TypeError):
            ws.atomic_write_file(self.base / "text.env", "A=1\n", private=True)
        with self.assertRaises(TypeError):
            ws.atomic_write_file(self.base / "text.env", b"A=1\n", private=1)
        self.assertFalse((self.base / "text.env").exists())

    def test_non_ntfs_or_remote_volume_is_rejected(self):
        for letter in "DEFGHIJKLMNOPQRSTUVWXYZ":
            root = f"{letter}:\\"
            if not os.path.exists(root):
                continue
            try:
                ws.require_local_ntfs(root)
            except ws.UnsupportedFilesystemError:
                return  # a real non-NTFS or non-fixed volume was refused
            except OSError:
                continue
        self.skipTest("NOT VERIFIED: no non-NTFS, removable or network volume is attached; "
                      "UNC syntax rejection is covered separately")


@unittest.skipUnless(WINDOWS, "Windows directory handles and DACLs")
class StoreDirectoryTests(unittest.TestCase):
    """The handle-relative operations VPN storage uses, and the bounded read of an imported file."""

    def setUp(self):
        if not TRUSTED_ROOT:
            self.skipTest("NOT VERIFIED: no trusted root for fixtures; set SAFEBROWSE_TEST_TRUSTED_ROOT")
        self.user = ws.current_user_sid()
        self.base = Path(TRUSTED_ROOT, f"safebrowse storetest {secrets.token_hex(5)} \u00f1")
        ws.ensure_private_directory(self.base)
        # Cleanups run last-registered first: remove (by extended-length path, because the listing test
        # creates names longer than MAX_PATH allows in full), then confirm nothing is left.
        self.addCleanup(lambda: self.assertFalse(self.base.exists(), f"fixture was not removed: {self.base}"))
        self.addCleanup(shutil.rmtree, "\\\\?\\" + str(self.base), True)

    def assert_private(self, path):
        sddl = ws.security_descriptor_sddl(path)
        self.assertTrue(sddl.startswith(f"O:{self.user}D:P("), sddl)
        self.assertEqual(trustees(sddl), {self.user, "SY"}, sddl)

    def test_rename_stays_inside_the_held_directory_whatever_the_working_directory_is(self):
        # Regression: kernel32's FileRenameInfo with a plain name resolved it against the working directory.
        probe = self.base / "working directory"
        probe.mkdir()
        previous = os.getcwd()
        os.chdir(probe)
        self.addCleanup(os.chdir, previous)
        with ws.StoreDirectory.open(self.base) as root, root.child("store", private=True, create=True) as store:
            store.write_private("wg0.conf", ".wg0.conf.new", b"first\n")
            store.write_private("wg0.conf", ".wg0.conf.new", b"second\n")
            self.assertEqual(sorted(store.names()), ["wg0.conf"])
            self.assertEqual(store.read_private("wg0.conf", 100), b"second\n")
        self.assertEqual(os.listdir(probe), [])
        self.assertEqual((self.base / "store" / "wg0.conf").read_bytes(), b"second\n")
        self.assert_private(self.base / "store")
        self.assert_private(self.base / "store" / "wg0.conf")

    def test_creation_through_a_held_directory_never_requests_backup_intent(self):
        recorded, real = [], ws._NtCreateFile

        def record(*args):
            recorded.append((args[7], args[8]))  # disposition, create options
            return real(*args)
        with patch.object(ws, "_NtCreateFile", record), ws.StoreDirectory.open(self.base) as root:
            with root.child(".runtime", private=False, create=True) as runtime:
                runtime.create_directory("session")
                with runtime.child("session", private=True) as session:
                    session.write_private("wg0.conf", ".wg0.conf.new", SECRET)
                    self.assertTrue(session.inspect("wg0.conf"))
                    session.unlink("wg0.conf")
                runtime.rmdir("session")
        creations = [options for disposition, options in recorded if disposition == 2]  # FILE_CREATE
        self.assertEqual(len(creations), 3, recorded)
        for _, options in recorded:
            self.assertFalse(options & 0x4000, f"FILE_OPEN_FOR_BACKUP_INTENT requested: {recorded}")
            self.assertTrue(options & 0x00200000, f"a reparse point would be followed: {recorded}")
        self.assert_private(self.base / ".runtime")

    def test_names_that_are_not_one_plain_component_never_reach_ntcreatefile(self):
        calls, real = [], ws._NtCreateFile

        def record(*args):
            calls.append(args)
            return real(*args)
        with ws.StoreDirectory.open(self.base) as root, patch.object(ws, "_NtCreateFile", record):
            for name in ("x" * 256, "\U0001F600" * 128, "..", ".", "a\\b", "a/b", "c:stream", "", "nul\x00"):
                for operation in (lambda: root.child(name, private=True, create=True),
                                  lambda: root.create_directory(name), lambda: root.read_private(name, 10),
                                  lambda: root.write_private("ok", name, b"x"), lambda: root.unlink(name),
                                  lambda: root.rmdir(name), lambda: root.inspect(name)):
                    with self.subTest(name=name[:12]):
                        self.assertRaises(ws.UnsafePathError, operation)
        self.assertEqual(calls, [])
        self.assertEqual(os.listdir(self.base), [])

    def test_listing_reads_every_name_exactly(self):
        names = {f"{index:04d} \u00e9\u65e5\U0001F600 " + "n" * 180 for index in range(400)} | {"x" * 255}
        with ws.StoreDirectory.open(self.base) as root, root.child("many", private=True, create=True) as many:
            for name in names:
                # Extended-length paths: long-path support is not assumed to be enabled on the host.
                with open("\\\\?\\" + str(self.base / "many" / name), "wb"):
                    pass
            self.assertEqual(set(many.names()), names)  # far more than one 64 KiB listing buffer

    def test_held_directories_are_pinned_and_checked_through_their_handles(self):
        (self.base / "store").mkdir()
        with ws.StoreDirectory.open(self.base) as root:
            with root.child("store", private=True) as store:
                for path in (self.base / "store", self.base):
                    with self.assertRaises(PermissionError):
                        path.rename(path.with_name(path.name + " moved"))
                store.write_private("f", ".f.new", b"1")
            # A junction, a file where a directory is expected, and a second hard link are refused by kind.
            import _winapi
            _winapi.CreateJunction(str(self.base / "store"), str(self.base / "junction"))
            os.link(self.base / "store" / "f", self.base / "second name")
            with root.child("store", private=True) as store:
                with self.assertRaises(ws.UnsafePathError) as caught:
                    store.read_private("f", 10)
                self.assertEqual(caught.exception.reason, "links")
            for name, reason in (("junction", "link"), ("second name", "not-directory")):
                with self.subTest(name=name), self.assertRaises(ws.WindowsSecurityError) as caught:
                    root.child(name, private=True)
                self.assertEqual(caught.exception.reason, reason)
            root.unlink("junction")          # the junction itself; its target is untouched
            self.assertEqual(os.listdir(self.base / "store"), ["f"])
            self.assertRaises(IsADirectoryError, root.unlink, "store")
            icacls(self.base / "store", "/grant", "*S-1-5-32-545:(R)")
            with self.assertRaises(ws.InsecurePermissionsError) as caught:
                root.child("store", private=True)
            self.assertEqual(caught.exception.reason, "exposed")
            self.assertIsNotNone(root.child("store", private=False).close() or True)  # read access is not modify
            self.assertIsNone(root.child("absent", private=True))
        self.assertIsNone(ws.StoreDirectory.open(self.base / "absent" / "deeper"))

    def test_a_held_root_requires_a_trusted_chain(self):
        icacls(self.base, "/grant", "*S-1-5-32-545:(OI)(CI)(M)")
        (self.base / "checkout").mkdir()
        with self.assertRaises(ws.InsecurePermissionsError):
            ws.StoreDirectory.open(self.base / "checkout")

    def test_a_held_root_refuses_replacement_but_not_modify_only_while_its_children_refuse_both(self):
        checkout = self.base / "checkout"
        with ws.StoreDirectory.open(self.base) as base, base.child("checkout", private=False, create=True):
            pass
        with ws.StoreDirectory.open(checkout) as root, root.child("ordinary", private=False, create=True):
            pass
        # Users may add files and subdirectories to the checkout and to "ordinary", and nothing else (no inheritance).
        icacls(checkout, "/grant", "*S-1-5-32-545:(AD,WD)")
        icacls(checkout / "ordinary", "/grant", "*S-1-5-32-545:(AD,WD)")
        with ws.StoreDirectory.open(checkout) as root:   # the root contract: replacement only
            with self.assertRaises(ws.InsecurePermissionsError) as caught:
                root.child("ordinary", private=False)
            self.assertEqual(caught.exception.reason, "exposed")
            with self.assertRaises(ws.InsecurePermissionsError):
                root.child("ordinary", private=True)
        icacls(checkout, "/grant", "*S-1-5-32-545:(DE)")
        with self.assertRaises(ws.InsecurePermissionsError):
            ws.StoreDirectory.open(checkout)

    def test_an_imported_file_is_read_once_without_following_a_link_and_never_changed(self):
        source = self.base / "mullvad.conf"
        source.write_bytes(b"[Interface]\n")
        icacls(source, "/grant", "*S-1-5-32-545:(R)")
        before = (source.read_bytes(), ws.security_descriptor_sddl(source), source.stat().st_mtime_ns)
        data, exposures = ws.read_input_file(source, max_size=100)
        self.assertEqual(data, b"[Interface]\n")
        self.assertEqual({exposure.sid for exposure in exposures}, {"S-1-5-32-545"})
        self.assertEqual((source.read_bytes(), ws.security_descriptor_sddl(source), source.stat().st_mtime_ns), before)
        os.link(source, self.base / "another name.conf")   # an input may have other names
        self.assertEqual(ws.read_input_file(self.base / "another name.conf", max_size=100)[0], data)
        import _winapi
        _winapi.CreateJunction(str(self.base), str(self.base / "link.conf"))
        (self.base / "big.conf").write_bytes(b"#" * 101)
        (self.base / "dir.conf").mkdir()
        for name, reason in (("link.conf", "link"), ("big.conf", "too-large"), ("dir.conf", "not-regular")):
            with self.subTest(name=name), self.assertRaises(ws.WindowsSecurityError) as caught:
                ws.read_input_file(self.base / name, max_size=100)
            self.assertEqual(caught.exception.reason, reason)
        self.assertRaises(FileNotFoundError, ws.read_input_file, self.base / "absent.conf")
        self.assertRaises(ws.UnsupportedFilesystemError, ws.read_input_file, r"\\server\share\mullvad.conf")

    def test_token_elevation_is_read_from_the_token(self):
        self.assertIs(ws.token_elevated(), token_context()["elevated"])

    def deny_subdirectories(self, directory):
        """Deny the current user FILE_ADD_SUBDIRECTORY on one fixture directory; removed again by cleanup.

        The cleanup is registered before any assertion, so it runs (before the fixture is
        removed) even when the test fails. It checks that the original DACL is back.
        """
        before = ws.security_descriptor_sddl(directory)
        icacls(directory, "/deny", f"*{self.user}:(AD)")

        def allow():
            icacls(directory, "/remove:d", f"*{self.user}")
            restored = ws._descriptor_from_sddl(ws.security_descriptor_sddl(directory))
            original = ws._descriptor_from_sddl(before)
            self.assertEqual((restored.owner, restored.aces), (original.owner, original.aces), "DACL was not restored")
        self.addCleanup(allow)
        after = ws.security_descriptor_sddl(directory)
        self.assertEqual(ws._descriptor_from_sddl(after).aces[0], ws.Ace(ws.ACCESS_DENIED_ACE_TYPE, 0, 0x4, self.user),
                         f"deny ACE not first or not as expected; DACL before {before}, after {after}")
        return after

    def test_denied_creation_raises_access_denied_and_never_reads_as_absent(self):
        # Regression: a FILE_CREATE refused with access denied was followed by FILE_OPEN, whose
        # "not found" replaced the refusal, so child(create=True) returned None.
        parent = self.base / "denied parent"
        ws.ensure_private_directory(parent)
        sentinel = parent / "sentinel.bin"
        sentinel.write_bytes(b"sentinel \x00\xff bytes\n")
        with ws.StoreDirectory.open(parent) as held, held.child("existing", private=True, create=True):
            pass
        def state(path):
            return path.read_bytes() if path.is_file() else None, ws.security_descriptor_sddl(path)
        original = {path: state(path) for path in (sentinel, parent / "existing")}
        denied_sddl = self.deny_subdirectories(parent)
        # icacls itself re-propagates inheritance to the children (it can set the D:AI flag); the
        # operations below are compared with the state after that, exactly.
        protected = {path: state(path) for path in original}
        for path, (content, sddl) in original.items():
            now, before = (ws._descriptor_from_sddl(text) for text in (protected[path][1], sddl))
            self.assertEqual((protected[path][0], now.owner, now.aces), (content, before.owner, before.aces), path)
        with ws.StoreDirectory.open(parent) as held:
            for private in (True, False):
                with self.subTest(private=private), self.assertRaises(PermissionError) as caught:
                    held.child("absent", private=private, create=True)
                self.assertEqual(caught.exception.winerror, 5, repr(caught.exception))
                self.assertEqual(caught.exception.filename, str(parent / "absent"))
                self.assertIsInstance(caught.exception, ws.CreationDeniedError)
            with self.assertRaises(ws.CreationDeniedError) as caught:
                held.create_directory("absent")
            self.assertEqual(caught.exception.winerror, 5)
            self.assertIsNone(held.child("absent", private=True))       # without creation it is simply absent
            # An existing directory is still reopened after the collision, and checked like any other.
            with held.child("existing", private=True, create=True) as existing:
                self.assertEqual(existing.names(), [])
        self.assertEqual(sorted(os.listdir(parent)), ["existing", "sentinel.bin"])
        self.assertEqual(ws.security_descriptor_sddl(parent), denied_sddl)
        for path, before in protected.items():
            self.assertEqual(state(path), before, path)

    def test_existing_file_or_junction_is_refused_on_creation_and_left_in_place(self):
        (self.base / "target").mkdir()
        (self.base / "a file").write_bytes(b"kept\n")
        import _winapi
        _winapi.CreateJunction(str(self.base / "target"), str(self.base / "a junction"))
        with ws.StoreDirectory.open(self.base) as root:
            for name, reason in (("a file", "not-directory"), ("a junction", "link")):
                with self.subTest(name=name), self.assertRaises(ws.WindowsSecurityError) as caught:
                    root.child(name, private=True, create=True)
                self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(sorted(os.listdir(self.base)), ["a file", "a junction", "target"])
        self.assertEqual((self.base / "a file").read_bytes(), b"kept\n")
        target = os.readlink(self.base / "a junction").removeprefix("\\\\?\\").removeprefix("\\??\\")
        self.assertEqual(target, str(self.base / "target"))
        self.assertEqual(os.listdir(self.base / "target"), [])

    def test_creation_statuses_are_reported_as_they_were_returned(self):
        """Simulated native statuses: the collision-then-disappearance race cannot be produced on demand."""
        collision, not_found, denied = ws._STATUS_OBJECT_NAME_COLLISION, ws._STATUS_OBJECT_NAME_NOT_FOUND, 0xC0000022

        def simulate(*answers):
            calls = []

            def nt_open(parent, name, access, share, disposition, options, descriptor=None, file_attributes=0):
                calls.append((disposition, access))
                return None, answers[len(calls) - 1]
            return calls, patch.object(ws, "_nt_open", nt_open)
        with ws.StoreDirectory.open(self.base) as root:
            calls, simulated = simulate(denied)
            with simulated, self.assertRaises(ws.CreationDeniedError) as caught:
                root.child("x", private=True, create=True)
            self.assertEqual((caught.exception.winerror, [call[0] for call in calls]), (5, [ws._FILE_CREATE]))
            self.assertEqual(caught.exception.filename, str(self.base / "x"))
            calls, simulated = simulate(not_found)   # a creation that fails is never "absent"
            with simulated, self.assertRaises(FileNotFoundError):
                root.child("x", private=True, create=True)
            self.assertEqual([call[0] for call in calls], [ws._FILE_CREATE])
            calls, simulated = simulate(collision, not_found)
            with simulated, self.assertRaises(ws.UnsafePathError) as caught:
                root.child("x", private=True, create=True)
            self.assertEqual(caught.exception.reason, "changed")
            self.assertEqual([call[0] for call in calls], [ws._FILE_CREATE, ws._FILE_OPEN])
            self.assertFalse(calls[1][1] & ws._DELETE, "an existing entry must be opened without DELETE")
            calls, simulated = simulate(collision, denied)   # an existing entry that cannot be opened: not a creation
            with simulated, self.assertRaises(PermissionError) as caught:
                root.child("x", private=True, create=True)
            self.assertNotIsInstance(caught.exception, ws.CreationDeniedError)
            calls, simulated = simulate(not_found)
            with simulated:
                self.assertIsNone(root.child("x", private=True))
            self.assertEqual([call[0] for call in calls], [ws._FILE_OPEN])
        self.assertEqual(os.listdir(self.base), [])


class PinnedDirectoryRequestTests(unittest.TestCase):
    """What _PinnedDirectory asks Windows for, against recording stand-ins. Runs everywhere.

    This shows the access and share mode requested for every component and what happens to the
    handles when an open fails. It cannot show that Windows then refuses a rename: that is what
    PinnedDirectoryNativeTests is for, on Windows.
    """
    FILE_READ_ATTRIBUTES, FILE_TRAVERSE, READ_CONTROL, FILE_SHARE_DELETE = 0x80, 0x20, 0x20000, 0x4
    DIRECTORY, REPARSE_POINT = 0x10, 0x400

    def stand_ins(self, attributes=None, fail_at=None, error=None):
        opened, closed, attributes = [], [], attributes or {}

        def open_(path, access, share, disposition, flags, security=None):
            if fail_at is not None and len(opened) == fail_at:
                raise error
            opened.append((path, access, share, disposition, flags))
            return len(opened)   # the handle

        names = dict(_open=open_, _CloseHandle=closed.append, _require_ntfs=lambda handle, root: None,
                     _attribute_tag=lambda handle: (attributes.get(handle, self.DIRECTORY), 0xA0000003),
                     _OPEN_EXISTING=3, _FLAG_BACKUP_SEMANTICS=0x02000000, _FLAG_OPEN_REPARSE_POINT=0x00200000,
                     _ATTRIBUTE_REPARSE_POINT=self.REPARSE_POINT, _ATTRIBUTE_DIRECTORY=self.DIRECTORY,
                     _READ_CONTROL=self.READ_CONTROL, _exposures=lambda *args: [],
                     _descriptor_from_handle=lambda handle, path: None)
        return patch.multiple(ws, create=True, **names), opened, closed

    def test_the_constants_are_traverse_access_without_share_delete(self):
        self.assertEqual(ws._PIN_ACCESS, self.FILE_READ_ATTRIBUTES | self.FILE_TRAVERSE)
        self.assertEqual(ws._PIN_SHARE & self.FILE_SHARE_DELETE, 0)
        self.assertEqual(ws._PIN_SHARE, 0x1 | 0x2)

    def test_every_component_is_opened_with_traverse_access_and_never_shared_for_deletion(self):
        for user in (None, "S-1-5-21-1-2-3-1001"):
            patches, opened, closed = self.stand_ins()
            with self.subTest(trusted_by=user), patches:
                with ws._PinnedDirectory("C:\\", ["Users", "someone", "checkout"], trusted_by=user):
                    self.assertEqual(len(opened), 4)   # the volume root and each component
                    self.assertEqual(closed, [])
                for path, access, share, disposition, flags in opened:
                    self.assertTrue(access & self.FILE_TRAVERSE, f"{path}: opened without traverse access")
                    self.assertEqual(access, 0xA0 | (self.READ_CONTROL if user else 0))
                    self.assertFalse(share & self.FILE_SHARE_DELETE, f"{path}: shared for deletion")
                    self.assertEqual((share, disposition), (0x3, 3))
                    self.assertEqual(flags, 0x02000000 | 0x00200000)   # a directory, and never through a link
                self.assertEqual(sorted(closed), [1, 2, 3, 4])

    def test_a_failure_part_way_closes_every_handle_already_taken(self):
        for label, attributes, fail_at, error, expected in (
                ("the third open is refused", {}, 2, PermissionError(13, "Access is denied"), PermissionError),
                ("the second component is a reparse point", {2: self.DIRECTORY | self.REPARSE_POINT}, None, None,
                 ws.UnsafePathError),
                ("the last component is a file", {4: 0}, None, None, ws.UnsafePathError),
                ("the first open fails", {}, 0, FileNotFoundError(2, "not found"), FileNotFoundError)):
            patches, opened, closed = self.stand_ins(attributes, fail_at, error)
            with self.subTest(label), patches:
                pinned = ws._PinnedDirectory("C:\\", ["a", "b", "c"])
                self.assertRaises(expected, pinned.__enter__)
                self.assertEqual(sorted(closed), list(range(1, len(opened) + 1)), "a handle was left open")
                self.assertEqual(pinned.handles, [])

    def test_a_refused_open_is_not_tried_again_with_less_access(self):
        for error in (PermissionError(13, "Access is denied"), PermissionError(13, "The process cannot access the file")):
            patches, opened, closed = self.stand_ins(fail_at=1, error=error)
            with patches:
                self.assertRaises(PermissionError, ws._PinnedDirectory("C:\\", ["a", "b"]).__enter__)
            # Only the volume root was opened: the refused component was asked for once, with traverse
            # access, and nothing was opened after it, with any access.
            self.assertEqual([entry[0] for entry in opened], ["C:\\"])
            self.assertTrue(all(entry[1] & self.FILE_TRAVERSE for entry in opened))
            self.assertEqual(closed, [1])


@unittest.skipUnless(WINDOWS, "Windows share modes, directory handles and DACLs")
class PinnedDirectoryNativeTests(unittest.TestCase):
    """The guarantee itself, on real NTFS directories: a pinned directory stays where it is.

    Every path is a fixture created here. Renames are attempted from this process, which is
    enough: a share mode restrains every opener, the one that holds the handle included.
    """
    SHARING_VIOLATION, ACCESS_DENIED = 32, 5

    def setUp(self):
        if not TRUSTED_ROOT:
            self.skipTest("NOT VERIFIED: no trusted root for fixtures; set SAFEBROWSE_TEST_TRUSTED_ROOT")
        self.user = ws.current_user_sid()
        self.base = Path(TRUSTED_ROOT, f"safebrowse pintest {secrets.token_hex(5)} \u00f1")
        ws.ensure_private_directory(self.base)
        self.addCleanup(lambda: self.assertFalse(self.base.exists(), f"fixture was not removed: {self.base}"))
        self.addCleanup(shutil.rmtree, "\\\\?\\" + str(self.base), True)
        self.outer, self.inner = self.base / "outer", self.base / "outer" / "inner"
        ws.ensure_private_directory(self.outer)
        ws.ensure_private_directory(self.inner)

    def moved(self, path):
        return path.with_name(path.name + " moved")

    def assertHeld(self, *paths, stage=""):
        """Each directory can be neither renamed nor removed now."""
        for path in paths:
            for label, operation in (("rename", lambda: path.rename(self.moved(path))), ("remove", lambda: os.rmdir(path))):
                with self.subTest(stage=stage, held=path.name, operation=label):
                    try:
                        operation()
                    except PermissionError as error:
                        self.assertIn(error.winerror, (self.SHARING_VIOLATION, self.ACCESS_DENIED), repr(error))
                    except OSError as error:   # a non-empty directory may answer the removal that way
                        self.assertEqual(label, "remove", repr(error))
                    else:
                        if label == "rename":
                            self.moved(path).rename(path)
                        self.fail(f"{label} of {path} succeeded while it was pinned ({stage})")
            self.assertTrue(path.is_dir())

    def assertReleased(self, *paths):
        """Each directory can be renamed (and is put back)."""
        for path in paths:
            path.rename(self.moved(path))
            self.moved(path).rename(path)

    def pin(self, path, trusted=True):
        root, parts = ws._normalize(path)
        return ws._PinnedDirectory(root, parts, trusted_by=self.user if trusted else None)

    def test_a_pinned_directory_and_its_ancestors_cannot_be_renamed_or_removed_until_released(self):
        for trusted in (True, False):
            with self.subTest(trusted=trusted):
                self.assertReleased(self.inner, self.outer, self.base)   # nothing holds them yet
                with self.pin(self.inner, trusted):
                    self.assertHeld(self.inner, self.outer, self.base, stage="pinned")
                self.assertReleased(self.inner, self.outer, self.base)

    def test_the_handles_are_what_holds_the_directory_not_its_permissions(self):
        # The same handles opened as before the fix (attributes and READ_CONTROL only) restrain nothing:
        # this is the behaviour the traverse access was added to end, kept here as a control.
        with patch.object(ws, "_PIN_ACCESS", 0x80):
            with self.pin(self.inner):
                self.inner.rename(self.moved(self.inner))
                self.moved(self.inner).rename(self.inner)

    def test_atomic_writes_hold_the_directory_through_creation_and_replacement(self):
        for private in (True, False):
            directory = self.base / f"written private={private}"
            ws.ensure_private_directory(directory)
            stages = []
            real_write, real_move = ws._write_all, ws._MoveFileExW

            def write_all(handle, data):
                stages.append("while the temporary file is open")
                self.assertHeld(directory, self.base, stage=stages[-1])
                return real_write(handle, data)

            def move(source, target, flags):
                stages.append("after the temporary file is closed, before the replacement")
                self.assertHeld(directory, self.base, stage=stages[-1])
                return real_move(source, target, flags)

            with self.subTest(private=private):
                for content in (b"first\n", b"second\n"):   # a creation, then a replacement
                    with patch.object(ws, "_write_all", write_all), patch.object(ws, "_MoveFileExW", move):
                        ws.atomic_write_file(directory / "state.conf", content, private=private)
                    self.assertEqual((directory / "state.conf").read_bytes(), content)
                self.assertEqual(len(stages), 4)
                self.assertEqual(sorted(os.listdir(directory)), ["state.conf"])   # no temporary file is left
                self.assertReleased(directory, self.base)

    def test_the_other_path_based_operations_hold_the_directory_too(self):
        observed = []
        real = ws._verify_new_private

        def verify(handle, path, user):
            observed.append(path)
            self.assertHeld(self.inner, self.outer, stage="create_private_file")
            return real(handle, path, user)

        with patch.object(ws, "_verify_new_private", verify):
            ws.create_private_file(self.inner / "new.env", SECRET)
        self.assertEqual(len(observed), 1)
        self.assertEqual(ws.read_private_file(self.inner / "new.env"), SECRET)
        self.assertReleased(self.inner, self.outer)

    def test_a_directory_replaced_by_a_junction_between_operations_is_refused(self):
        import _winapi
        elsewhere = self.base / "elsewhere"
        ws.ensure_private_directory(elsewhere)
        ws.atomic_write_file(self.inner / "state.conf", b"kept\n", private=False)
        with self.pin(self.inner):
            # While it is pinned the directory cannot be moved aside, so nothing can take its place.
            self.assertHeld(self.inner, stage="before the swap")
            self.assertRaises(OSError, _winapi.CreateJunction, str(elsewhere), str(self.inner))
        self.inner.rename(self.moved(self.inner))
        _winapi.CreateJunction(str(elsewhere), str(self.inner))
        self.addCleanup(lambda: os.path.lexists(self.inner) and os.rmdir(self.inner))   # the junction itself
        for label, operation in (
                ("pin", lambda: self.pin(self.inner / "x").__enter__()),
                ("plain write", lambda: ws.atomic_write_file(self.inner / "state.conf", b"x", private=False)),
                ("private write", lambda: ws.atomic_write_file(self.inner / "state.conf", b"x", private=True)),
                ("create", lambda: ws.create_private_file(self.inner / "new.env", SECRET)),
                ("directory", lambda: ws.ensure_private_directory(self.inner / "new"))):
            with self.subTest(label), self.assertRaises(ws.UnsafePathError):
                operation()
        self.assertEqual(os.listdir(elsewhere), [])
        self.assertEqual((self.moved(self.inner) / "state.conf").read_bytes(), b"kept\n")

    def test_a_failed_acquisition_holds_nothing_afterwards(self):
        import _winapi
        elsewhere = self.base / "elsewhere"
        ws.ensure_private_directory(elsewhere)
        link = self.inner / "link"
        _winapi.CreateJunction(str(elsewhere), str(link))
        self.addCleanup(lambda: os.path.lexists(link) and os.rmdir(link))
        for label, path, expected in (("a junction part way", link / "below", ws.UnsafePathError),
                                      ("a missing component", self.inner / "absent" / "below", FileNotFoundError)):
            with self.subTest(label):
                self.assertRaises(expected, self.pin(path).__enter__)
                self.assertReleased(self.outer, self.base)   # every handle taken on the way was closed

    def test_a_directory_that_cannot_be_traversed_fails_closed_and_is_not_repaired(self):
        blocked = self.base / "no traverse"
        ws.ensure_private_directory(blocked)
        below = blocked / "below"
        ws.ensure_private_directory(below)
        icacls(blocked, "/deny", f"*{self.user}:(X)")
        self.addCleanup(icacls, blocked, "/remove:d", f"*{self.user}")
        before = ws.security_descriptor_sddl(blocked)
        operations = {
            "pin": lambda: self.pin(below).__enter__(),
            "pin without the trust check": lambda: self.pin(below, trusted=False).__enter__(),
            "plain write": lambda: ws.atomic_write_file(below / "state.conf", b"x", private=False),
            "private write": lambda: ws.atomic_write_file(below / "state.conf", b"x", private=True),
            "create": lambda: ws.create_private_file(below / "new.env", SECRET),
            "directory": lambda: ws.ensure_private_directory(below / "new"),
        }
        for label, operation in operations.items():
            with self.subTest(label):
                try:
                    operation()
                except PermissionError as error:
                    self.assertEqual(error.winerror, self.ACCESS_DENIED, repr(error))
                else:
                    context = token_context()
                    if context["privileges"].get("SeBackupPrivilege") == "enabled":
                        self.skipTest(f"NOT VERIFIED here: SeBackupPrivilege is enabled, which grants traverse "
                                      f"access whatever the DACL says (token {context})")
                    self.fail(f"{label} succeeded although traverse access is denied; token {context}")
        self.assertEqual(ws.security_descriptor_sddl(blocked), before, "the DACL was changed")
        self.assertEqual(os.listdir(below), [])
        self.assertReleased(self.base)   # nothing is left open above the refused directory


@unittest.skipIf(WINDOWS, "non-Windows behaviour")
class NonWindowsTests(unittest.TestCase):
    def test_operations_fail_explicitly(self):
        for call in (ws.current_user_sid, lambda: ws.ensure_private_directory("x"),
                     lambda: ws.create_private_file("x", b""), lambda: ws.read_private_file("x"),
                     lambda: ws.atomic_write_file("x", b"", private=True), lambda: ws.chain_exposures("x"),
                     lambda: ws.path_exposures("x"), lambda: ws.effective_rights("x", "S-1-1-0")):
            with self.assertRaises(ws.UnsupportedPlatformError):
                call()


class DirectoryPolicyTests(unittest.TestCase):
    """The three directory policies of StoreDirectory, decided from a descriptor alone; runs on any platform.

    StoreDirectory.open's root (trusted_owner=True) needs a trusted owner and no outside principal with
    replacement rights; an outside principal that may only add entries ("modify") is not refused there. An ordinary
    child (private=False) refuses modify as well, and a private child refuses any outside grant.
    """
    USER, USERS, OTHER = "S-1-5-21-1000000001-1000000002-1000000003-1001", "S-1-5-32-545", "S-1-5-21-9-9-9-1002"
    MODIFY_ONLY = 0x2 | 0x4                                   # FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY
    REPLACING = {"delete": 0x00010000, "delete-children": 0x0040, "change-permissions": 0x00040000,
                 "take-ownership": 0x00080000}
    ROOT, ORDINARY, PRIVATE = (dict(private=False, trusted_owner=True), dict(private=False, trusted_owner=False),
                               dict(private=True, trusted_owner=False))

    def descriptor(self, *grants, owner=None):
        aces = [ws.Ace(ws.ACCESS_ALLOWED_ACE_TYPE, 0, ws.FILE_ALL_ACCESS, self.USER),
                ws.Ace(ws.ACCESS_ALLOWED_ACE_TYPE, 0, ws.FILE_ALL_ACCESS, ws.SYSTEM_SID)]
        aces += [ws.Ace(ws.ACCESS_ALLOWED_ACE_TYPE, 0, mask, sid) for sid, mask in grants]
        return ws.Descriptor(owner or self.USER, True, tuple(aces))

    def decide(self, descriptor, policy, created=False):
        found = ws._directory_problems(descriptor, r"C:\fixture", self.USER, created=created, **policy)
        return found and found[0]

    def test_modify_only_exposure_is_accepted_for_the_opened_root_and_refused_below_it(self):
        exposed = self.descriptor((self.USERS, self.MODIFY_ONLY))
        self.assertEqual(ws.rights_from_mask(self.MODIFY_ONLY), ("modify",))
        self.assertIsNone(self.decide(exposed, self.ROOT))
        self.assertEqual(self.decide(exposed, self.ORDINARY), "exposed")
        self.assertIn(f"{self.USERS} modify", ws._directory_problems(exposed, "x", self.USER, created=False, **self.ORDINARY)[1])
        self.assertEqual(self.decide(exposed, self.PRIVATE), "exposed")

    def test_replacement_exposure_is_refused_everywhere(self):
        for name, mask in self.REPLACING.items():
            with self.subTest(right=name):
                exposed = self.descriptor((self.USERS, mask))
                self.assertEqual(ws.rights_from_mask(mask), (name,))
                for policy in (self.ROOT, self.ORDINARY, self.PRIVATE):
                    self.assertEqual(self.decide(exposed, policy), "exposed", policy)
                self.assertIn(f"{self.USERS} {name}", ws._directory_problems(exposed, "x", self.USER, created=False,
                                                                           **self.ROOT)[1])

    def test_untrusted_ownership_is_refused_and_trusted_ownership_only_for_the_root(self):
        for owner in (self.USERS, self.OTHER):
            with self.subTest(owner=owner):
                for policy in (self.ROOT, self.ORDINARY, self.PRIVATE):
                    self.assertEqual(self.decide(self.descriptor(owner=owner), policy), "owner", policy)
        for owner in (ws.SYSTEM_SID, ws.ADMINISTRATORS_SID, ws.TRUSTED_INSTALLER_SID):
            with self.subTest(owner=owner):
                self.assertIsNone(self.decide(self.descriptor(owner=owner), self.ROOT))
                self.assertEqual(self.decide(self.descriptor(owner=owner), self.ORDINARY), "owner")
                self.assertEqual(self.decide(self.descriptor(owner=owner), self.PRIVATE), "owner")

    def test_the_private_child_policy_refuses_any_outside_grant(self):
        readable = self.descriptor((self.USERS, 0x1))
        self.assertIsNone(self.decide(readable, self.ROOT))
        self.assertIsNone(self.decide(readable, self.ORDINARY))          # read is not modify
        self.assertEqual(self.decide(readable, self.PRIVATE), "exposed")
        administrators = self.descriptor((ws.ADMINISTRATORS_SID, ws.FILE_ALL_ACCESS))
        self.assertIsNone(self.decide(administrators, self.PRIVATE))
        self.assertEqual(self.decide(administrators, self.PRIVATE, created=True), "exposed")   # created: user and SYSTEM
        self.assertIsNone(self.decide(self.descriptor(), self.PRIVATE))

    def test_open_and_its_chain_are_wired_to_the_replacement_policy(self):
        """StoreDirectory.open checks its root with trusted_owner=True, and _PinnedDirectory checks every directory
        above with REPLACE_RIGHTS; child() keeps the stricter default. Read from the source, so it runs anywhere."""
        import ast
        tree = ast.parse((ROOT / "scripts" / "windows_support.py").read_text(encoding="utf-8"))
        classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
        methods = {f"{cls}.{item.name}": item for cls, node in classes.items() for item in node.body
                   if isinstance(item, ast.FunctionDef)}

        def calls(method, name):
            return [node for node in ast.walk(methods[method]) if isinstance(node, ast.Call)
                    and getattr(node.func, "attr", getattr(node.func, "id", None)) == name]

        def keywords(call):
            return {keyword.arg: ast.unparse(keyword.value) for keyword in call.keywords}
        (opened,) = calls("StoreDirectory.open", "_child_of")
        self.assertEqual({k: v for k, v in keywords(opened).items() if k in ("private", "create", "trusted_owner")},
                         {"private": "False", "create": "False", "trusted_owner": "True"})
        (pinned,) = calls("StoreDirectory.open", "_PinnedDirectory")
        self.assertEqual(keywords(pinned), {"trusted_by": "user"})
        (chain,) = calls("_PinnedDirectory.__enter__", "_exposures")
        self.assertEqual(ast.unparse(chain.args[3]), "REPLACE_RIGHTS")
        (child,) = calls("StoreDirectory.child", "_child_of")
        self.assertNotIn("trusted_owner", keywords(child))
        self.assertEqual(ws.MODIFY_RIGHTS - ws.REPLACE_RIGHTS, {"modify"})


class DirectoryNameLengthTests(unittest.TestCase):
    """The private-directory name limit; pure validation, runs on any platform."""

    def test_limit_counts_utf16_code_units(self):
        accepted = {"x" * 255: 255, "\U0001F600" * 127 + "x": 255, "ñ日本": 3, "x": 1}
        for name, units in accepted.items():
            with self.subTest(units=units, characters=len(name)):
                self.assertEqual(ws._directory_name_units(name), units)
        self.assertEqual(len("\U0001F600" * 128), 128)  # fewer Python characters than the limit, but 256 units
        for name in ("x" * 256, "\U0001F600" * 128, "x" * 254 + "\U0001F600", "x" * 32769, "x" * 65536):
            with self.subTest(characters=len(name)):
                with self.assertRaisesRegex(ws.UnsafePathError, "UTF-16 code units") as caught:
                    ws._directory_name_units(name)
                self.assertLess(len(str(caught.exception)), 200)
                self.assertNotIn("xxxxxxxx", str(caught.exception))

    def test_empty_non_string_and_unpaired_surrogate_names_are_refused(self):
        for name in ("", None, b"x", "\ud800"):
            with self.subTest(name=name):
                with self.assertRaises(ws.UnsafePathError):
                    ws._directory_name_units(name)


DESKTOP = "npipe:////./pipe/dockerDesktopLinuxEngine"  # the endpoint Docker Desktop's desktop-linux context uses
ENGINE = "npipe:////./pipe/docker_engine"  # the CLI's built-in default on Windows
REMOTE = "npipe:////remote.example/pipe/docker_engine"
Output = check.Output


class FakeDocker:
    """Simulated docker CLI. It answers from tables and never runs or contacts anything.

    precedence decides which selector wins when both DOCKER_HOST and DOCKER_CONTEXT
    are set ("host" is what docker 29.9.3 does on the test host; "context" is the
    other model). overrides maps an argument prefix to an Output, None, or a list
    of them returned in turn (the last one repeats).
    """
    def __init__(self, environ, precedence="host", current="desktop-linux", overrides=None):
        self.environ, self.precedence, self.current = environ, precedence, current
        self.contexts = {"desktop-linux": DESKTOP, "remote": REMOTE}
        self.overrides, self.calls = dict(overrides or {}), []

    def selected(self):
        host, context = self.environ.get("DOCKER_HOST"), self.environ.get("DOCKER_CONTEXT")
        if host and (self.precedence == "host" or not context):
            return "default"
        return context or self.current

    def __call__(self, *args):
        self.calls.append(args)
        if args[:2] in self.overrides:
            answer = self.overrides[args[:2]]
            if isinstance(answer, list):
                return answer.pop(0) if len(answer) > 1 else answer[0]
            return answer
        if args[:2] == ("context", "show"):
            return Output(0, self.selected() + "\n", "")
        if args[:2] == ("context", "inspect"):
            name = args[-1]
            host = (self.environ.get("DOCKER_HOST") or ENGINE) if name == "default" else self.contexts.get(name)
            return Output(0, json.dumps(host) + "\n", "") if host else Output(1, "", f"context {name!r} not found")
        if args[:2] == ("compose", "version"):
            return Output(0, "2.40.3\n", "")
        if args[0] == "version" and ".Client" in args[-1]:
            return Output(0, json.dumps({"Version": "29.9.3", "ApiVersion": "1.52", "Os": "windows", "Arch": "amd64"}), "")
        if args[0] == "version":
            return Output(0, json.dumps({"Version": "29.0.1", "Os": "linux", "Arch": "amd64",
                                         "KernelVersion": "6.6.87.2-microsoft-standard-WSL2",
                                         "Platform": {"Name": "Docker Desktop"}}), "")
        if args[0] == "info":
            return Output(0, json.dumps({"OSType": "linux", "SecurityOptions": ["name=seccomp,profile=builtin"],
                                         "MemTotal": 8 << 30, "NCPU": 8}), "")
        raise AssertionError(f"unexpected docker call {args}")

    def daemon_calls(self):
        return [args for args in self.calls if args[0] in ("version", "info")]


class CheckerDecisionTests(unittest.TestCase):
    """Decision logic of windows_check.py with simulated CLIs; runs on any platform."""

    def docker(self, environ=None, **fake):
        environ = dict(environ or {})
        cli = FakeDocker(environ, **fake)
        results, details = check.check_docker(docker=cli, environ=environ, cli="C:\\fake\\docker.exe")
        return {result.name: result for result in results}, details, cli

    def assert_refused(self, results, details, cli, *, action=None):
        endpoint = results["endpoint"]
        self.assertEqual(endpoint.status, "FAIL", endpoint)
        self.assertEqual(results["engine"].status, "FAIL")
        self.assertEqual(cli.daemon_calls(), [], "a daemon was queried through a refused endpoint")
        self.assertEqual(details, {})
        for result in results.values():
            self.assertNotIn("remote.example", repr(result))
        if action:
            self.assertIn(action, endpoint.action)

    def test_local_desktop_pipes_are_accepted(self):
        for host in (DESKTOP, ENGINE, "npipe:////./pipe/docker_engine_linux"):
            with self.subTest(host=host):
                summary, local = check.endpoint_summary(host)
                self.assertTrue(local, summary)
                self.assertIn(host.rsplit("/", 1)[1], summary)

    def test_remote_and_malformed_pipes_are_refused(self):
        remote = [REMOTE, "npipe:////localhost/pipe/docker_engine", "npipe:////127.0.0.1/pipe/docker_engine",
                  "npipe:////REMOTE.EXAMPLE/PIPE/docker_engine", "npipe:////remote.example/pipe/a/b",
                  "npipe://remote.example/pipe/docker_engine", "npipe:////?/pipe/docker_engine"]
        malformed = ["npipe://./pipe/docker_engine", "npipe:///./pipe/docker_engine", "npipe:////./pipe/",
                     "npipe:////./pipe/a/b", "npipe:////./pipe/../docker_engine", "npipe:////./pipe/x?y=1",
                     "npipe:////./pipe/docker engine", "npipe:////./notpipe/x", "npipe:////.", "npipe://",
                     "NPIPE:////./pipe/docker_engine", " npipe:////./pipe/docker_engine",
                     "npipe:////./pipe/docker_engine\n", "npipe:\\\\remote.example\\pipe\\docker_engine",
                     "npipe:////./pipe/" + "x" * 81]
        for host in remote + malformed:
            with self.subTest(host=host):
                summary, local = check.endpoint_summary(host)
                self.assertFalse(local, summary)
                self.assertNotIn("remote.example", summary.lower())
                self.assertNotIn("localhost", summary)
                self.assertIn("address not shown", summary)
        for host in remote[:5]:
            self.assertIn("server component is not '.'", check.endpoint_summary(host)[0])

    def test_unsupported_transports_are_refused(self):
        for host in ("tcp://127.0.0.1:2375", "tcp://localhost:2376", "unix:///var/run/docker.sock",
                     "ssh://user@remote.example", "fd://", "http://localhost:2375", "docker_engine", "", None, 7):
            with self.subTest(host=host):
                summary, local = check.endpoint_summary(host)
                self.assertFalse(local, summary)
                for secret in ("127.0.0.1", "localhost", "user@", "remote.example", "docker.sock"):
                    self.assertNotIn(secret, summary)

    def test_remote_context_never_passes_or_contacts_a_daemon(self):
        results, details, cli = self.docker(current="remote")
        self.assert_refused(results, details, cli)
        self.assertIn("server component is not '.'", results["endpoint"].observed)
        results, details, cli = self.docker({"DOCKER_HOST": REMOTE})
        self.assert_refused(results, details, cli)
        results, details, cli = self.docker({"DOCKER_HOST": "tcp://203.0.113.9:2376"})
        self.assert_refused(results, details, cli)
        self.assertNotIn("203.0.113.9", repr(results))

    def test_consistent_local_selection_passes(self):
        cases = [({}, "docker CLI configuration"), ({"DOCKER_CONTEXT": "desktop-linux"}, "DOCKER_CONTEXT"),
                 ({"DOCKER_HOST": DESKTOP}, "DOCKER_HOST")]
        for environ, source in cases:
            for precedence in ("host", "context"):
                with self.subTest(environ=environ, precedence=precedence):
                    results, details, cli = self.docker(environ, precedence=precedence)
                    endpoint = results["endpoint"]
                    self.assertEqual(endpoint.status, "PASS", endpoint)
                    self.assertIn(source, endpoint.observed)
                    self.assertIn("unchanged before and after", endpoint.observed)
                    self.assertEqual(results["engine"].status, "PASS")
                    self.assertTrue(details)
                    shows = [i for i, args in enumerate(cli.calls) if args[:2] == ("context", "show")]
                    daemon = [i for i, args in enumerate(cli.calls) if args[0] in ("version", "info")]
                    self.assertEqual(len(shows), 2)
                    self.assertLess(shows[0], min(daemon))
                    self.assertGreater(shows[1], max(daemon))
                    if environ:
                        self.assertIn("values not shown", endpoint.observed)
                        self.assertNotIn("npipe:", endpoint.observed)

    def test_both_variables_must_identify_the_same_endpoint(self):
        conflicts = [{"DOCKER_HOST": REMOTE, "DOCKER_CONTEXT": "desktop-linux"},  # local-looking context, remote host
                     {"DOCKER_HOST": DESKTOP, "DOCKER_CONTEXT": "remote"},
                     {"DOCKER_HOST": ENGINE, "DOCKER_CONTEXT": "desktop-linux"},  # two different local pipes
                     {"DOCKER_HOST": DESKTOP, "DOCKER_CONTEXT": "missing"},
                     {"DOCKER_HOST": DESKTOP, "DOCKER_CONTEXT": "bad name!"}]
        for environ in conflicts:
            for precedence in ("host", "context"):
                with self.subTest(environ=environ, precedence=precedence):
                    results, details, cli = self.docker(environ, precedence=precedence)
                    self.assert_refused(results, details, cli, action="Unset one of them")
        for precedence in ("host", "context"):
            with self.subTest("agreeing", precedence=precedence):
                results, _, _ = self.docker({"DOCKER_HOST": DESKTOP, "DOCKER_CONTEXT": "desktop-linux"},
                                            precedence=precedence)
                self.assertEqual(results["endpoint"].status, "PASS", results["endpoint"])
                self.assertIn("same endpoint", results["endpoint"].observed)

    def test_selection_that_disagrees_with_the_environment_is_refused(self):
        cases = [({"DOCKER_HOST": DESKTOP}, {("context", "show"): Output(0, "desktop-linux\n", ""),
                                             ("context", "inspect"): Output(0, json.dumps(ENGINE), "")}),
                 ({"DOCKER_CONTEXT": "desktop-linux"}, {("context", "show"): Output(0, "default\n", "")})]
        for environ, overrides in cases:
            with self.subTest(environ=environ):
                self.assert_refused(*self.docker(environ, overrides=overrides))

    def test_failed_timed_out_and_malformed_context_responses_are_refused(self):
        show = [None, Output(None, "", "timed out after 20s"), Output(1, "", "error"), Output(0, "", ""),
                Output(0, "desktop-linux\ndefault\n", ""), Output(0, "bad name!\n", ""), Output(0, "-x\n", "")]
        inspect = [None, Output(None, "", "timed out after 20s"), Output(1, "", "not found"), Output(0, "not json", ""),
                   Output(0, "null\n", ""), Output(0, "42\n", ""), Output(0, '""\n', ""), Output(0, '["x"]', "")]
        for answer in show:
            with self.subTest(show=answer):
                self.assert_refused(*self.docker(overrides={("context", "show"): answer}))
        for answer in inspect:
            with self.subTest(inspect=answer):
                self.assert_refused(*self.docker(overrides={("context", "inspect"): answer}))

    def test_selection_changing_during_daemon_queries_is_refused(self):
        changes = {"context": {("context", "show"): [Output(0, "desktop-linux\n", ""), Output(0, "default\n", "")]},
                   "endpoint": {("context", "inspect"): [Output(0, json.dumps(DESKTOP), ""),
                                                         Output(0, json.dumps(ENGINE), "")]},
                   "failure afterwards": {("context", "show"): [Output(0, "desktop-linux\n", ""),
                                                                Output(None, "", "timed out after 20s")]}}
        for label, overrides in changes.items():
            with self.subTest(label):
                results, details, _ = self.docker(overrides=overrides)
                self.assertEqual(results["endpoint"].status, "FAIL")
                self.assertIn("changed", results["endpoint"].observed)
                self.assertEqual(results["engine"].status, "FAIL")
                self.assertEqual(details, {})

    def powershell(self, answers):
        probed = []

        def probe(path):
            probed.append(path)
            return answers[path]
        results = check.assess_powershell(list(answers), probe)
        return [(r.status, r.name) for r in results], results, probed

    def test_no_powershell_candidates_fails(self):
        statuses, results, _ = self.powershell({})
        self.assertEqual(statuses, [("FAIL", "pwsh")])
        self.assertIn("not found", results[-1].observed)

    def test_unusable_powershell_candidates_fail_the_requirement(self):
        unusable = {"missing or unexecutable": None, "timed out": Output(None, "", "timed out after 20s"),
                    "nonzero exit": Output(1, "7.5.4\n", "boom"), "empty": Output(0, "", ""),
                    "malformed": Output(0, "garbage Standard\n", ""), "major only": Output(0, "7\n", ""),
                    "Windows PowerShell": Output(0, "5.1.26100.1 Legacy RemoteSigned\n", ""),
                    "old 7.x": Output(0, "7.2.24 Legacy RemoteSigned\n", ""), "6.x": Output(0, "6.2.7\n", "")}
        for label, answer in unusable.items():
            with self.subTest(label):
                statuses, results, _ = self.powershell({f"C:\\{label}\\pwsh.exe": answer})
                self.assertEqual(statuses, [("WARN", "pwsh candidate"), ("FAIL", "pwsh")], results)
        statuses, results, _ = self.powershell({f"C:\\{label}\\pwsh.exe": answer for label, answer in unusable.items()})
        self.assertEqual(statuses[-1], ("FAIL", "pwsh"))
        self.assertEqual(statuses[:-1], [("WARN", "pwsh candidate")] * len(unusable))

    def test_broken_or_old_candidates_do_not_block_a_supported_one(self):
        answers = {"C:\\broken\\pwsh.exe": None, "C:\\old\\pwsh.exe": Output(0, "7.2.0 Legacy RemoteSigned\n", ""),
                   "C:\\Program Files\\PowerShell\\7\\pwsh.exe": Output(0, "7.5.4 Standard RemoteSigned\n", ""),
                   "C:\\never probed\\pwsh.exe": None}
        statuses, results, probed = self.powershell(answers)
        self.assertEqual(statuses, [("WARN", "pwsh candidate"), ("WARN", "pwsh candidate"), ("PASS", "pwsh")])
        self.assertNotIn("FAIL", [status for status, _ in statuses])
        self.assertEqual(probed, list(answers)[:3])
        self.assertIn("7.5.4", results[-1].observed)

    def test_supported_candidate_alone_passes(self):
        for version in ("7.3.0", "7.5.4", "7.6.0-preview.5", "8.0.1"):
            with self.subTest(version):
                statuses, results, _ = self.powershell({"C:\\pwsh.exe": Output(0, f"{version} Standard Bypass\n", "")})
                self.assertEqual(statuses, [("PASS", "pwsh")])
                self.assertIn("native argument passing Standard", results[0].observed)


STUB = r'''
import hashlib, json, os, sys
data = sys.stdin.buffer.read() if os.environ.get("SAFEBROWSE_STUB_STDIN") else b""
with open(os.environ["SAFEBROWSE_STUB_LOG"], "w", encoding="utf-8") as f:
    json.dump({"argv": sys.argv[1:], "cwd": os.getcwd(), "script": os.path.abspath(__file__),
               "executable": sys.executable, "version": list(sys.version_info[:2]),
               "stdin": [len(data), hashlib.sha256(data).hexdigest()]}, f)
if os.environ.get("SAFEBROWSE_STUB_OUTPUT"):
    sys.stdout.buffer.write("caf\u00e9 \u65e5\u672c \u2713\nsecond line\n".encode("utf-8"))
    sys.stderr.buffer.write("diagnostic \u00fc\n".encode("utf-8"))
sys.exit(int(os.environ.get("SAFEBROWSE_STUB_EXIT", "0")))
'''

TRICKY = ["run", "--url", 'https://example.com/?q="quoted"&a=1&b=$HOME&c=`id`&d=$(whoami)',
          "two words", "", "trailing\\", "C:\\dir with space\\", '\\"', 'a"b', "it's", "-Verbose",
          "--", "-c", "%PATH%", "!x!", "^caret", "a&b|c<d>e", "\u00fcn\u00efc\u00f8d\u00e9 \u65e5\u672c", "@splat",
          "$null"]
# A bare --% is PowerShell's stop-parsing token: `pwsh -File` consumes it before the
# script's $args exists, so no wrapper can forward it. This is documented, not tested.


def find_pwsh():
    """PowerShell 7.3+ for the wrapper tests, or None. Candidates come from ws.pwsh_candidates: absolute paths only."""
    for candidate in ws.pwsh_candidates():
        try:
            result = run(candidate, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                         "$PSVersionTable.PSVersion.ToString()", text=True)
        except OSError:
            continue
        match = re.match(r"(\d+)\.(\d+)", result.stdout.strip())
        if result.returncode == 0 and match and (int(match[1]), int(match[2])) >= (7, 3):
            return candidate
    return None


PWSH = find_pwsh() if WINDOWS else None


@unittest.skipUnless(PWSH, "PowerShell 7.3+ wrapper tests require Windows and pwsh")
class WrapperTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="safebrowse wrapper "))
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.checkout = self.base / "checkout with spaces \u00f1 \u65e5\u672c"
        (self.checkout / "scripts").mkdir(parents=True)
        shutil.copyfile(ROOT / "safebrowse.ps1", self.checkout / "safebrowse.ps1")
        (self.checkout / "scripts/safebrowse.py").write_text(STUB, encoding="utf-8")
        self.elsewhere = self.base / "another directory"
        self.elsewhere.mkdir()
        self.log = self.base / "stub.json"

    def environment(self, **env):
        environment = {k: v for k, v in os.environ.items()
                       if k not in ("SAFEBROWSE_PYTHON", "PSExecutionPolicyPreference")}
        environment.update(SAFEBROWSE_STUB_LOG=str(self.log), **env)
        return environment

    def invoke(self, *args, shell=None, input=None, **env):
        self.log.unlink(missing_ok=True)
        # Bytes in and out: nothing is decoded or translated by this test harness.
        result = run(shell or PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-File",
                     str(self.checkout / "safebrowse.ps1"), *args, cwd=self.elsewhere, env=self.environment(**env),
                     timeout=60, input=input)
        recorded = json.loads(self.log.read_text(encoding="utf-8")) if self.log.exists() else None
        return result, recorded

    def stderr(self, result):
        return result.stderr.decode("utf-8", "replace")

    def test_arguments_are_forwarded_unchanged(self):
        result, recorded = self.invoke(*TRICKY)
        self.assertEqual(result.returncode, 0, self.stderr(result))
        self.assertEqual(recorded["argv"], TRICKY)
        self.assertEqual(Path(recorded["script"]), self.checkout / "scripts/safebrowse.py")
        self.assertEqual(Path(recorded["cwd"]), self.elsewhere)
        self.assertGreaterEqual(tuple(recorded["version"]), (3, 12))
        self.assertNotIn("windowsapps", recorded["executable"].lower())

    def test_captured_output_and_input_bytes_are_exact(self):
        stdin = "A=1\nB=\u00fcn\u00efc\u00f8d\u00e9 \u65e5\u672c\n".encode("utf-8")
        result, recorded = self.invoke("verify", "\u00e9 & $x", input=stdin, SAFEBROWSE_STUB_OUTPUT="1",
                                       SAFEBROWSE_STUB_STDIN="1", SAFEBROWSE_STUB_EXIT="2")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "caf\u00e9 \u65e5\u672c \u2713\nsecond line\n".encode("utf-8"))
        self.assertEqual(result.stderr, "diagnostic \u00fc\n".encode("utf-8"))
        self.assertEqual(recorded["argv"], ["verify", "\u00e9 & $x"])
        self.assertEqual(recorded["stdin"][0], len(stdin))
        self.assertEqual(recorded["stdin"][1], hashlib.sha256(stdin).hexdigest())

    def test_in_session_invocation_forwards_unchanged(self):
        # Called from inside PowerShell (& script @args); arguments arrive via JSON, not a command string.
        environment = self.environment(SAFEBROWSE_STUB_EXIT="5", WRAPPER=str(self.checkout / "safebrowse.ps1"),
                                       ARGV_JSON=json.dumps(TRICKY))
        command = "$forward = @(ConvertFrom-Json $env:ARGV_JSON -NoEnumerate); & $env:WRAPPER @forward; exit $LASTEXITCODE"
        result = run(PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command, cwd=self.elsewhere,
                     env=environment, timeout=60)
        self.assertEqual(result.returncode, 5, self.stderr(result))
        self.assertEqual(json.loads(self.log.read_text(encoding="utf-8"))["argv"], TRICKY)

    def test_exit_status_is_preserved(self):
        for code in (0, 1, 2, 3, 7, 255):
            with self.subTest(code=code):
                result, recorded = self.invoke("verify", SAFEBROWSE_STUB_EXIT=str(code))
                self.assertEqual(result.returncode, code, self.stderr(result))
                self.assertEqual(recorded["argv"], ["verify"])

    def test_explicit_interpreter_is_verified(self):
        result, recorded = self.invoke("run", SAFEBROWSE_PYTHON=sys.executable)
        self.assertEqual(result.returncode, 0, self.stderr(result))
        self.assertEqual(os.path.normcase(recorded["executable"]), os.path.normcase(sys.executable))
        alias = Path(os.environ["LOCALAPPDATA"]) / "Microsoft/WindowsApps/python.exe"
        rejected = [str(self.base / "missing" / "python.exe"), "python.exe", str(self.checkout / "safebrowse.ps1")]
        if alias.exists():
            rejected.append(str(alias))  # an App Execution Alias must be skipped without running it
        for candidate in rejected:
            with self.subTest(candidate=candidate):
                result, recorded = self.invoke("run", SAFEBROWSE_PYTHON=candidate)
                self.assertEqual(result.returncode, 3)
                self.assertIn("SAFEBROWSE_PYTHON", self.stderr(result))
                self.assertIsNone(recorded)

    def test_a_32_bit_probe_is_rejected_before_starting_the_launcher(self):
        wrapper = self.checkout / "safebrowse.ps1"
        probe = 'struct.calcsize("P") * 8'
        text = wrapper.read_text(encoding="utf-8")
        self.assertEqual(text.count(probe), 1)
        # Let the test interpreter report 32-bit width without needing x86 Python on the runner.
        wrapper.write_text(text.replace(probe, "32"), encoding="utf-8")
        result, recorded = self.invoke("run", SAFEBROWSE_PYTHON=sys.executable)
        self.assertEqual(result.returncode, 3, self.stderr(result))
        self.assertIn("64-bit Windows CPython", self.stderr(result))
        self.assertIsNone(recorded)

    def test_missing_entry_point_fails_without_fallback(self):
        (self.checkout / "scripts/safebrowse.py").unlink()
        result, recorded = self.invoke("run", "--fresh")
        self.assertEqual(result.returncode, 3)
        self.assertIn("shared Python launcher", self.stderr(result))
        self.assertIn("does not fall back", self.stderr(result))
        self.assertIsNone(recorded)

    def test_windows_powershell_is_refused(self):
        legacy = on_path("powershell")
        if not legacy:
            self.skipTest("NOT VERIFIED: Windows PowerShell 5.1 is not installed")
        result, recorded = self.invoke("run", shell=legacy)
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(recorded)
        message = self.stderr(result)
        if "#requires" not in message.lower() and "7.3" not in message:
            self.skipTest("NOT VERIFIED: Windows PowerShell refused the script before evaluating #Requires: "
                          + message.strip()[:200])


if __name__ == "__main__":
    unittest.main()
