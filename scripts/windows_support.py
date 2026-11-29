"""Windows DACL-based private filesystem primitives for SafeBrowse.

Access control uses Windows security descriptors, never chmod. Principals are
identified by numeric SIDs, so nothing depends on localized account names.

Public API (all paths accept str or os.PathLike):

  current_user_sid() -> str
      Numeric SID of the user that owns this process token.

  ensure_private_directory(path) -> None
      Create one directory (the parent must already exist) with a protected
      DACL granting full control only to the current user and SYSTEM. Its
      name must be 1-255 UTF-16 code units (UnsafePathError otherwise). An
      existing directory is accepted only if it is owned by the current user
      and grants access to no principal other than the current user, SYSTEM,
      Administrators or OWNER RIGHTS; it is never modified.

  create_private_file(path, data) -> None
      Exclusively create a new file whose protected DACL is supplied at
      creation. The descriptor is verified through the open handle before any
      byte is written. Fails with FileExistsError if anything exists there.

  read_private_file(path, *, max_size=1 MiB) -> bytes
      Read an existing regular file only after verifying its owner and DACL.
      An unsafe file is refused and left unchanged; it is never repaired.

  atomic_write_file(path, data, *, private) -> None
      Write a temporary file in the destination directory, close it, then
      replace the destination with MoveFileExW. With private=True the
      temporary file is created with the private descriptor and the final file
      is verified after replacement. With private=False the file inherits the
      destination directory's ACL (for non-secret files Docker must read).

  require_local_ntfs(path) -> None
      Raise unless every existing component of a directory path is a
      non-reparse directory on a fixed local NTFS volume.

  path_exposures(path, rights=MODIFY_RIGHTS) -> list[Exposure]
  chain_exposures(path) -> list[Exposure]
  effective_rights(path, sid) -> tuple[str, ...]
  describe_exposures(exposures) -> str
      Read-only assessments of who outside the trusted set (current user,
      SYSTEM, Administrators, TrustedInstaller) can modify or replace one
      object, or any existing component from the volume root down to a path,
      and what Windows Authz grants one principal (OSError if Authz cannot
      evaluate that SID). They never change anything.

  security_descriptor_sddl(path) -> str
      Read-only diagnostic: owner and DACL of a path as SDDL.

  token_elevated() -> bool
      Whether this process token is elevated (TokenElevation). Membership of
      Administrators alone, in a UAC-filtered token, is not elevation.

  read_input_file(path, *, max_size) -> (bytes, list[Exposure])
      Read a file this user supplies but SafeBrowse does not own (an imported
      WireGuard export). The final component is opened without following a
      link; reparse points, directories and non-disk files are refused; the
      read is bounded. Returns the bytes and the principals outside the trusted
      set that can read the file. The file is never changed.

  StoreDirectory.open(path) -> StoreDirectory or None
      An existing directory held open, with every component from the volume
      root pinned. The directory and each directory above it must be owned by
      a trusted principal and replaceable (delete, delete-children,
      change-permissions, take-ownership) by no one else: the chain rule of
      create_private_file. It does NOT require the directory to be
      unmodifiable by others; adding entries to it is not refused here (the
      launcher's checkout-integrity check in windows_check is the stricter,
      separate test). Directories opened inside it through child() have their
      own, stricter policies. Every operation on it
      (child, create_directory, inspect, read_private, write_private, unlink,
      rmdir, names) names one entry directly inside it and goes through
      NtCreateFile relative to its handle, so a path swapped in afterwards is
      never followed. Directories it holds are opened without
      FILE_SHARE_DELETE: they cannot be renamed, deleted or replaced while it
      is open. Creation never requests backup intent and applies the private
      descriptor at creation; names follow the same 255-unit limit.

  native_command_text(text) -> str
      Rewrite the POSIX wrapper commands in a user-facing message (./run.sh and
      the others) as the Windows equivalents. Pure; usable on every platform.

  host_executable(name) -> str
      What to launch for a host program such as docker. Elsewhere the name is
      returned unchanged. On Windows a bare name is resolved once per process
      to <name>.exe in the first ABSOLUTE directory on PATH that holds it, and
      that absolute path is used from then on: CreateProcess would otherwise
      look in the current directory before PATH. Empty, "." and relative PATH
      entries are never searched. ExecutableNotFoundError (a FileNotFoundError)
      if there is none. Usable on every platform (see HostExecutables).

  pwsh_candidates() -> list[str]
      Where PowerShell 7 may be, in order, before anything is run: pwsh.exe
      under host_executable's PATH rule, then
      <ProgramFiles>\\PowerShell\\7\\pwsh.exe, but only when ProgramFiles is an
      explicitly absolute directory (absolute_directory, no unexpanded %).
      A missing, empty, relative, drive-relative or root-relative value
      contributes no candidate; it is never resolved against the current
      directory. Callers still check existence and the version.

Directory boundary: ensure_private_directory, create_private_file,
read_private_file and atomic_write_file(private=True) also require that no
principal outside the trusted set holds delete, delete-children, change-permissions or
take-ownership rights over any existing directory from the volume root to the
file, and that each such directory is owned by a trusted principal. Otherwise
another account could delete, rename or replace the private file or one of its
directories without ever reading the file, so the operation fails with
InsecurePermissionsError. This is evaluated from the ACEs themselves: deny
ACEs are credited only for the same SID or Everyone, so membership-based
denies are not credited and the result errs towards refusal.

This protects one operation at a time. Directory handles are held only while
an operation runs; between operations the files and directories are protected
only by their DACLs. These helpers do not establish the integrity of a
checkout's code, which needs the separate tree assessment done by
scripts/windows_check.py.

Permission policy: the helper grants FILE_ALL_ACCESS to the current user and
to SYSTEM (S-1-5-18). SYSTEM is included because it already holds backup and
restore privileges that bypass DACLs, and Windows services (backup, indexing,
anti-malware) expect it; excluding it would remove no real exposure. The
helper never grants Administrators (S-1-5-32-544), but verification of
existing objects tolerates an Administrators ACE because administrators can
take ownership of any file regardless. It also tolerates OWNER RIGHTS
(S-1-3-4), which applies only to the owner; the owner must be the current
user. (Python 3.13+ os.mkdir(mode=0o700) produces SYSTEM, Administrators and
OWNER RIGHTS.) Any other allowed ACE, a NULL DACL, an unsupported ACE type or
a different owner is rejected.

Privileges: creation never requests backup intent, so the DACL of the parent
directory decides whether a file or directory may be created even when the
process token has SeBackupPrivilege or SeRestorePrivilege enabled. Files
are created with CreateFileW without FILE_FLAG_BACKUP_SEMANTICS. Directories
are created with NtCreateFile relative to the pinned parent handle, because
CreateDirectoryW (and so os.mkdir) passes FILE_OPEN_FOR_BACKUP_INTENT, which
lets an enabled restore privilege create the directory despite the parent's
DACL. Opens of existing objects that only read (pinning directories, reading
descriptors, read_private_file, the type check in atomic_write_file) use
FILE_FLAG_BACKUP_SEMANTICS, which CreateFileW needs to open a directory; with
SeBackupPrivilege enabled, Windows can grant that read access regardless of
the object's DACL. MoveFileExW opens its source with backup intent; whether an
enabled restore privilege also overrides the checks on the destination during
the rename is not established here, but the temporary file it renames is
created under the destination directory's DACL first.

Paths are lexically normalized and must be drive-letter paths on a fixed local
NTFS volume. UNC, device and \\\\?\\ paths, alternate data streams, reserved
device names and components with trailing dots or spaces are rejected. Every
existing ancestor is opened without following reparse points and held open
for the duration of the operation, with traverse access and without
FILE_SHARE_DELETE. Windows applies share modes only to handles that hold
read, write, execute/traverse or delete access, so it is the traverse access
that makes the missing FILE_SHARE_DELETE count: while the handle is open no
one can open that directory for deletion or renaming, and it cannot be
replaced by a link (and not afterwards: see the directory boundary above).
The caller therefore needs traverse access to every directory from the volume
root; if that open is refused or meets a sharing violation the operation
fails, and nothing falls back to a handle that would not hold the directory
in place. Junctions, symbolic links, mount
points and other reparse points anywhere in the path are rejected, as are
non-regular files and files with more than one hard link.

Errors: all security refusals raise WindowsSecurityError (an OSError) or a
subclass. Win32 failures are raised as OSError with winerror set, so callers
also receive FileExistsError, FileNotFoundError and PermissionError.
Importing this module on other platforms is harmless; calling any operation
there raises UnsupportedPlatformError.
"""
from __future__ import annotations

from contextlib import nullcontext
import errno
from functools import lru_cache
import ntpath
import os
import re
import secrets
import sys
from typing import NamedTuple, Optional, Tuple


__all__ = [
    "ADMINISTRATORS_SID", "EVERYONE_SID", "MODIFY_RIGHTS", "OWNER_RIGHTS_SID", "READ_RIGHTS",
    "REPLACE_RIGHTS", "RIGHTS", "SYSTEM_SID", "TRUSTED_INSTALLER_SID",
    "ExecutableNotFoundError", "Exposure", "HostExecutables", "InsecurePermissionsError", "StoreDirectory",
    "UnsafePathError", "UnsupportedFilesystemError", "UnsupportedPlatformError", "WindowsSecurityError",
    "atomic_write_file", "chain_exposures", "create_private_file", "current_user_sid", "describe_exposures",
    "absolute_directory", "effective_rights", "ensure_private_directory", "host_executable", "native_command_text",
    "path_exposures", "pwsh_candidates", "read_input_file",
    "read_private_file", "require_local_ntfs", "rights_from_mask", "security_descriptor_sddl", "token_elevated",
]

SYSTEM_SID = "S-1-5-18"
ADMINISTRATORS_SID = "S-1-5-32-544"
OWNER_RIGHTS_SID = "S-1-3-4"
EVERYONE_SID = "S-1-1-0"
TRUSTED_INSTALLER_SID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
# CREATOR OWNER and CREATOR GROUP are inheritance placeholders that never appear in a token.
_PLACEHOLDER_SIDS = frozenset({"S-1-3-0", "S-1-3-1"})
DEFAULT_MAX_READ = 1 << 20

# Rights that matter for confidentiality and integrity. On directories, "modify"
# means adding files or subdirectories. Write-attributes and write-EA are not
# counted: they cannot change file contents or names.
RIGHTS = (("read", 0x0001), ("modify", 0x0002 | 0x0004), ("delete-children", 0x0040),
          ("delete", 0x00010000), ("change-permissions", 0x00040000), ("take-ownership", 0x00080000))
READ_RIGHTS = frozenset({"read"})
REPLACE_RIGHTS = frozenset({"delete-children", "delete", "change-permissions", "take-ownership"})
MODIFY_RIGHTS = REPLACE_RIGHTS | {"modify"}


class WindowsSecurityError(OSError):
    """A path, filesystem or security descriptor failed a safety requirement."""

    # A short, fixed classification of the refusal ("link", "reparse", "not-directory", "not-regular",
    # "links", "owner", "exposed", "too-large"), for callers that phrase their own messages. None otherwise.
    reason = None


def _refusal(kind, reason, message):
    error = kind(message)
    error.reason = reason
    return error


class UnsupportedPlatformError(WindowsSecurityError):
    """The operation requires Windows."""


class UnsupportedFilesystemError(WindowsSecurityError):
    """The path is not on a fixed local NTFS volume."""


class UnsafePathError(WindowsSecurityError):
    """The path is malformed, redirected by a reparse point or not a regular object."""


class InsecurePermissionsError(WindowsSecurityError):
    """The owner or DACL grants access beyond the private policy."""


class Ace(NamedTuple):
    type: int
    flags: int
    mask: Optional[int]
    sid: Optional[str]


class Descriptor(NamedTuple):
    owner: Optional[str]
    protected: bool
    aces: Optional[Tuple[Ace, ...]]  # None means a NULL DACL: everyone has full access


class Exposure(NamedTuple):
    """Rights held over one object by a principal outside the trusted set."""
    path: str
    sid: Optional[str]  # None when an ACE could not be evaluated
    rights: Tuple[str, ...]  # names from RIGHTS, "owner" or "unverifiable ACE"
    inherited: bool  # granted only through inherited ACEs


ACCESS_ALLOWED_ACE_TYPE = 0
ACCESS_DENIED_ACE_TYPE = 1
_DENY_ACE_TYPES = {1, 6, 10, 12}  # plain, object, callback and callback-object denies
INHERIT_ONLY_ACE = 0x08
INHERITED_ACE = 0x10
FILE_ALL_ACCESS = 0x001F01FF
_GENERIC_MAPPING = ((0x80000000, 0x00120089), (0x40000000, 0x00120116),
                    (0x20000000, 0x001200A0), (0x10000000, FILE_ALL_ACCESS))
_SID = re.compile(r"S-1-\d+(?:-\d+)+")
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
             *(f"COM{n}" for n in "123456789\u00b9\u00b2\u00b3"),
             *(f"LPT{n}" for n in "123456789\u00b9\u00b2\u00b3")}


def _require_windows():
    if sys.platform != "win32":
        raise UnsupportedPlatformError("Windows DACL operations are only available on Windows")


MAX_COMPONENT_UNITS = 255  # NTFS limit for one name, in UTF-16 code units
_USHORT_MAX = 0xFFFF


def _directory_name_units(name) -> int:
    """Return a directory name's length in UTF-16 code units, or raise UnsafePathError.

    NTFS allows at most 255 code units per component. The bound is checked before
    any native length field is built, so the UNICODE_STRING byte lengths
    (2 bytes per unit, plus a 2-byte terminator in MaximumLength) always fit
    their 16-bit fields instead of wrapping. The name itself is not echoed.
    """
    if not isinstance(name, str) or not name:
        raise UnsafePathError("directory name must be a non-empty string")
    try:
        units = len(name.encode("utf-16-le")) // 2
    except UnicodeEncodeError:
        raise UnsafePathError("directory name is not valid UTF-16 (unpaired surrogate)") from None
    if units > MAX_COMPONENT_UNITS or 2 * units + 2 > _USHORT_MAX:
        raise UnsafePathError(f"directory name is {units} UTF-16 code units long; "
                              f"NTFS allows at most {MAX_COMPONENT_UNITS}")
    return units


_NATIVE_COMMANDS = (("The ./run.sh, ./stop.sh, ./verify.sh, ./logs.sh and ./pin.sh wrappers call these commands.",
                     r"On Windows, .\safebrowse.ps1 <command> [options] runs these commands with a verified Python."),
                    ("./run.sh", r".\safebrowse.ps1 run"), ("./stop.sh", r".\safebrowse.ps1 stop"),
                    ("./verify.sh", r".\safebrowse.ps1 verify"), ("./logs.sh", r".\safebrowse.ps1 logs"),
                    ("./pin.sh", r".\safebrowse.ps1 pin"),
                    ("python3 scripts/safebrowse.py", r"<python.exe> scripts\safebrowse.py"))


def native_command_text(text):
    """A user-facing message with the POSIX wrapper commands written as their Windows equivalents."""
    for posix, windows in _NATIVE_COMMANDS:
        text = text.replace(posix, windows)
    return text


class ExecutableNotFoundError(FileNotFoundError):
    """A host program is in no absolute directory on PATH. Nothing was started."""


def _is_program(path):
    return os.path.exists(path) and not os.path.isdir(path)


def absolute_directory(entry):
    """`entry` as a normalized absolute Windows directory, or None. Pure string handling (ntpath).

    Absolute means a drive or share followed by a root, as in C:\\Tools or \\\\server\\share\\tools.
    Empty, ".", relative ("bin"), drive-relative ("C:bin", "C:") and root-relative ("\\bin") values are
    refused: each would be completed from a current directory. Nothing is made absolute here, and the
    filesystem is not consulted. The PATH rule (HostExecutables.directories) and the ProgramFiles
    fallback (HostExecutables.environment_directory) both use this one test.
    """
    if not isinstance(entry, str) or not entry:
        return None
    drive, rest = ntpath.splitdrive(entry)
    return ntpath.normpath(entry) if drive and rest[:1] in ("\\", "/") else None


class HostExecutables:
    """Which file is launched for a host program named without a directory, such as docker.

    Elsewhere than Windows the name is returned as given and the operating system searches
    PATH, as it always has. On Windows, CreateProcess given a bare name looks in the directory
    of the running program and then in the CURRENT DIRECTORY before it looks at PATH (and
    shutil.which does the same), so a docker.exe lying in whatever directory the user happens
    to be in would run in Docker's place. Here a bare name is resolved instead:

      * only to <name>.exe (the name as given if it already has an extension);
      * only in PATH entries that are absolute (a drive or share, then a root). Empty entries,
        "." and every other relative entry are skipped, so none of them can stand for the
        current directory. An absolute entry is searched even if it is the current directory:
        the user's PATH names it;
      * once. The absolute path found is kept for this process, so a later change of
        directory or of PATH cannot select another file. A failure is not kept.

    A name that already contains a directory is the caller's explicit choice and is returned
    unchanged. No environment variable or option overrides any of this.

    `windows`, `environ` and `is_file` exist for tests: the rule is plain string handling
    (ntpath), so it can be exercised on any platform; what CreateProcess itself does cannot.
    """

    def __init__(self, *, windows=None, environ=None, is_file=None):
        self.windows = sys.platform == "win32" if windows is None else windows
        self.environ, self.is_file, self.found = environ, is_file or _is_program, {}

    def variable(self, name):
        """An environment variable's value, matched without regard to case as Windows does; None when unset."""
        environ = os.environ if self.environ is None else self.environ
        return next((environ[key] for key in environ if key.upper() == name.upper()), None)

    def directories(self):
        """The absolute directories on PATH, in order."""
        found = []
        for entry in (self.variable("PATH") or "").split(";"):
            directory = absolute_directory(entry.strip().strip('"').strip())
            if directory:
                found.append(directory)
        return found

    def environment_directory(self, name):
        """The directory an environment variable names, used exactly as given; None unless it is explicitly absolute.

        Stricter than a PATH entry: the value is not trimmed or unquoted, and one that still contains "%" (an
        unexpanded or unresolvable variable reference) is refused. Nothing is expanded, completed from the current
        directory or checked on disk here.
        """
        value = self.variable(name)
        if not value or "%" in value:
            return None
        return absolute_directory(value)

    def find(self, name):
        """The file a bare name stands for now, or None. Nothing is remembered."""
        file = name if ntpath.splitext(name)[1] else name + ".exe"
        for directory in self.directories():
            candidate = ntpath.join(directory, file)
            if self.is_file(candidate):
                return candidate
        return None

    def resolve(self, name):
        name = os.fspath(name)
        if not self.windows or ntpath.basename(name) != name or not name:
            return name
        key = name.lower()
        if key not in self.found:
            path = self.find(name)
            if path is None:
                file = name if ntpath.splitext(name)[1] else name + ".exe"
                raise ExecutableNotFoundError(
                    f"{file} was not found in any absolute directory on PATH. The current directory and relative "
                    "PATH entries are never searched.")
            self.found[key] = path
        return self.found[key]


HOST_EXECUTABLES = HostExecutables()


def host_executable(name):
    """What to launch for the host program `name`: see HostExecutables. Resolved once per process on Windows."""
    return HOST_EXECUTABLES.resolve(name)


PWSH_UNDER_PROGRAM_FILES = ("PowerShell", "7", "pwsh.exe")


def pwsh_candidates(resolver=None):
    """PowerShell 7 executables worth trying, in order; every one is an absolute Windows path.

    First pwsh.exe as host_executable finds it (an absolute PATH directory; a Microsoft Store App Execution Alias
    there is found like any other file). Then <ProgramFiles>\\PowerShell\\7\\pwsh.exe, only when ProgramFiles is an
    explicitly absolute directory (HostExecutables.environment_directory). Whether the fallback file exists, and
    which version anything reports, is for the caller to check afterwards. Elsewhere than Windows there are none.
    """
    resolver = HOST_EXECUTABLES if resolver is None else resolver
    if not resolver.windows:
        return []
    found = []
    try:
        found.append(resolver.resolve("pwsh"))
    except ExecutableNotFoundError:
        pass
    program_files = resolver.environment_directory("ProgramFiles")
    if program_files:
        found.append(ntpath.join(program_files, *PWSH_UNDER_PROGRAM_FILES))
    unique = {}
    for path in found:
        unique.setdefault(ntpath.normcase(path), path)
    return list(unique.values())


def _component(name):
    """Validate one name relative to an open directory: the UTF-16 limit, then no path syntax at all."""
    _directory_name_units(name)
    if name in (".", "..") or any(c in '\\/:' or ord(c) < 32 for c in name):
        raise UnsafePathError("a name relative to an open directory must be a single plain component")
    return name


def _require_bytes(data):
    if isinstance(data, str) or not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes; encode text explicitly (for example UTF-8 with LF)")
    return bytes(data)


def _normalize(path):
    """Return (volume root, components) without consulting the filesystem."""
    raw = os.fspath(path)
    if isinstance(raw, bytes):
        raw = os.fsdecode(raw)
    if not raw or "\0" in raw:
        raise UnsafePathError("path is empty or contains NUL")
    if raw[:2] in ("\\\\", "//", "\\/", "/\\"):
        raise UnsupportedFilesystemError(f"UNC, device and \\\\?\\ paths are not supported: {raw}")
    for part in re.split(r"[\\/]", raw[2:] if raw[1:2] == ":" else raw):
        if part in ("", ".", ".."):
            continue
        if ":" in part:
            raise UnsafePathError(f"alternate data streams are not supported: {raw}")
        if part != part.rstrip(" ."):
            raise UnsafePathError(f"path components must not end with a dot or space: {raw}")
        if any(c in '<>"|?*' or ord(c) < 32 for c in part):
            raise UnsafePathError(f"path contains characters Windows does not allow: {raw}")
        if part.split(".")[0].rstrip(" ").upper() in _RESERVED:
            raise UnsafePathError(f"reserved device names are not files: {raw}")
    absolute = os.path.abspath(raw)  # lexical (GetFullPathNameW); does not follow links
    drive, rest = os.path.splitdrive(absolute)
    if len(drive) != 2 or drive[1] != ":" or not drive[0].isascii() or not drive[0].isalpha():
        raise UnsupportedFilesystemError(f"only drive-letter paths are supported: {absolute}")
    return drive.upper() + "\\", [part for part in rest.split("\\") if part]


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _PVOID = ctypes.c_void_p
    _PDWORD = ctypes.POINTER(wintypes.DWORD)

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", _PVOID),
                    ("bInheritHandle", wintypes.BOOL)]

    class _FILE_ATTRIBUTE_TAG_INFO(ctypes.Structure):
        _fields_ = [("FileAttributes", wintypes.DWORD), ("ReparseTag", wintypes.DWORD)]

    class _FILE_STANDARD_INFO(ctypes.Structure):
        _fields_ = [("AllocationSize", wintypes.LARGE_INTEGER), ("EndOfFile", wintypes.LARGE_INTEGER),
                    ("NumberOfLinks", wintypes.DWORD), ("DeletePending", wintypes.BOOLEAN),
                    ("Directory", wintypes.BOOLEAN)]

    class _FILE_DISPOSITION_INFO(ctypes.Structure):
        _fields_ = [("DeleteFile", wintypes.BOOLEAN)]

    class _ACE_HEADER(ctypes.Structure):
        _fields_ = [("AceType", wintypes.BYTE), ("AceFlags", wintypes.BYTE), ("AceSize", wintypes.WORD)]

    class _ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [("AceCount", wintypes.DWORD), ("AclBytesInUse", wintypes.DWORD),
                    ("AclBytesFree", wintypes.DWORD)]

    def _function(library, name, restype, *argtypes):
        function = getattr(library, name)
        function.restype = restype
        function.argtypes = argtypes
        return function

    _CreateFileW = _function(_kernel32, "CreateFileW", wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD,
                             wintypes.DWORD, ctypes.POINTER(_SECURITY_ATTRIBUTES), wintypes.DWORD,
                             wintypes.DWORD, wintypes.HANDLE)
    class _UNICODE_STRING(ctypes.Structure):
        _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", _PVOID)]

    class _OBJECT_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Length", wintypes.ULONG), ("RootDirectory", wintypes.HANDLE),
                    ("ObjectName", ctypes.POINTER(_UNICODE_STRING)), ("Attributes", wintypes.ULONG),
                    ("SecurityDescriptor", _PVOID), ("SecurityQualityOfService", _PVOID)]

    class _IO_STATUS_BLOCK(ctypes.Structure):
        _fields_ = [("Status", _PVOID), ("Information", ctypes.c_size_t)]

    _ntdll = ctypes.WinDLL("ntdll")
    _NtCreateFile = _function(_ntdll, "NtCreateFile", ctypes.c_long, ctypes.POINTER(wintypes.HANDLE),
                              wintypes.DWORD, ctypes.POINTER(_OBJECT_ATTRIBUTES), ctypes.POINTER(_IO_STATUS_BLOCK),
                              _PVOID, wintypes.ULONG, wintypes.ULONG, wintypes.ULONG, wintypes.ULONG, _PVOID,
                              wintypes.ULONG)
    _RtlNtStatusToDosError = _function(_ntdll, "RtlNtStatusToDosError", wintypes.ULONG, ctypes.c_long)
    _NtSetInformationFile = _function(_ntdll, "NtSetInformationFile", ctypes.c_long, wintypes.HANDLE,
                                      ctypes.POINTER(_IO_STATUS_BLOCK), _PVOID, wintypes.ULONG, ctypes.c_int)

    class _FILE_RENAME_INFORMATION(ctypes.Structure):
        _fields_ = [("ReplaceIfExists", wintypes.BOOLEAN), ("RootDirectory", wintypes.HANDLE),
                    ("FileNameLength", wintypes.ULONG), ("FileName", wintypes.WCHAR * 1)]

    _FileRenameInformation = 10  # FILE_INFORMATION_CLASS for NtSetInformationFile
    _DeleteFileW = _function(_kernel32, "DeleteFileW", wintypes.BOOL, wintypes.LPCWSTR)
    _MoveFileExW = _function(_kernel32, "MoveFileExW", wintypes.BOOL, wintypes.LPCWSTR, wintypes.LPCWSTR,
                             wintypes.DWORD)
    _CloseHandle = _function(_kernel32, "CloseHandle", wintypes.BOOL, wintypes.HANDLE)
    _ReadFile = _function(_kernel32, "ReadFile", wintypes.BOOL, wintypes.HANDLE, _PVOID, wintypes.DWORD,
                          _PDWORD, _PVOID)
    _WriteFile = _function(_kernel32, "WriteFile", wintypes.BOOL, wintypes.HANDLE, _PVOID, wintypes.DWORD,
                           _PDWORD, _PVOID)
    _FlushFileBuffers = _function(_kernel32, "FlushFileBuffers", wintypes.BOOL, wintypes.HANDLE)
    _GetFileType = _function(_kernel32, "GetFileType", wintypes.DWORD, wintypes.HANDLE)
    _GetFileInformationByHandleEx = _function(_kernel32, "GetFileInformationByHandleEx", wintypes.BOOL,
                                              wintypes.HANDLE, ctypes.c_int, _PVOID, wintypes.DWORD)
    _SetFileInformationByHandle = _function(_kernel32, "SetFileInformationByHandle", wintypes.BOOL,
                                            wintypes.HANDLE, ctypes.c_int, _PVOID, wintypes.DWORD)
    _GetVolumeInformationByHandleW = _function(_kernel32, "GetVolumeInformationByHandleW", wintypes.BOOL,
                                               wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, _PDWORD,
                                               _PDWORD, _PDWORD, wintypes.LPWSTR, wintypes.DWORD)
    _GetDriveTypeW = _function(_kernel32, "GetDriveTypeW", wintypes.UINT, wintypes.LPCWSTR)
    _GetCurrentProcess = _function(_kernel32, "GetCurrentProcess", wintypes.HANDLE)
    _LocalFree = _function(_kernel32, "LocalFree", _PVOID, _PVOID)

    _OpenProcessToken = _function(_advapi32, "OpenProcessToken", wintypes.BOOL, wintypes.HANDLE,
                                  wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
    _GetTokenInformation = _function(_advapi32, "GetTokenInformation", wintypes.BOOL, wintypes.HANDLE,
                                     ctypes.c_int, _PVOID, wintypes.DWORD, _PDWORD)
    _IsValidSid = _function(_advapi32, "IsValidSid", wintypes.BOOL, _PVOID)
    _ConvertSidToStringSidW = _function(_advapi32, "ConvertSidToStringSidW", wintypes.BOOL, _PVOID,
                                        ctypes.POINTER(_PVOID))
    _ConvertStringSecurityDescriptorToSecurityDescriptorW = _function(
        _advapi32, "ConvertStringSecurityDescriptorToSecurityDescriptorW", wintypes.BOOL,
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(_PVOID), ctypes.POINTER(wintypes.ULONG))
    _ConvertSecurityDescriptorToStringSecurityDescriptorW = _function(
        _advapi32, "ConvertSecurityDescriptorToStringSecurityDescriptorW", wintypes.BOOL,
        _PVOID, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(_PVOID), ctypes.POINTER(wintypes.ULONG))
    _GetSecurityInfo = _function(_advapi32, "GetSecurityInfo", wintypes.DWORD, wintypes.HANDLE, ctypes.c_int,
                                 wintypes.DWORD, ctypes.POINTER(_PVOID), ctypes.POINTER(_PVOID),
                                 ctypes.POINTER(_PVOID), ctypes.POINTER(_PVOID), ctypes.POINTER(_PVOID))
    _GetSecurityDescriptorControl = _function(_advapi32, "GetSecurityDescriptorControl", wintypes.BOOL,
                                              _PVOID, ctypes.POINTER(wintypes.WORD), _PDWORD)
    _GetSecurityDescriptorOwner = _function(_advapi32, "GetSecurityDescriptorOwner", wintypes.BOOL, _PVOID,
                                            ctypes.POINTER(_PVOID), ctypes.POINTER(wintypes.BOOL))
    _GetSecurityDescriptorDacl = _function(_advapi32, "GetSecurityDescriptorDacl", wintypes.BOOL, _PVOID,
                                           ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(_PVOID),
                                           ctypes.POINTER(wintypes.BOOL))
    _GetAclInformation = _function(_advapi32, "GetAclInformation", wintypes.BOOL, _PVOID, _PVOID,
                                   wintypes.DWORD, ctypes.c_int)
    _GetAce = _function(_advapi32, "GetAce", wintypes.BOOL, _PVOID, wintypes.DWORD, ctypes.POINTER(_PVOID))
    _ConvertStringSidToSidW = _function(_advapi32, "ConvertStringSidToSidW", wintypes.BOOL, wintypes.LPCWSTR,
                                        ctypes.POINTER(_PVOID))

    class _LUID(ctypes.Structure):
        _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

    class _AUTHZ_ACCESS_REQUEST(ctypes.Structure):
        _fields_ = [("DesiredAccess", wintypes.DWORD), ("PrincipalSelfSid", _PVOID), ("ObjectTypeList", _PVOID),
                    ("ObjectTypeListLength", wintypes.DWORD), ("OptionalArguments", _PVOID)]

    class _AUTHZ_ACCESS_REPLY(ctypes.Structure):
        _fields_ = [("ResultListLength", wintypes.DWORD), ("GrantedAccessMask", _PDWORD),
                    ("SaclEvaluationResults", _PDWORD), ("Error", _PDWORD)]

    _authz = ctypes.WinDLL("authz", use_last_error=True)
    _AuthzInitializeResourceManager = _function(_authz, "AuthzInitializeResourceManager", wintypes.BOOL,
                                                wintypes.DWORD, _PVOID, _PVOID, _PVOID, wintypes.LPCWSTR,
                                                ctypes.POINTER(wintypes.HANDLE))
    _AuthzInitializeContextFromSid = _function(_authz, "AuthzInitializeContextFromSid", wintypes.BOOL,
                                               wintypes.DWORD, _PVOID, wintypes.HANDLE, _PVOID, _LUID, _PVOID,
                                               ctypes.POINTER(wintypes.HANDLE))
    _AuthzAccessCheck = _function(_authz, "AuthzAccessCheck", wintypes.BOOL, wintypes.DWORD, wintypes.HANDLE,
                                  ctypes.POINTER(_AUTHZ_ACCESS_REQUEST), wintypes.HANDLE, _PVOID, _PVOID,
                                  wintypes.DWORD, ctypes.POINTER(_AUTHZ_ACCESS_REPLY), _PVOID)
    _AuthzFreeContext = _function(_authz, "AuthzFreeContext", wintypes.BOOL, wintypes.HANDLE)
    _AuthzFreeResourceManager = _function(_authz, "AuthzFreeResourceManager", wintypes.BOOL, wintypes.HANDLE)

    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    _GENERIC_READ, _GENERIC_WRITE = 0x80000000, 0x40000000
    _DELETE, _READ_CONTROL, _FILE_READ_ATTRIBUTES = 0x00010000, 0x00020000, 0x0080
    _SHARE_READ, _SHARE_WRITE, _SHARE_DELETE = 0x1, 0x2, 0x4
    _CREATE_NEW, _OPEN_EXISTING = 1, 3
    _ATTRIBUTE_DIRECTORY, _ATTRIBUTE_NORMAL, _ATTRIBUTE_REPARSE_POINT = 0x10, 0x80, 0x400
    _FLAG_BACKUP_SEMANTICS, _FLAG_OPEN_REPARSE_POINT = 0x02000000, 0x00200000
    _FILE_TYPE_DISK = 1
    _FileStandardInfo, _FileDispositionInfo, _FileAttributeTagInfo = 1, 4, 9
    _MOVEFILE_REPLACE_EXISTING, _MOVEFILE_WRITE_THROUGH = 0x1, 0x8
    _SE_FILE_OBJECT = 1
    _OWNER_SECURITY_INFORMATION, _GROUP_SECURITY_INFORMATION, _DACL_SECURITY_INFORMATION = 0x1, 0x2, 0x4
    _MAXIMUM_ALLOWED, _AUTHZ_RM_FLAG_NO_AUDIT = 0x02000000, 0x1
    _SE_DACL_PROTECTED = 0x1000
    _SDDL_REVISION_1 = 1
    _TOKEN_QUERY, _TokenUser = 0x0008, 1
    _AclSizeInformation = 2
    _DRIVE_FIXED = 3
    _ERROR_FILE_NOT_FOUND, _ERROR_INSUFFICIENT_BUFFER = 2, 122
    _SYNCHRONIZE = 0x00100000
    _FILE_OPEN, _FILE_CREATE = 1, 2
    _FILE_DIRECTORY_FILE, _FILE_SYNCHRONOUS_IO_NONALERT, _FILE_OPEN_REPARSE_POINT = 0x1, 0x20, 0x00200000
    _FILE_OPEN_FOR_BACKUP_INTENT = 0x4000  # never requested when creating; see the module docstring
    _FILE_NON_DIRECTORY_FILE = 0x40
    _FILE_LIST_DIRECTORY, _FILE_TRAVERSE = 0x0001, 0x0020
    _OBJ_CASE_INSENSITIVE = 0x40
    _STATUS_OBJECT_NAME_COLLISION, _STATUS_NOT_A_DIRECTORY = 0xC0000035, 0xC0000103
    _STATUS_OBJECT_NAME_NOT_FOUND, _STATUS_OBJECT_PATH_NOT_FOUND = 0xC0000034, 0xC000003A
    _STATUS_FILE_IS_A_DIRECTORY = 0xC00000BA
    _IO_REPARSE_TAG_SYMLINK, _IO_REPARSE_TAG_MOUNT_POINT = 0xA000000C, 0xA0000003
    _FileFullDirectoryInfo, _FileFullDirectoryRestartInfo = 14, 15
    _ERROR_NO_MORE_FILES = 18
    _TokenElevation = 20
    _CHUNK = 1 << 20


def _win_error(context, path=None, code=None):
    code = ctypes.get_last_error() if code is None else code
    # Passing winerror lets Python choose FileExistsError, PermissionError, etc.
    return OSError(0, f"{context}: {ctypes.FormatError(code).strip()}", path, code)


def _sid_string(psid):
    if not psid or not _IsValidSid(psid):
        raise WindowsSecurityError("security descriptor contains an invalid SID")
    text = _PVOID()
    if not _ConvertSidToStringSidW(psid, ctypes.byref(text)):
        raise _win_error("ConvertSidToStringSidW")
    try:
        return ctypes.wstring_at(text.value)
    finally:
        _LocalFree(text)


@lru_cache(maxsize=1)
def current_user_sid() -> str:
    """Return the numeric SID of the user in this process token (cached: it cannot change)."""
    _require_windows()
    token = wintypes.HANDLE()
    if not _OpenProcessToken(_GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        raise _win_error("OpenProcessToken")
    try:
        size = wintypes.DWORD()
        _GetTokenInformation(token, _TokenUser, None, 0, ctypes.byref(size))
        if ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER:
            raise _win_error("GetTokenInformation")
        buffer = ctypes.create_string_buffer(size.value)
        if not _GetTokenInformation(token, _TokenUser, buffer, size, ctypes.byref(size)):
            raise _win_error("GetTokenInformation")
        # TOKEN_USER begins with SID_AND_ATTRIBUTES, whose first member is the SID pointer.
        return _sid_string(ctypes.cast(buffer, ctypes.POINTER(_PVOID))[0])
    finally:
        _CloseHandle(token)


def _private_sddl(user_sid, directory):
    if not _SID.fullmatch(user_sid):
        raise WindowsSecurityError("unexpected user SID format")
    inherit = "OICI" if directory else ""
    # P: protected DACL, so no ACE is inherited from the parent.
    return f"O:{user_sid}D:P(A;{inherit};FA;;;{user_sid})(A;{inherit};FA;;;{SYSTEM_SID})"


class _SecurityAttributes:
    def __init__(self, sddl):
        self.descriptor = _PVOID()
        if not _ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, _SDDL_REVISION_1, ctypes.byref(self.descriptor), None):
            raise _win_error("ConvertStringSecurityDescriptorToSecurityDescriptorW")
        self.value = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), self.descriptor, False)

    def __enter__(self):
        return ctypes.byref(self.value)

    def __exit__(self, *_):
        _LocalFree(self.descriptor)


def _open(path, access, share, disposition, flags, attributes=None):
    handle = _CreateFileW(path, access, share, attributes, disposition, flags, None)
    if handle is None or handle == _INVALID_HANDLE_VALUE:
        raise _win_error("CreateFileW", path)
    return handle


def _attribute_tag(handle):
    info = _FILE_ATTRIBUTE_TAG_INFO()
    if not _GetFileInformationByHandleEx(handle, _FileAttributeTagInfo, ctypes.byref(info), ctypes.sizeof(info)):
        raise _win_error("GetFileInformationByHandleEx")
    return info.FileAttributes, info.ReparseTag


def _standard_info(handle):
    info = _FILE_STANDARD_INFO()
    if not _GetFileInformationByHandleEx(handle, _FileStandardInfo, ctypes.byref(info), ctypes.sizeof(info)):
        raise _win_error("GetFileInformationByHandleEx")
    return info


def _require_regular(handle, path):
    _classify(handle, path, directory_ok=False)
    info = _standard_info(handle)
    if info.NumberOfLinks != 1:
        raise _refusal(UnsafePathError, "links", f"file has {info.NumberOfLinks} hard links: {path}")
    return info


def _require_ntfs(handle, root):
    name = ctypes.create_unicode_buffer(64)
    if not _GetVolumeInformationByHandleW(handle, None, 0, None, None, None, name, len(name)):
        raise _win_error("GetVolumeInformationByHandleW", root)
    drive_type = _GetDriveTypeW(root)
    if drive_type != _DRIVE_FIXED:
        raise UnsupportedFilesystemError(f"{root} is not a fixed local drive (drive type {drive_type})")
    if name.value != "NTFS":
        raise UnsupportedFilesystemError(f"{root} uses {name.value or 'an unknown filesystem'}; only NTFS is supported")


# What _PinnedDirectory asks of every component. FILE_TRAVERSE (0x0020) with FILE_READ_ATTRIBUTES
# (0x0080), shared for reading and writing only: FILE_SHARE_DELETE (0x4) is never offered.
_PIN_ACCESS = 0x0080 | 0x0020
_PIN_SHARE = 0x1 | 0x2


class _PinnedDirectory:
    """Open every component of a directory path, rejecting reparse points.

    Each handle is opened with FILE_TRAVERSE and without FILE_SHARE_DELETE.
    Windows keeps share modes only for handles that hold read, write,
    execute/traverse or delete access: a handle with attribute and
    READ_CONTROL access alone is not counted, and its share mode restrains
    no one. The traverse access is what makes the handle count, so that
    until the context exits no other open of a pinned component can obtain
    DELETE access, which renaming or deleting it needs, and the component
    cannot be replaced by a link. There is no fallback: if a component
    cannot be opened this way (no traverse access, or someone holds it open
    for deletion) the error is raised and every handle taken so far is
    closed. With trusted_by, every component must also be owned by, and
    only replaceable by, trusted principals; otherwise
    InsecurePermissionsError is raised.
    """

    def __init__(self, root, parts, trusted_by=None):
        self.root, self.parts, self.user, self.handles = root, parts, trusted_by, []

    def __enter__(self):
        path, exposures = self.root, []
        # FILE_TRAVERSE is the access that subjects these handles to share-mode checks (see the class).
        access = _PIN_ACCESS | (_READ_CONTROL if self.user else 0)
        try:
            for part in [None, *self.parts]:
                path = path if part is None else os.path.join(path, part)
                handle = _open(path, access, _PIN_SHARE, _OPEN_EXISTING,
                               _FLAG_BACKUP_SEMANTICS | _FLAG_OPEN_REPARSE_POINT)
                self.handles.append(handle)
                attributes, tag = _attribute_tag(handle)
                if attributes & _ATTRIBUTE_REPARSE_POINT:
                    raise UnsafePathError(f"refusing path through reparse point (tag 0x{tag:08x}): {path}")
                if not attributes & _ATTRIBUTE_DIRECTORY:
                    raise UnsafePathError(f"parent component is not a directory: {path}")
                if self.user:
                    exposures += _exposures(_descriptor_from_handle(handle, path), path, self.user, REPLACE_RIGHTS)
            _require_ntfs(self.handles[-1], self.root)
            if exposures:
                raise InsecurePermissionsError("other principals can delete, rename or re-permission a directory "
                                               "containing this private object: " + describe_exposures(exposures))
        except BaseException:
            self.__exit__()
            raise
        return path

    def __exit__(self, *_):
        while self.handles:
            _CloseHandle(self.handles.pop())


def _split_target(path):
    root, parts = _normalize(path)
    if not parts:
        raise UnsafePathError(f"refusing to operate on a volume root: {root}")
    return root, parts[:-1], parts[-1]


def _parse_descriptor(descriptor):
    control, revision = wintypes.WORD(), wintypes.DWORD()
    if not _GetSecurityDescriptorControl(descriptor, ctypes.byref(control), ctypes.byref(revision)):
        raise _win_error("GetSecurityDescriptorControl")
    owner, defaulted = _PVOID(), wintypes.BOOL()
    if not _GetSecurityDescriptorOwner(descriptor, ctypes.byref(owner), ctypes.byref(defaulted)):
        raise _win_error("GetSecurityDescriptorOwner")
    present, acl = wintypes.BOOL(), _PVOID()
    if not _GetSecurityDescriptorDacl(descriptor, ctypes.byref(present), ctypes.byref(acl), ctypes.byref(defaulted)):
        raise _win_error("GetSecurityDescriptorDacl")
    owner_sid = _sid_string(owner.value) if owner.value else None
    protected = bool(control.value & _SE_DACL_PROTECTED)
    if not present.value or not acl.value:
        return Descriptor(owner_sid, protected, None)
    size = _ACL_SIZE_INFORMATION()
    if not _GetAclInformation(acl, ctypes.byref(size), ctypes.sizeof(size), _AclSizeInformation):
        raise _win_error("GetAclInformation")
    aces = []
    for index in range(size.AceCount):
        ace = _PVOID()
        if not _GetAce(acl, index, ctypes.byref(ace)):
            raise _win_error("GetAce")
        header = _ACE_HEADER.from_address(ace.value)
        if header.AceType in (ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE):
            # ACCESS_{ALLOWED,DENIED}_ACE: ACE_HEADER (4 bytes), ACCESS_MASK, then the SID.
            mask = wintypes.DWORD.from_address(ace.value + 4).value
            aces.append(Ace(header.AceType, header.AceFlags, mask, _sid_string(ace.value + 8)))
        else:
            aces.append(Ace(header.AceType, header.AceFlags, None, None))
    return Descriptor(owner_sid, protected, tuple(aces))


def _descriptor_from_handle(handle, path=None):
    owner, dacl, descriptor = _PVOID(), _PVOID(), _PVOID()
    status = _GetSecurityInfo(handle, _SE_FILE_OBJECT, _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
                              ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor))
    if status:
        raise _win_error("GetSecurityInfo", path, status)
    try:
        return _parse_descriptor(descriptor)
    finally:
        _LocalFree(descriptor)


def _descriptor_from_sddl(sddl):
    """Parse an in-memory descriptor; used to evaluate policy on synthetic descriptors."""
    _require_windows()
    descriptor = _PVOID()
    if not _ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, _SDDL_REVISION_1,
                                                                 ctypes.byref(descriptor), None):
        raise _win_error("ConvertStringSecurityDescriptorToSecurityDescriptorW")
    try:
        return _parse_descriptor(descriptor)
    finally:
        _LocalFree(descriptor)


def _policy_violations(descriptor, user_sid, *, created):
    """Describe every way a descriptor exceeds the private policy (empty means acceptable)."""
    accepted = {user_sid, SYSTEM_SID}
    if not created:
        # OWNER RIGHTS applies only to the owner, which must be the current user.
        accepted |= {ADMINISTRATORS_SID, OWNER_RIGHTS_SID}
    problems = []
    if descriptor.owner != user_sid:
        problems.append(f"owner is {descriptor.owner or 'missing'}, not the current user {user_sid}")
    if descriptor.aces is None:
        return problems + ["NULL DACL grants everyone full access"]
    if created and not descriptor.protected:
        problems.append("DACL is not protected from inheritance")
    user_rights = 0
    for ace in descriptor.aces:
        if ace.type == ACCESS_DENIED_ACE_TYPE:
            continue
        if ace.type != ACCESS_ALLOWED_ACE_TYPE:
            problems.append(f"unsupported ACE type {ace.type}")
        elif ace.sid not in accepted:
            problems.append(f"{ace.sid} is granted access 0x{ace.mask:08x}")
        elif ace.sid == user_sid and not ace.flags & INHERIT_ONLY_ACE:
            user_rights |= ace.mask
    if created and user_rights & FILE_ALL_ACCESS != FILE_ALL_ACCESS:
        problems.append("current user does not have full control")
    return problems


def _mapped(mask):
    for generic, specific in _GENERIC_MAPPING:
        if mask & generic:
            mask = (mask & ~generic) | specific
    return mask


def rights_from_mask(mask) -> Tuple[str, ...]:
    """Names from RIGHTS present in a file access mask, after generic mapping."""
    mask = _mapped(mask)
    return tuple(name for name, bits in RIGHTS if mask & bits)


def _exposures(descriptor, path, user_sid, wanted):
    """Exposures of one descriptor to principals outside the trusted set.

    ACEs are evaluated in order per SID: a deny for the same SID or Everyone
    earlier in the DACL removes rights. Denies through other group memberships
    are not credited, so the result can overstate, never understate, access
    granted by these ACEs.
    """
    trusted = {user_sid, SYSTEM_SID, ADMINISTRATORS_SID, TRUSTED_INSTALLER_SID}
    found = []
    if descriptor.owner not in trusted:
        # An owner can always rewrite the DACL.
        found.append(Exposure(path, descriptor.owner, ("owner",), False))
    if descriptor.aces is None:
        return found + [Exposure(path, EVERYONE_SID, tuple(n for n, _ in RIGHTS if n in wanted), False)]
    denied, granted = {}, {}
    for ace in descriptor.aces:
        if ace.flags & INHERIT_ONLY_ACE:
            continue
        inherited = bool(ace.flags & INHERITED_ACE)
        if ace.type != ACCESS_ALLOWED_ACE_TYPE and ace.type not in _DENY_ACE_TYPES:
            found.append(Exposure(path, None, (f"unverifiable ACE type {ace.type}",), inherited))
            continue
        if ace.sid is None:  # object or callback deny: never credited
            continue
        sid = descriptor.owner if ace.sid == OWNER_RIGHTS_SID else ace.sid
        mask = _mapped(ace.mask)
        if ace.type == ACCESS_DENIED_ACE_TYPE:
            denied[sid] = denied.get(sid, 0) | mask
            continue
        if sid in trusted or sid in _PLACEHOLDER_SIDS:
            continue
        mask &= ~(denied.get(sid, 0) | denied.get(EVERYONE_SID, 0))
        names = {name for name in rights_from_mask(mask) if name in wanted}
        if names:
            rights, only_inherited = granted.get(sid, (set(), True))
            granted[sid] = (rights | names, only_inherited and inherited)
    for sid, (rights, inherited) in granted.items():
        found.append(Exposure(path, sid, tuple(n for n, _ in RIGHTS if n in rights), inherited))
    return found


def describe_exposures(exposures, limit=6):
    """Short, secret-free description of exposures for error messages."""
    parts = [f"{e.path}: {e.sid or 'unknown principal'} {'/'.join(e.rights)}"
             + (" (inherited)" if e.inherited else "") for e in exposures[:limit]]
    if len(exposures) > limit:
        parts.append(f"and {len(exposures) - limit} more")
    return "; ".join(parts)


def _open_for_security(path):
    """Open path itself (never a link target) for reading its security descriptor."""
    handle = _open(path, _READ_CONTROL | _FILE_READ_ATTRIBUTES, _SHARE_READ | _SHARE_WRITE | _SHARE_DELETE,
                   _OPEN_EXISTING, _FLAG_BACKUP_SEMANTICS | _FLAG_OPEN_REPARSE_POINT)
    try:
        attributes, tag = _attribute_tag(handle)
        if attributes & _ATTRIBUTE_REPARSE_POINT:
            raise UnsafePathError(f"refusing reparse point (tag 0x{tag:08x}): {path}")
    except BaseException:
        _CloseHandle(handle)
        raise
    return handle


def path_exposures(path, rights=MODIFY_RIGHTS) -> list:
    """Exposures of one existing object (file or directory) for the given right names. Read-only."""
    _require_windows()
    root, parts = _normalize(path)
    target = os.path.join(root, *parts)
    handle = _open_for_security(target)
    try:
        wanted = frozenset(rights)
        if not _attribute_tag(handle)[0] & _ATTRIBUTE_DIRECTORY:
            wanted -= {"delete-children"}  # the bit has no meaning on a file
        return _exposures(_descriptor_from_handle(handle, target), target, current_user_sid(), wanted)
    finally:
        _CloseHandle(handle)


def chain_exposures(path) -> list:
    """Replacement exposures of every existing component from the volume root to path. Read-only."""
    _require_windows()
    root, parts = _normalize(path)
    found, current = [], root
    for part in [None, *parts]:
        current = current if part is None else os.path.join(current, part)
        if not os.path.lexists(current):
            break
        found += path_exposures(current, REPLACE_RIGHTS)
    return found


def effective_rights(path, sid) -> Tuple[str, ...]:
    """Right names Windows Authz grants sid on path.

    Authz builds the principal's groups from its account database, so it
    reflects group-based allows and denies. It does not add logon-session SIDs
    such as INTERACTIVE, or privileges, so it is corroborating evidence only.
    Raises OSError (with winerror) when Authz cannot build a context for the
    SID, for example because no account currently has it.
    """
    _require_windows()
    root, parts = _normalize(path)
    target = os.path.join(root, *parts)
    psid = _PVOID()
    if not _ConvertStringSidToSidW(sid, ctypes.byref(psid)):
        raise _win_error("ConvertStringSidToSidW")
    manager, context, descriptor = wintypes.HANDLE(), wintypes.HANDLE(), _PVOID()
    handle = None
    try:
        if not _AuthzInitializeResourceManager(_AUTHZ_RM_FLAG_NO_AUDIT, None, None, None, None,
                                               ctypes.byref(manager)):
            raise _win_error("AuthzInitializeResourceManager")
        if not _AuthzInitializeContextFromSid(0, psid, manager, None, _LUID(0, 0), None, ctypes.byref(context)):
            raise _win_error("AuthzInitializeContextFromSid")
        handle = _open_for_security(target)
        owner, group, dacl = _PVOID(), _PVOID(), _PVOID()
        status = _GetSecurityInfo(handle, _SE_FILE_OBJECT, _OWNER_SECURITY_INFORMATION |
                                  _GROUP_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
                                  ctypes.byref(owner), ctypes.byref(group), ctypes.byref(dacl), None,
                                  ctypes.byref(descriptor))
        if status:
            raise _win_error("GetSecurityInfo", target, status)
        granted, error = wintypes.DWORD(), wintypes.DWORD()
        request = _AUTHZ_ACCESS_REQUEST(_MAXIMUM_ALLOWED, None, None, 0, None)
        reply = _AUTHZ_ACCESS_REPLY(1, ctypes.pointer(granted), None, ctypes.pointer(error))
        if not _AuthzAccessCheck(0, context, ctypes.byref(request), None, descriptor, None, 0,
                                 ctypes.byref(reply), None):
            raise _win_error("AuthzAccessCheck", target)
        return rights_from_mask(granted.value)
    finally:
        if handle is not None:
            _CloseHandle(handle)
        if descriptor.value:
            _LocalFree(descriptor)
        if context.value:
            _AuthzFreeContext(context)
        if manager.value:
            _AuthzFreeResourceManager(manager)
        _LocalFree(psid)


def _verify(handle, path, user_sid, *, created):
    problems = _policy_violations(_descriptor_from_handle(handle, path), user_sid, created=created)
    if problems:
        raise InsecurePermissionsError(f"unsafe security descriptor on {path}: " + "; ".join(problems))


def _verify_new_private(handle, path, user_sid):
    """Check a just-created private file through its handle, before data is written."""
    info = _require_regular(handle, path)
    if info.EndOfFile:
        raise WindowsSecurityError(f"newly created file is not empty: {path}")
    _verify(handle, path, user_sid, created=True)


def _write_all(handle, data):
    view = memoryview(data)
    while view:
        chunk = view[:_CHUNK]
        buffer = (ctypes.c_char * len(chunk)).from_buffer_copy(chunk)
        written = wintypes.DWORD()
        if not _WriteFile(handle, buffer, len(chunk), ctypes.byref(written), None):
            raise _win_error("WriteFile")
        if not written.value:
            raise OSError("WriteFile made no progress")
        view = view[written.value:]
    if not _FlushFileBuffers(handle):
        raise _win_error("FlushFileBuffers")


def _read_all(handle, limit):
    chunks, total = [], 0
    buffer = ctypes.create_string_buffer(64 * 1024)
    while True:
        read = wintypes.DWORD()
        if not _ReadFile(handle, buffer, len(buffer), ctypes.byref(read), None):
            raise _win_error("ReadFile")
        if not read.value:
            return b"".join(chunks)
        total += read.value
        if total > limit:
            raise WindowsSecurityError(f"file exceeds the {limit}-byte read limit")
        chunks.append(buffer.raw[:read.value])


def _discard(handle, error):
    """Delete a file this module created, through its own handle."""
    info = _FILE_DISPOSITION_INFO(True)
    if not _SetFileInformationByHandle(handle, _FileDispositionInfo, ctypes.byref(info), ctypes.sizeof(info)):
        error.add_note(f"cleanup failed: {_win_error('SetFileInformationByHandle')}")


def _remove_temporary(path, error):
    if not _DeleteFileW(path) and ctypes.get_last_error() != _ERROR_FILE_NOT_FOUND:
        error.add_note(f"temporary file was not removed: {_win_error('DeleteFileW', path)}")


def require_local_ntfs(path) -> None:
    """Raise unless a directory path's existing components are plain directories on fixed local NTFS.

    Trailing components that do not exist yet are not checked.
    """
    _require_windows()
    root, parts = _normalize(path)
    existing = []
    for part in parts:
        if not os.path.lexists(os.path.join(root, *existing, part)):
            break
        existing.append(part)
    with _PinnedDirectory(root, existing):
        pass


def _nt_open(parent, name, access, share, disposition, options, descriptor=None, file_attributes=0):
    """Create or open `name` relative to an open parent handle; returns (handle, NTSTATUS).

    FILE_OPEN_FOR_BACKUP_INTENT is never requested, unlike CreateDirectoryW, so an
    enabled backup or restore privilege cannot override the parent's DACL. Reparse
    points are opened themselves, never followed. The name is validated here, before
    any native length field is built (see _directory_name_units), so no caller can
    pass a length that wraps or a name with path syntax.
    """
    _component(name)
    units = _directory_name_units(name)
    encoded = name.encode("utf-16-le")
    buffer = ctypes.create_string_buffer(encoded + b"\0\0")
    unicode = _UNICODE_STRING(2 * units, 2 * units + 2, ctypes.addressof(buffer))
    attributes = _OBJECT_ATTRIBUTES(ctypes.sizeof(_OBJECT_ATTRIBUTES), parent, ctypes.pointer(unicode),
                                    _OBJ_CASE_INSENSITIVE, descriptor, None)
    handle, status_block = wintypes.HANDLE(), _IO_STATUS_BLOCK()
    status = _NtCreateFile(ctypes.byref(handle), access | _SYNCHRONIZE, ctypes.byref(attributes),
                           ctypes.byref(status_block), None, file_attributes, share, disposition,
                           options | _FILE_SYNCHRONOUS_IO_NONALERT | _FILE_OPEN_REPARSE_POINT, None, 0)
    return handle.value, status & 0xFFFFFFFF


def _nt_directory(parent, name, access, disposition, descriptor=None):
    """Create or open the directory `name` relative to an open parent handle; returns (handle, NTSTATUS)."""
    return _nt_open(parent, name, access, _SHARE_READ | _SHARE_WRITE, disposition, _FILE_DIRECTORY_FILE, descriptor)


def _nt_failure(status, path):
    """The OSError for a failed NtCreateFile: FileNotFoundError, FileExistsError, PermissionError and so on."""
    if status in (_STATUS_OBJECT_NAME_NOT_FOUND, _STATUS_OBJECT_PATH_NOT_FOUND):
        return FileNotFoundError(errno.ENOENT, "not found", path)
    if status == _STATUS_OBJECT_NAME_COLLISION:
        return FileExistsError(errno.EEXIST, "already exists", path)
    return _win_error("NtCreateFile", path, _RtlNtStatusToDosError(status))


class CreationDeniedError(PermissionError):
    """Windows denied creating a directory entry (FILE_CREATE); nothing was created. winerror is 5."""


def _creation_failure(status, path):
    """_nt_failure for a FILE_CREATE that failed, telling a denied creation apart from a denied open."""
    error = _nt_failure(status, path)
    if isinstance(error, PermissionError):
        return CreationDeniedError(error.errno, error.strerror, error.filename, error.winerror)
    return error


def ensure_private_directory(path) -> None:
    """Create, or verify without modifying, a directory private to the current user."""
    _require_windows()
    root, parents, name = _split_target(path)
    _directory_name_units(name)  # before any filesystem access; _nt_directory checks again
    user = current_user_sid()
    pinned = _PinnedDirectory(root, parents, trusted_by=user)
    with pinned as parent:
        target = os.path.join(parent, name)
        security = _SecurityAttributes(_private_sddl(user, directory=True))
        with security:
            # Created relative to the pinned parent handle, with the private descriptor
            # applied at creation. DELETE is requested only so a directory this call
            # created can be removed through its own handle.
            handle, status = _nt_directory(pinned.handles[-1], name, _READ_CONTROL | _FILE_READ_ATTRIBUTES | _DELETE,
                                           _FILE_CREATE, security.descriptor)
        created = not status
        if status == _STATUS_OBJECT_NAME_COLLISION:
            # An existing object is verified, never modified: no DELETE or write access.
            handle, status = _nt_directory(pinned.handles[-1], name, _READ_CONTROL | _FILE_READ_ATTRIBUTES, _FILE_OPEN)
            if status == _STATUS_NOT_A_DIRECTORY:
                raise UnsafePathError(f"exists and is not a directory: {target}")
        if status:
            raise _win_error("NtCreateFile", target, _RtlNtStatusToDosError(status))
        try:
            attributes, tag = _attribute_tag(handle)
            if attributes & _ATTRIBUTE_REPARSE_POINT:
                raise UnsafePathError(f"refusing reparse point (tag 0x{tag:08x}): {target}")
            if not attributes & _ATTRIBUTE_DIRECTORY:
                raise UnsafePathError(f"exists and is not a directory: {target}")
            _verify(handle, target, user, created=created)
        except BaseException as error:
            # Only the empty directory created by this call is removed, through its own handle.
            if created:
                _discard(handle, error)
            raise
        finally:
            _CloseHandle(handle)


def create_private_file(path, data: bytes) -> None:
    """Exclusively create path with a private DACL and write data exactly."""
    _require_windows()
    data = _require_bytes(data)
    root, parents, name = _split_target(path)
    user = current_user_sid()
    with _PinnedDirectory(root, parents, trusted_by=user) as parent:
        target = os.path.join(parent, name)
        with _SecurityAttributes(_private_sddl(user, directory=False)) as attributes:
            # CREATE_NEW fails on any existing name, including links. Share mode 0
            # excludes every other reader and writer until the handle closes.
            try:
                handle = _open(target, _GENERIC_READ | _GENERIC_WRITE | _DELETE | _READ_CONTROL, 0, _CREATE_NEW,
                               _ATTRIBUTE_NORMAL | _FLAG_OPEN_REPARSE_POINT, attributes)
            except PermissionError as error:
                # CREATE_NEW on an existing directory reports access denied.
                if os.path.lexists(target):
                    raise FileExistsError(errno.EEXIST, "exists and is not a regular file", target) from error
                raise
        try:
            _verify_new_private(handle, target, user)
            _write_all(handle, data)
        except BaseException as error:
            _discard(handle, error)
            raise
        finally:
            _CloseHandle(handle)


def read_private_file(path, *, max_size: int = DEFAULT_MAX_READ) -> bytes:
    """Return the exact bytes of an existing private file after verifying its owner and DACL."""
    _require_windows()
    root, parents, name = _split_target(path)
    user = current_user_sid()
    with _PinnedDirectory(root, parents, trusted_by=user) as parent:
        target = os.path.join(parent, name)
        # Readers may share; writers and deleters are excluded while the bytes are read.
        handle = _open(target, _GENERIC_READ | _READ_CONTROL, _SHARE_READ, _OPEN_EXISTING,
                       _FLAG_OPEN_REPARSE_POINT | _FLAG_BACKUP_SEMANTICS)
        try:
            info = _require_regular(handle, target)
            _verify(handle, target, user, created=False)
            if info.EndOfFile > max_size:
                raise _refusal(WindowsSecurityError, "too-large", f"file exceeds the {max_size}-byte read limit: {target}")
            return _read_all(handle, max_size)
        finally:
            _CloseHandle(handle)


def atomic_write_file(path, data: bytes, *, private: bool) -> None:
    """Replace path with data via a closed temporary file in the same directory."""
    _require_windows()
    data = _require_bytes(data)
    if not isinstance(private, bool):
        raise TypeError("private must be True or False")
    root, parents, name = _split_target(path)
    user = current_user_sid() if private else None
    with _PinnedDirectory(root, parents, trusted_by=user) as parent:
        target = os.path.join(parent, name)
        try:
            existing = _open(target, _FILE_READ_ATTRIBUTES, _SHARE_READ | _SHARE_WRITE | _SHARE_DELETE,
                             _OPEN_EXISTING, _FLAG_OPEN_REPARSE_POINT | _FLAG_BACKUP_SEMANTICS)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            try:
                _require_regular(existing, target)
            finally:
                _CloseHandle(existing)
        temporary = os.path.join(parent, f".{name}.{secrets.token_hex(8)}.tmp")
        # Without a private descriptor the file inherits the directory's ACL.
        security = _SecurityAttributes(_private_sddl(user, directory=False)) if private else nullcontext()
        with security as attributes:
            handle = _open(temporary, _GENERIC_READ | _GENERIC_WRITE | _DELETE | _READ_CONTROL, 0, _CREATE_NEW,
                           _ATTRIBUTE_NORMAL | _FLAG_OPEN_REPARSE_POINT, attributes)
        try:
            if private:
                _verify_new_private(handle, temporary, user)
            else:
                _require_regular(handle, temporary)
            _write_all(handle, data)
        except BaseException as error:
            _discard(handle, error)
            _CloseHandle(handle)
            raise
        _CloseHandle(handle)
        # MoveFileExW keeps the temporary file's own descriptor. ReplaceFileW is
        # avoided because it merges the replaced file's ACL into the new file.
        if not _MoveFileExW(temporary, target, _MOVEFILE_REPLACE_EXISTING | _MOVEFILE_WRITE_THROUGH):
            error = _win_error("MoveFileExW", target)
            _remove_temporary(temporary, error)
            raise error
        if private:
            handle = _open(target, _READ_CONTROL | _FILE_READ_ATTRIBUTES, _SHARE_READ, _OPEN_EXISTING,
                           _FLAG_OPEN_REPARSE_POINT)
            try:
                _require_regular(handle, target)
                _verify(handle, target, user, created=True)
            finally:
                _CloseHandle(handle)


def security_descriptor_sddl(path) -> str:
    """Return the owner and DACL of path as SDDL without following reparse points."""
    _require_windows()
    root, parts = _normalize(path)
    target = os.path.join(root, *parts)
    handle = _open(target, _READ_CONTROL | _FILE_READ_ATTRIBUTES, _SHARE_READ | _SHARE_WRITE | _SHARE_DELETE,
                   _OPEN_EXISTING, _FLAG_BACKUP_SEMANTICS | _FLAG_OPEN_REPARSE_POINT)
    try:
        owner, dacl, descriptor = _PVOID(), _PVOID(), _PVOID()
        status = _GetSecurityInfo(handle, _SE_FILE_OBJECT, _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
                                  ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor))
        if status:
            raise _win_error("GetSecurityInfo", target, status)
        try:
            text = _PVOID()
            if not _ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    descriptor, _SDDL_REVISION_1, _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
                    ctypes.byref(text), None):
                raise _win_error("ConvertSecurityDescriptorToStringSecurityDescriptorW")
            try:
                return ctypes.wstring_at(text.value)
            finally:
                _LocalFree(text)
        finally:
            _LocalFree(descriptor)
    finally:
        _CloseHandle(handle)


def token_elevated() -> bool:
    """True when this process token is elevated.

    TokenElevation reports the token itself. A member of Administrators whose
    token is UAC-filtered is not elevated; the same account run as administrator,
    or a full token from a non-interactive logon such as an SSH session, is.
    """
    _require_windows()
    token = wintypes.HANDLE()
    if not _OpenProcessToken(_GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        raise _win_error("OpenProcessToken")
    try:
        value, size = wintypes.DWORD(), wintypes.DWORD()
        if not _GetTokenInformation(token, _TokenElevation, ctypes.byref(value), ctypes.sizeof(value),
                                    ctypes.byref(size)):
            raise _win_error("GetTokenInformation")
        return bool(value.value)
    finally:
        _CloseHandle(token)


def _classify(handle, path, *, directory_ok):
    """Refuse a reparse point, and (unless directory_ok) anything but a regular disk file. Returns the attributes."""
    attributes, tag = _attribute_tag(handle)
    if attributes & _ATTRIBUTE_REPARSE_POINT:
        if tag in (_IO_REPARSE_TAG_SYMLINK, _IO_REPARSE_TAG_MOUNT_POINT):
            raise _refusal(UnsafePathError, "link", f"refusing symbolic link or junction: {path}")
        raise _refusal(UnsafePathError, "reparse", f"refusing reparse point (tag 0x{tag:08x}): {path}")
    if not directory_ok and (attributes & _ATTRIBUTE_DIRECTORY or _GetFileType(handle) != _FILE_TYPE_DISK):
        raise _refusal(UnsafePathError, "not-regular", f"not a regular file: {path}")
    return attributes


def read_input_file(path, *, max_size: int = DEFAULT_MAX_READ):
    """(bytes, exposures) of a file the user supplies, read without following a link and without changing it.

    Only the final component is opened without following a reparse point, as
    O_NOFOLLOW does on POSIX; the directories above it are the user's to choose.
    Exposures are the principals outside the trusted set whose ACEs grant read
    access, from the descriptor only. Hard links are not refused: the file is an
    input that is read once, never written or trusted as storage.
    """
    _require_windows()
    root, parts = _normalize(path)
    if not parts:
        raise UnsafePathError(f"refusing to read a volume root: {root}")
    target = os.path.join(root, *parts)
    handle = _open(target, _GENERIC_READ | _READ_CONTROL, _SHARE_READ, _OPEN_EXISTING,
                   _FLAG_OPEN_REPARSE_POINT | _FLAG_BACKUP_SEMANTICS)
    try:
        _classify(handle, target, directory_ok=False)
        if _standard_info(handle).EndOfFile > max_size:
            raise _refusal(WindowsSecurityError, "too-large", f"file exceeds the {max_size}-byte read limit: {target}")
        try:
            data = _read_all(handle, max_size)
        except WindowsSecurityError as error:
            error.reason = "too-large"
            raise
        exposures = _exposures(_descriptor_from_handle(handle, target), target, current_user_sid(), READ_RIGHTS)
        return data, exposures
    finally:
        _CloseHandle(handle)


def _rename_by_handle(handle, directory, name, path):
    """Rename the open file to `name` inside the open `directory`, replacing an existing non-directory.

    NtSetInformationFile(FileRenameInformation) with RootDirectory set to the
    directory handle: the name is resolved relative to that handle and nothing
    else. (kernel32's SetFileInformationByHandle is not used: with a plain name it
    resolves against the process working directory.) A link at the destination is
    replaced itself, never followed.
    """
    encoded = _component(name).encode("utf-16-le")
    offset = _FILE_RENAME_INFORMATION.FileName.offset
    buffer = ctypes.create_string_buffer(max(offset + len(encoded) + 2, ctypes.sizeof(_FILE_RENAME_INFORMATION)))
    header = _FILE_RENAME_INFORMATION.from_buffer(buffer)
    header.ReplaceIfExists, header.RootDirectory, header.FileNameLength = 1, directory, len(encoded)
    ctypes.memmove(ctypes.addressof(buffer) + offset, encoded, len(encoded))
    status = _NtSetInformationFile(handle, ctypes.byref(_IO_STATUS_BLOCK()), buffer, len(buffer),
                                   _FileRenameInformation) & 0xFFFFFFFF
    if status:
        raise _win_error("NtSetInformationFile(FileRenameInformation)", path, _RtlNtStatusToDosError(status))


def _delete_by_handle(handle, path):
    info = _FILE_DISPOSITION_INFO(True)
    if not _SetFileInformationByHandle(handle, _FileDispositionInfo, ctypes.byref(info), ctypes.sizeof(info)):
        raise _win_error("SetFileInformationByHandle(FileDispositionInfo)", path)


def _directory_problems(descriptor, target, user, *, private, created, trusted_owner):
    """Why a directory's owner or DACL is unacceptable: (reason, detail), or None. Pure: reads only the descriptor.

    Three policies:
      * trusted_owner=True (StoreDirectory.open's root): owned by the user or another trusted principal; no one
        outside the trusted set holds REPLACE_RIGHTS. Others' "modify" (adding entries) is not refused here.
      * private=False (an ordinary child such as .runtime): owned by the user; no one outside the trusted set holds
        MODIFY_RIGHTS (replacement rights or adding entries).
      * private=True (a private child): owned by the user, and the DACL grants only the private policy's principals.
    """
    owners = {user} | ({SYSTEM_SID, ADMINISTRATORS_SID, TRUSTED_INSTALLER_SID} if trusted_owner else set())
    if descriptor.owner not in owners:
        return "owner", f"owned by {descriptor.owner}, not you: {target}"
    if private:
        problems = _policy_violations(descriptor, user, created=created)
    else:
        rights = REPLACE_RIGHTS if trusted_owner else MODIFY_RIGHTS
        exposures = _exposures(descriptor, target, user, rights)
        problems = [describe_exposures(exposures)] if exposures else []
    if problems:
        return "exposed", f"unsafe security descriptor on {target}: " + "; ".join(problems)
    return None


class StoreDirectory:
    """One directory held open; every operation names an entry directly inside it.

    Entries are opened with NtCreateFile relative to this handle, never by path, so
    a directory or link swapped in after the check is not followed. Directories
    are held without FILE_SHARE_DELETE: while a StoreDirectory is open, it (and,
    for one from open(), every directory above it) cannot be renamed, deleted or
    replaced. Ownership and DACL checks are made through the opened handle.

    Refusals raise WindowsSecurityError subclasses whose `reason` is one of
    "link", "reparse", "not-directory", "not-regular", "links", "owner",
    "exposed" or "changed"; a missing entry raises FileNotFoundError (or returns
    None where documented). A creation that fails raises its own error (for
    example PermissionError for access denied), never None. Nothing is ever
    repaired.
    """

    def __init__(self, handle, path, user):
        self.handle, self.path, self.user, self._holders = handle, path, user, []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        if self.handle is not None:
            _CloseHandle(self.handle)
            self.handle = None
        while self._holders:
            self._holders.pop().__exit__()

    @classmethod
    def open(cls, path):
        """The existing directory `path`, or None if it (or a directory above it) does not exist.

        Every component from the volume root, `path` itself included, is opened
        without following reparse points (FILE_TRAVERSE handles, never shared for
        deletion) and held for the lifetime of the result. As for
        create_private_file, each must be owned by a trusted principal (the
        current user, SYSTEM, Administrators or TrustedInstaller) and no one else
        may delete it, delete its children, re-permission it or take ownership of
        it (REPLACE_RIGHTS); otherwise InsecurePermissionsError.

        That is all open() establishes. Another account that may only add files or
        subdirectories to `path` (the "modify" right) is not refused: it cannot
        rename, delete or re-permission what is there, and anything it adds would
        be its own and fail child()'s owner check. Directories reached through
        child() have the stricter policies documented there (owned by the current
        user; modifiable by no one else, or a private DACL). Nothing is repaired.
        """
        _require_windows()
        root, parts = _normalize(path)
        if not parts:
            raise UnsafePathError(f"refusing to use a volume root: {root}")
        user = current_user_sid()
        pinned = _PinnedDirectory(root, parts[:-1], trusted_by=user)
        try:
            parent = pinned.__enter__()
        except FileNotFoundError:
            return None
        try:
            found = cls._child_of(pinned.handles[-1], parent, parts[-1], user, private=False, create=False,
                                  trusted_owner=True)
        except BaseException:
            pinned.__exit__()
            raise
        if found is None:
            pinned.__exit__()
            return None
        found._holders.append(pinned)
        return found

    def _target(self, name):
        return os.path.join(self.path, name)

    @classmethod
    def _child_of(cls, parent, parent_path, name, user, *, private, create, trusted_owner=False):
        target = os.path.join(parent_path, name)
        access = _FILE_LIST_DIRECTORY | _FILE_TRAVERSE | _READ_CONTROL | _FILE_READ_ATTRIBUTES
        created = False
        if create:
            security = _SecurityAttributes(_private_sddl(user, directory=True))
            with security:
                handle, status = _nt_open(parent, name, access | _DELETE, _SHARE_READ | _SHARE_WRITE, _FILE_CREATE,
                                          _FILE_DIRECTORY_FILE, security.descriptor)
            if status and status != _STATUS_OBJECT_NAME_COLLISION:
                # The creation's own failure (access denied, for example) is the answer. Opening
                # afterwards would only report "not found" and turn a refusal into "absent".
                raise _creation_failure(status, target)
            created = not status
        if not created:
            # Neither the directory nor the non-directory flag: a file or link is opened too, then classified.
            # An existing object is opened without DELETE, so a failure below never removes it.
            handle, status = _nt_open(parent, name, access, _SHARE_READ | _SHARE_WRITE, _FILE_OPEN, 0)
            if status in (_STATUS_OBJECT_NAME_NOT_FOUND, _STATUS_OBJECT_PATH_NOT_FOUND):
                if not create:
                    return None
                # It existed a moment ago (the creation collided with it) and is gone now.
                raise _refusal(UnsafePathError, "changed", f"changed while it was being opened: {target}")
            if status:
                raise _nt_failure(status, target)
        try:
            attributes = _classify(handle, target, directory_ok=True)
            if not attributes & _ATTRIBUTE_DIRECTORY:
                raise _refusal(UnsafePathError, "not-directory", f"not a directory: {target}")
            problem = _directory_problems(_descriptor_from_handle(handle, target), target, user, private=private,
                                          created=created, trusted_owner=trusted_owner)
            if problem:
                raise _refusal(InsecurePermissionsError, *problem)
        except BaseException as error:
            if created:
                _discard(handle, error)
            _CloseHandle(handle)
            raise
        return cls(handle, target, user)

    def child(self, name, *, private, create=False):
        """The directory `name` inside this one, checked and held open.

        create=False: None if it does not exist. create=True: it is created if absent,
        and never None; a creation that fails raises (CreationDeniedError, a
        PermissionError, when access is denied), and an entry that disappears between
        the creation's collision and opening it raises UnsafePathError (reason "changed").

        It must be a directory (not a link, junction or other reparse point) owned
        by the current user. private=True: its DACL may grant only the current
        user, SYSTEM, Administrators and OWNER RIGHTS. private=False: no principal
        outside the trusted set may modify, delete or re-permission it. A directory
        created here always gets the private descriptor, at creation.
        """
        return self._child_of(self.handle, self.path, name, self.user, private=private, create=create)

    def create_directory(self, name):
        """Exclusively create a private directory; FileExistsError if anything is there, whatever it is."""
        target = self._target(name)
        security = _SecurityAttributes(_private_sddl(self.user, directory=True))
        with security:
            handle, status = _nt_open(self.handle, name, _READ_CONTROL | _FILE_READ_ATTRIBUTES | _DELETE,
                                      _SHARE_READ | _SHARE_WRITE, _FILE_CREATE, _FILE_DIRECTORY_FILE,
                                      security.descriptor)
        if status:
            raise _creation_failure(status, target)
        try:
            _verify(handle, target, self.user, created=True)
        except BaseException as error:
            _discard(handle, error)
            raise
        finally:
            _CloseHandle(handle)

    def _open_entry(self, name, access, share):
        target = self._target(name)
        handle, status = _nt_open(self.handle, name, access, share, _FILE_OPEN, 0)
        if status:
            raise _nt_failure(status, target)
        return handle, target

    def _check_private_file(self, handle, target):
        _classify(handle, target, directory_ok=False)
        info = _standard_info(handle)
        if info.NumberOfLinks != 1:
            raise _refusal(UnsafePathError, "links", f"file has {info.NumberOfLinks} hard links: {target}")
        descriptor = _descriptor_from_handle(handle, target)
        if descriptor.owner != self.user:
            raise _refusal(InsecurePermissionsError, "owner", f"owned by {descriptor.owner}, not you: {target}")
        problems = _policy_violations(descriptor, self.user, created=False)
        if problems:
            raise _refusal(InsecurePermissionsError, "exposed",
                           f"unsafe security descriptor on {target}: " + "; ".join(problems))
        return info

    def inspect(self, name):
        """False if `name` does not exist, True if it is a private regular file; otherwise a refusal is raised."""
        try:
            handle, target = self._open_entry(name, _READ_CONTROL | _FILE_READ_ATTRIBUTES,
                                              _SHARE_READ | _SHARE_WRITE | _SHARE_DELETE)
        except FileNotFoundError:
            return False
        try:
            self._check_private_file(handle, target)
            return True
        finally:
            _CloseHandle(handle)

    def read_private(self, name, max_size):
        """The bytes of a private regular file inside this directory, never more than max_size."""
        handle, target = self._open_entry(name, _GENERIC_READ | _READ_CONTROL, _SHARE_READ)
        try:
            info = self._check_private_file(handle, target)
            if info.EndOfFile > max_size:
                raise _refusal(WindowsSecurityError, "too-large", f"file exceeds the {max_size}-byte limit: {target}")
            return _read_all(handle, max_size)
        finally:
            _CloseHandle(handle)

    def write_private(self, name, temporary, data):
        """Create `temporary` exclusively with the private descriptor, write it, then rename it over `name`.

        A leftover `temporary` (a file, or a link itself) is deleted first, never
        followed. The rename goes through the temporary file's own handle, so the
        file that was verified and written is the one that is renamed.
        """
        data = _require_bytes(data)
        try:
            self.unlink(temporary)
        except FileNotFoundError:
            pass
        target = self._target(temporary)
        security = _SecurityAttributes(_private_sddl(self.user, directory=False))
        with security:
            handle, status = _nt_open(self.handle, temporary, _GENERIC_READ | _GENERIC_WRITE | _DELETE | _READ_CONTROL,
                                      0, _FILE_CREATE, _FILE_NON_DIRECTORY_FILE, security.descriptor, _ATTRIBUTE_NORMAL)
        if status:
            raise _nt_failure(status, target)
        try:
            _verify_new_private(handle, target, self.user)
            _write_all(handle, data)
            _rename_by_handle(handle, self.handle, name, self._target(name))
        except BaseException as error:
            _discard(handle, error)
            raise
        finally:
            _CloseHandle(handle)

    def unlink(self, name):
        """Delete an entry that is not a directory: a file, or a link itself, including a junction.

        As unlink does on POSIX, a link is removed and what it points to is never
        touched: the entry is opened without following its reparse point. A real
        directory is refused (IsADirectoryError).
        """
        target = self._target(name)
        handle, status = _nt_open(self.handle, name, _DELETE | _FILE_READ_ATTRIBUTES,
                                  _SHARE_READ | _SHARE_WRITE | _SHARE_DELETE, _FILE_OPEN, 0)
        if status:
            raise _nt_failure(status, target)
        try:
            attributes, _ = _attribute_tag(handle)
            if attributes & _ATTRIBUTE_DIRECTORY and not attributes & _ATTRIBUTE_REPARSE_POINT:
                raise IsADirectoryError(errno.EISDIR, "is a directory", target)
            _delete_by_handle(handle, target)
        finally:
            _CloseHandle(handle)

    def rmdir(self, name):
        """Delete an empty directory entry; a junction is removed itself, never its target."""
        target = self._target(name)
        handle, status = _nt_open(self.handle, name, _DELETE | _FILE_READ_ATTRIBUTES,
                                  _SHARE_READ | _SHARE_WRITE | _SHARE_DELETE, _FILE_OPEN, _FILE_DIRECTORY_FILE)
        if status:
            raise _nt_failure(status, target)
        try:
            _delete_by_handle(handle, target)
        finally:
            _CloseHandle(handle)

    def names(self):
        """Every entry name in this directory, read through its handle ('.' and '..' excluded)."""
        found, buffer = [], ctypes.create_string_buffer(64 * 1024)
        information = _FileFullDirectoryRestartInfo
        while True:
            if not _GetFileInformationByHandleEx(self.handle, information, buffer, len(buffer)):
                if ctypes.get_last_error() == _ERROR_NO_MORE_FILES:
                    return found
                raise _win_error("GetFileInformationByHandleEx(FileFullDirectoryInfo)", self.path)
            information, offset, raw = _FileFullDirectoryInfo, 0, buffer.raw
            while True:
                # FILE_FULL_DIR_INFO: NextEntryOffset at 0, FileNameLength at 60, FileName at 68.
                following = int.from_bytes(raw[offset:offset + 4], "little")
                length = int.from_bytes(raw[offset + 60:offset + 64], "little")
                name = raw[offset + 68:offset + 68 + length].decode("utf-16-le", "surrogatepass")
                if name not in (".", ".."):
                    found.append(name)
                if not following:
                    break
                offset += following
