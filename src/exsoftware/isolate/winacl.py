"""Windows ACL helpers for analyzer workspaces. Parent-side only."""

from __future__ import annotations

import ctypes
import secrets
import subprocess
import sys
from ctypes import wintypes
from pathlib import Path

from .acl_prep import acl_grant_succeeded, run_acl_command

if sys.platform != "win32":  # pragma: no cover
    raise ImportError("winacl is Windows-only")

advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

TOKEN_QUERY = 0x0008
TokenUser = 1
ERROR_INSUFFICIENT_BUFFER = 122
CREATE_NO_WINDOW = 0x08000000


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", SID_AND_ATTRIBUTES)]


advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
advapi32.OpenProcessToken.restype = wintypes.BOOL
advapi32.GetTokenInformation.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
advapi32.GetTokenInformation.restype = wintypes.BOOL
advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
kernel32.GetCurrentProcess.restype = wintypes.HANDLE
kernel32.LocalFree.argtypes = [ctypes.c_void_p]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]


def current_user_sid() -> str:
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), "OpenProcessToken failed")
    try:
        needed = wintypes.DWORD()
        advapi32.GetTokenInformation(token, TokenUser, None, 0, ctypes.byref(needed))
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, TokenUser, buf, needed, ctypes.byref(needed)):
            raise OSError(ctypes.get_last_error(), "GetTokenInformation failed")
        user = ctypes.cast(buf, ctypes.POINTER(TOKEN_USER)).contents
        string_sid = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(user.User.Sid, ctypes.byref(string_sid)):
            raise OSError(ctypes.get_last_error(), "ConvertSidToStringSidW failed")
        try:
            return string_sid.value or ""
        finally:
            kernel32.LocalFree(string_sid)
    finally:
        kernel32.CloseHandle(token)


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("length", wintypes.DWORD),
        ("descriptor", ctypes.c_void_p),
        ("inherit_handle", wintypes.BOOL),
    ]


def _descriptor_from_sddl(sddl: str) -> ctypes.c_void_p:
    from_sddl = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW
    from_sddl.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p)
    from_sddl.restype = wintypes.BOOL
    descriptor = ctypes.c_void_p()
    if not from_sddl(sddl, 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    return descriptor


def create_user_workspace() -> Path:
    """Create an owner-only directory beneath the account's known LocalAppData."""
    from .workspace import _is_reparse, rmtree_retry

    get_local = ctypes.WinDLL("shell32").SHGetFolderPathW
    get_local.argtypes = (
        wintypes.HWND, ctypes.c_int, wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
    )
    folder = ctypes.create_unicode_buffer(260)
    if get_local(None, 0x001C, None, 0, folder) != 0:
        raise OSError("could not locate LocalAppData for the current account")
    base = Path(folder.value)
    if not base.is_absolute() or not base.is_dir() or _is_reparse(base):
        raise PermissionError("LocalAppData must be an absolute, non-reparse directory")

    sid = current_user_sid()
    owner = "SY" if sid == "S-1-5-18" else sid
    expected_dacl = "D:P" + "".join(f"(A;OICI;FA;;;{principal})" for principal in dict.fromkeys((owner, "SY")))
    descriptor = _descriptor_from_sddl(f"O:{owner}{expected_dacl}")

    create = kernel32.CreateDirectoryW
    create.argtypes = (wintypes.LPCWSTR, ctypes.POINTER(SECURITY_ATTRIBUTES))
    create.restype = wintypes.BOOL
    path = base / f"ExSoftware-Isolate-{secrets.token_hex(16)}"
    try:
        # Windows can serialize a numeric SID as an SDDL alias, such as LA.
        # Compare both descriptors in Windows' string representation.
        expected_security = _security_sddl(descriptor)
        attrs = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), descriptor, False)
        if not create(str(path), ctypes.byref(attrs)):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel32.LocalFree(descriptor)
    try:
        actual = _directory_security(path).replace("D:PAI(", "D:P(")
        if _is_reparse(path) or actual != expected_security:
            raise PermissionError("workspace ownership or ACL did not match the private policy")
    except OSError:
        rmtree_retry(path)
        raise
    return path


def _directory_security(path: Path) -> str:
    owner_and_dacl = 0x00000005
    get_security = advapi32.GetFileSecurityW
    get_security.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    )
    get_security.restype = wintypes.BOOL
    needed = wintypes.DWORD()
    get_security(str(path), owner_and_dacl, None, 0, ctypes.byref(needed))
    if ctypes.get_last_error() != ERROR_INSUFFICIENT_BUFFER:
        raise ctypes.WinError(ctypes.get_last_error())
    security = ctypes.create_string_buffer(needed.value)
    if not get_security(str(path), owner_and_dacl, security, needed, ctypes.byref(needed)):
        raise ctypes.WinError(ctypes.get_last_error())
    return _security_sddl(security)


def _security_sddl(descriptor) -> str:
    owner_and_dacl = 0x00000005
    to_sddl = advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW
    to_sddl.argtypes = (
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.c_void_p,
    )
    to_sddl.restype = wintypes.BOOL
    result = wintypes.LPWSTR()
    if not to_sddl(descriptor, 1, owner_and_dacl, ctypes.byref(result), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return result.value or ""
    finally:
        kernel32.LocalFree(result)


def _icacls(args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return run_acl_command(
        ["icacls", *args],
        runner=subprocess.run,
        extra_kwargs={
            "capture_output": True,
            "creationflags": CREATE_NO_WINDOW,
            "check": False,
        },
    )


def restrict_directory_to_current_user(path: Path) -> None:
    sid = current_user_sid()
    completed = _icacls([str(path), "/inheritance:r", "/Q"])
    if completed.returncode != 0:
        raise OSError(completed.returncode, completed.stderr.decode("utf-8", "replace"))
    for ace in (f"*{sid}:(OI)(CI)(F)", "*S-1-5-18:(OI)(CI)(F)"):
        completed = _icacls([str(path), "/grant:r", ace, "/Q"])
        if completed.returncode != 0:
            raise OSError(completed.returncode, completed.stderr.decode("utf-8", "replace"))


def grant_sid(path: Path, sid: str, rights: str, *, recursive: bool = False) -> bool:
    """Grant an inheritable ACE. *rights* is an icacls mask such as ``(OI)(CI)(RX)``.

    Returns True only when icacls exits 0. Timeouts raise ``AclTimeoutError``
    (an ``OSError``) and must never be treated as success.
    """
    args = [str(path), "/grant", f"*{sid}:{rights}", "/C", "/Q"]
    if recursive:
        args.append("/T")
    completed = _icacls(args)
    return acl_grant_succeeded(returncode=completed.returncode, timed_out=False)
