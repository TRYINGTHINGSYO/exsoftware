"""Kernel filters for Linux parser workers, before any input is parsed."""

from __future__ import annotations

import ctypes
import errno
import os
import sys
from functools import lru_cache

_ALLOW = 0x7FFF0000
_DENY = 0x00050000 | errno.EPERM
_CTL_NNP = 3
_CTL_TSYNC = 4

# The parent uses close_fds=True. Workers receive pipes and files, no sockets.
# Prevent creating sockets or obtaining another process's file descriptors.
_BLOCKED = (
    b"socket", b"socketpair", b"pidfd_getfd", b"ptrace",
    b"process_vm_readv", b"process_vm_writev",
    b"clone", b"clone3", b"fork", b"vfork", b"execve", b"execveat",
    b"io_uring_setup", b"io_uring_enter", b"io_uring_register",
    b"unshare", b"setns",
    b"kill", b"tkill", b"tgkill", b"rt_sigqueueinfo", b"rt_tgsigqueueinfo", b"pidfd_send_signal",
)


@lru_cache(maxsize=1)
def _library():
    # Native x86-64 only. libseccomp's default bad-architecture action kills
    # calls made through a foreign syscall ABI.
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        return None
    try:
        lib = ctypes.CDLL("libseccomp.so.2")
        lib.seccomp_init.argtypes = (ctypes.c_uint32,)
        lib.seccomp_init.restype = ctypes.c_void_p
        lib.seccomp_release.argtypes = (ctypes.c_void_p,)
        lib.seccomp_release.restype = None
        lib.seccomp_attr_set.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32)
        lib.seccomp_attr_set.restype = ctypes.c_int
        lib.seccomp_syscall_resolve_name.argtypes = (ctypes.c_char_p,)
        lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
        lib.seccomp_rule_add_array.argtypes = (
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p,
        )
        lib.seccomp_rule_add_array.restype = ctypes.c_int
        lib.seccomp_load.argtypes = (ctypes.c_void_p,)
        lib.seccomp_load.restype = ctypes.c_int
    except (OSError, AttributeError):
        return None
    return lib


def seccomp_available() -> bool:
    """Detect the binding only. The worker must still attach the filter."""
    return _library() is not None


def apply_parser_filter() -> str:
    """Attach socket and process restrictions atomically, or report failure."""
    lib = _library()
    if lib is None:
        return "unsupported"
    context = lib.seccomp_init(_ALLOW)
    if not context:
        return "failed"
    try:
        if lib.seccomp_attr_set(context, _CTL_NNP, 1) != 0:
            return "failed"
        if lib.seccomp_attr_set(context, _CTL_TSYNC, 1) != 0:
            return "failed"
        for name in _BLOCKED:
            syscall = lib.seccomp_syscall_resolve_name(name)
            if syscall < 0 or lib.seccomp_rule_add_array(context, _DENY, syscall, 0, None) != 0:
                return "failed"
        return "applied" if lib.seccomp_load(context) == 0 else "failed"
    finally:
        lib.seccomp_release(context)
