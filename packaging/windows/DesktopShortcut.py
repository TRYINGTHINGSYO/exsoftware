"""Manage the optional per-user ExSoftware shortcut using Windows Shell APIs."""
import argparse
from contextlib import contextmanager
import ctypes as c
from ctypes import wintypes as w
import stat
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

CLSID_SHELL_LINK = "00021401-0000-0000-c000-000000000046"
IID_SHELL_LINK = "000214f9-0000-0000-c000-000000000046"
IID_PERSIST_FILE = "0000010b-0000-0000-c000-000000000046"
FOLDERID_DESKTOP = "b4bfcc3a-db2c-424c-b029-7fe99a87c641"


def guid(value):
    return (c.c_ubyte * 16).from_buffer_copy(UUID(value).bytes_le)


def check(result):
    if result < 0:
        raise OSError(f"Windows Shell operation failed (HRESULT 0x{result & 0xffffffff:08X}).")


def method(interface, index, result, *types):
    vtable = c.cast(interface, c.POINTER(c.POINTER(c.c_void_p)))[0]
    call = c.WINFUNCTYPE(result, c.c_void_p, *types)(vtable[index])
    return lambda *args: call(interface, *args)


@contextmanager
def shell_link():
    ole = c.WinDLL("ole32")
    ole.CoInitializeEx.argtypes = (c.c_void_p, w.DWORD)
    ole.CoInitializeEx.restype = c.c_long
    ole.CoCreateInstance.argtypes = (
        c.c_void_p, c.c_void_p, w.DWORD, c.c_void_p, c.POINTER(c.c_void_p),
    )
    ole.CoCreateInstance.restype = c.c_long
    ole.CoUninitialize.argtypes = ()
    ole.CoUninitialize.restype = None
    check(ole.CoInitializeEx(None, 2))  # COINIT_APARTMENTTHREADED
    link, file = c.c_void_p(), c.c_void_p()
    try:
        check(ole.CoCreateInstance(guid(CLSID_SHELL_LINK), None, 1, guid(IID_SHELL_LINK), c.byref(link)))
        query_interface = method(link, 0, c.c_long, c.c_void_p, c.POINTER(c.c_void_p))
        check(query_interface(guid(IID_PERSIST_FILE), c.byref(file)))
        yield link, file
    finally:
        if file:
            method(file, 2, w.ULONG)()  # IUnknown::Release
        if link:
            method(link, 2, w.ULONG)()
        ole.CoUninitialize()


def desktop_path():
    shell = c.WinDLL("shell32")
    ole = c.WinDLL("ole32")
    shell.SHGetKnownFolderPath.argtypes = (c.c_void_p, w.DWORD, w.HANDLE, c.POINTER(c.c_void_p))
    shell.SHGetKnownFolderPath.restype = c.c_long
    ole.CoTaskMemFree.argtypes = (c.c_void_p,)
    ole.CoTaskMemFree.restype = None
    path = c.c_void_p()
    try:
        check(shell.SHGetKnownFolderPath(guid(FOLDERID_DESKTOP), 0, None, c.byref(path)))
        return Path(c.wstring_at(path))
    finally:
        ole.CoTaskMemFree(path)


def get_target(link, file, shortcut):
    load = method(file, 5, c.c_long, w.LPCWSTR, w.DWORD)  # IPersistFile::Load (STGM_READ)
    check(load(str(shortcut), 0))
    target = c.create_unicode_buffer(260)
    get_path = method(link, 3, c.c_long, w.LPWSTR, c.c_int, c.c_void_p, w.DWORD)
    check(get_path(target, len(target), None, 4))  # IShellLinkW::GetPath (SLGP_RAWPATH)
    return target.value


def create_link(link, file, shortcut, launcher, icon):
    set_path = method(link, 20, c.c_long, w.LPCWSTR)
    set_dir = method(link, 9, c.c_long, w.LPCWSTR)
    set_icon = method(link, 17, c.c_long, w.LPCWSTR, c.c_int)
    set_description = method(link, 7, c.c_long, w.LPCWSTR)
    save = method(file, 6, c.c_long, w.LPCWSTR, w.BOOL)
    check(set_path(str(launcher)))
    check(set_dir(str(launcher.parent)))
    check(set_icon(str(icon), 0))
    check(set_description("ExSoftware local file inspection and version comparison"))
    with TemporaryDirectory(prefix="exsoftware-shortcut-", dir=shortcut.parent) as temp:
        draft = Path(temp) / shortcut.name
        check(save(str(draft), False))
        draft.rename(shortcut)  # Windows refuses to replace an existing destination.


def manage(root, desktop, remove=False):
    launcher = root / "ExSoftware.cmd"
    icon = root / "ExSoftware.ico"
    shortcut = desktop / "ExSoftware.lnk"
    try:
        attrs = shortcut.lstat()
    except FileNotFoundError:
        if remove:
            return
    else:
        if not stat.S_ISREG(attrs.st_mode) or attrs.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError("The existing ExSoftware shortcut is not a regular shortcut file.")
        with shell_link() as (link, file):
            target = get_target(link, file, shortcut)
        if not target or Path(target) != launcher:
            raise OSError("The existing ExSoftware shortcut belongs to another installation.")
        if remove:
            shortcut.unlink()
        return

    if not launcher.is_file() or not icon.is_file():
        raise OSError("Extract the entire ExSoftware portable ZIP before creating the shortcut.")
    with shell_link() as (link, file):
        create_link(link, file, shortcut, launcher, icon)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--remove", action="store_true", help="remove this installation's shortcut")
    args = parser.parse_args()
    try:
        manage(Path(__file__).resolve().parent, desktop_path(), remove=args.remove)
    except OSError as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
