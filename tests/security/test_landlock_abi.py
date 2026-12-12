import ctypes
from unittest.mock import Mock

import pytest

from exsoftware.isolate import landlock


@pytest.mark.parametrize("abi", [-1, 0, 1, 2])
def test_apply_rejects_abis_without_required_filesystem_rights(tmp_path, monkeypatch, abi):
    libc = Mock()
    libc.syscall.return_value = abi
    monkeypatch.setattr(landlock.sys, "platform", "linux")
    monkeypatch.setattr(ctypes, "CDLL", lambda *args, **kwargs: libc)
    with pytest.raises(landlock.UnsupportedLandlock):
        landlock.apply_landlock(tmp_path, [])
    libc.syscall.assert_called_once_with(
        landlock.SYS_LANDLOCK_CREATE_RULESET, None, 0, landlock.LANDLOCK_CREATE_RULESET_VERSION,
    )
    libc.prctl.assert_not_called()


@pytest.mark.parametrize("abi", [3, 4, 10])
def test_available_queries_kernel_abi(monkeypatch, abi):
    libc = Mock()
    libc.syscall.return_value = abi
    monkeypatch.setattr(landlock.sys, "platform", "linux")
    monkeypatch.setattr(ctypes, "CDLL", lambda *args, **kwargs: libc)
    assert landlock.landlock_available()
    libc.syscall.assert_called_once_with(
        landlock.SYS_LANDLOCK_CREATE_RULESET, None, 0, landlock.LANDLOCK_CREATE_RULESET_VERSION,
    )
