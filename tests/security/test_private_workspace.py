import os
import stat

import pytest

from exsoftware.isolate import workspace


def test_workspace_is_private_and_unique():
    first = workspace.create_workspace()
    second = workspace.create_workspace()
    try:
        assert first != second
        if os.name == "nt":
            from exsoftware.isolate import winacl

            # Assert the complete policy, allowing Windows to render equivalent SID aliases.
            sid = winacl.current_user_sid()
            if sid == "S-1-5-18":
                expected = "O:SYD:P(A;OICI;FA;;;SY)"
            else:
                expected = f"O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"
            descriptor = winacl._descriptor_from_sddl(expected)
            try:
                for path in (first, second):
                    actual = winacl._directory_security(path).replace("D:PAI(", "D:P(")
                    assert actual == winacl._security_sddl(descriptor)
            finally:
                winacl.kernel32.LocalFree(descriptor)
        else:
            assert first.parent.name == f"exsoftware-isolate-{os.geteuid()}"
            for path in (first.parent, first):
                assert path.stat().st_uid == os.geteuid()
                assert stat.S_IMODE(path.stat().st_mode) == 0o700
    finally:
        assert workspace.rmtree_retry(first)
        assert workspace.rmtree_retry(second)


@pytest.mark.skipif(os.name != "nt", reason="Windows workspace ACL readback")
def test_workspace_rejects_extra_acl_entry(monkeypatch):
    from exsoftware.isolate import winacl

    read_security = winacl._directory_security
    inspected = []

    def with_extra_ace(path):
        inspected.append(path)
        return read_security(path) + "(A;OICI;FR;;;WD)"

    monkeypatch.setattr(winacl, "_directory_security", with_extra_ace)
    with pytest.raises(PermissionError, match="workspace ownership or ACL did not match"):
        workspace.create_workspace()
    assert len(inspected) == 1
    assert not inspected[0].exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX workspace owner and mode checks")
@pytest.mark.parametrize("unsafe", ["symlink", "mode", "owner"])
def test_workspace_rejects_unsafe_base(tmp_path, monkeypatch, unsafe):
    base = tmp_path / f"exsoftware-isolate-{os.geteuid()}"
    tmp_path.chmod(0o1777)
    st = type(tmp_path).lstat
    if unsafe == "symlink":
        other = tmp_path / "other"
        other.mkdir(mode=0o700)
        base.symlink_to(other, target_is_directory=True)
    else:
        base.mkdir(mode=0o755 if unsafe == "mode" else 0o700)

    def attributes(path):
        attrs = st(path)
        owner = 0 if path == tmp_path else (os.geteuid() + 1 if unsafe == "owner" else attrs.st_uid)
        data = list(attrs)
        data[4] = owner
        return os.stat_result(data)

    monkeypatch.setattr(workspace, "Path", lambda name: tmp_path)
    monkeypatch.setattr(type(tmp_path), "lstat", attributes)
    with pytest.raises(PermissionError, match="current user with mode 0700"):
        workspace.create_workspace()
