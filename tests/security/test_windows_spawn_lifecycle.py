from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows launch mapping")


class FakeStream:
    def __init__(self) -> None:
        self.started = False
        self.write_closed = False

    def start(self) -> None:
        self.started = True

    def child_handle(self) -> int:
        return 101

    def close_write(self) -> None:
        self.write_closed = True


class FakeChild:
    pid = 4321


def _policy():
    from exsoftware.isolate.policy import IsolationPolicy

    policy = IsolationPolicy()
    policy.establish("temporary_storage", "test workspace established")
    return policy


def _job(*, assigned=True, memory=1024, cpu=5.0, active=1):
    return SimpleNamespace(
        close=lambda: None,
        assigned=assigned,
        assign_error=None if assigned else 5,
        limits_applied={
            "kill_on_job_close": True,
            "active_process_limit": active,
            "job_memory_bytes": memory,
            "job_cpu_seconds": cpu,
        },
    )


def _spawn(monkeypatch, tmp_path, job):
    from exsoftware.isolate import process, winjob

    monkeypatch.setattr(process, "worker_executable", lambda: sys.executable)
    monkeypatch.setattr(winjob, "WinJob", lambda **kwargs: job)
    stdout = FakeStream()
    stderr = FakeStream()
    policy = _policy()
    child, meta = process.spawn_worker(
        workdir=tmp_path,
        env={},
        policy=policy,
        stdout=stdout,
        stderr=stderr,
    )
    return child, meta, policy


def test_appcontainer_failure_refuses_launch_and_closes_job(monkeypatch, tmp_path):
    from exsoftware.isolate import wincontain

    closed = []
    job = _job()
    job.close = lambda: closed.append(True)

    def fail(**kwargs):
        raise OSError("synthetic AppContainer failure")

    monkeypatch.setattr(wincontain, "launch_appcontainer", fail)
    with pytest.raises(OSError, match="synthetic AppContainer failure"):
        _spawn(monkeypatch, tmp_path, job)
    assert closed == [True]


def test_missing_job_refuses_before_launch(monkeypatch, tmp_path):
    from exsoftware.isolate import process, wincontain, winjob

    def fail(**kwargs):
        raise OSError("synthetic Job creation failure")

    monkeypatch.setattr(winjob, "WinJob", fail)
    monkeypatch.setattr(wincontain, "launch_appcontainer", lambda **kw: pytest.fail("worker was launched"))
    policy = _policy()
    with pytest.raises(OSError, match="synthetic Job creation failure"):
        process.spawn_worker(workdir=tmp_path, env={}, policy=policy, stdout=FakeStream(), stderr=FakeStream())
    assert policy.process_boundary == "failed"
    assert policy.filesystem_restriction == "failed"


def test_workspace_acl_inheritance_failure_is_not_silently_accepted(monkeypatch, tmp_path):
    from exsoftware.isolate import winacl

    monkeypatch.setattr(winacl, "current_user_sid", lambda: "S-1-5-21-test")
    monkeypatch.setattr(
        winacl,
        "_icacls",
        lambda args: SimpleNamespace(returncode=5, stderr=b"synthetic inheritance failure"),
    )

    with pytest.raises(OSError, match="synthetic inheritance failure"):
        winacl.restrict_directory_to_current_user(tmp_path)


def test_suspended_worker_is_reaped_on_token_or_job_failure(monkeypatch):
    from exsoftware.isolate import wincontain

    class Child:
        def __init__(self):
            self.actions = []

        def kill(self):
            self.actions.append("kill")

        def wait(self, timeout):
            self.actions.append("wait")

        def close(self):
            self.actions.append("close")

    for token_ok in (False, True):
        child = Child()
        monkeypatch.setattr(wincontain, "query_child_token", lambda _: {"token_is_appcontainer": token_ok})
        monkeypatch.setattr(wincontain.kernel32, "ResumeThread", lambda _: pytest.fail("unsafe resume"))
        info = SimpleNamespace(hProcess=1, hThread=2)
        job = SimpleNamespace(assign_handle=lambda _: False, assign_error=5)
        with pytest.raises(OSError, match="AppContainer|Job Object"):
            wincontain.resume_contained_child(child, job, info)
        assert child.actions == ["kill", "wait", "close"]


@pytest.mark.parametrize(
    ("memory", "cpu", "expected_memory", "expected_cpu"),
    [
        (None, 5.0, "unsupported", "enforced"),
        (1024, None, "enforced", "unsupported"),
    ],
)
def test_optional_job_limit_setup_failures_are_not_enforced(
    memory, cpu, expected_memory, expected_cpu
):
    from exsoftware.isolate import wincontain

    policy = _policy()
    wincontain.apply_policy_from_launch(
        policy,
        {"mechanism": "job-only", "pid": 4321},
        _job(memory=memory, cpu=cpu),
    )

    assert policy.memory_limit == expected_memory
    assert policy.cpu_limit == expected_cpu



def test_profile_registration_is_shared_across_worker_threads(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from exsoftware.isolate import wincontain

    calls = []
    sid = wincontain.current_user_sid()
    monkeypatch.setattr(wincontain, "_PROFILE_SID", None)
    monkeypatch.setattr(wincontain, "_register_profile", lambda: calls.append(True) or sid)
    with ThreadPoolExecutor(max_workers=8) as pool:
        assert list(pool.map(lambda _: wincontain.appcontainer_sid(), range(24))) == [sid] * 24
    assert calls == [True]
