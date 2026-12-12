"""Loopback positive controls and kernel denials under an ordinary Linux user."""
import errno
import json
import socket
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux x86-64 parser filter")

_CLIENT = """
import json, socket, subprocess, sys
from exsoftware.isolate.linux_seccomp import apply_parser_filter

if sys.argv[1] == 'filtered':
    assert apply_parser_filter() == 'applied'
family, kind, host, port = int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], int(sys.argv[5])
observed = {}
try:
    with socket.socket(family, kind) as endpoint:
        endpoint.settimeout(2)
        endpoint.connect((host, port))
        endpoint.sendall(b'synthetic-control')
        observed['socket'] = 0
except OSError as exc:
    observed['socket'] = exc.errno
try:
    subprocess.run([sys.executable, '-c', 'pass'], check=True, timeout=3)
    observed['spawn'] = 0
except OSError as exc:
    observed['spawn'] = exc.errno
print(json.dumps(observed))
"""


@pytest.mark.parametrize("family,host", [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")])
@pytest.mark.parametrize("kind", [socket.SOCK_STREAM, socket.SOCK_DGRAM])
def test_filter_denies_loopback_and_process_creation_with_positive_controls(family, host, kind):
    with socket.socket(family, kind) as receiver:
        receiver.bind((host, 0))
        receiver.settimeout(2)
        if kind == socket.SOCK_STREAM:
            receiver.listen(1)
        args = [str(int(family)), str(int(kind)), host, str(receiver.getsockname()[1])]

        def run(mode):
            return json.loads(subprocess.check_output(
                [sys.executable, "-c", _CLIENT, mode, *args], text=True, timeout=10,
            ))

        def read_receipt():
            if kind == socket.SOCK_DGRAM:
                return receiver.recv(64)
            peer, _ = receiver.accept()
            with peer:
                peer.settimeout(2)
                return peer.recv(64)

        assert run("control") == {"socket": 0, "spawn": 0}
        assert read_receipt() == b"synthetic-control"
        assert run("filtered") == {"socket": errno.EPERM, "spawn": errno.EPERM}
        receiver.settimeout(0.1)
        with pytest.raises(TimeoutError):
            read_receipt()
        receiver.settimeout(2)
        assert run("control") == {"socket": 0, "spawn": 0}
        assert read_receipt() == b"synthetic-control"


def test_production_probes_report_enforced_only_after_live_denials():
    from exsoftware.isolate.status import inspect_isolation

    status = inspect_isolation()
    assert status["capabilities"]["network_restriction"] == "enforced", status["reasons"]
    assert status["capabilities"]["process_creation"] == "enforced", status["reasons"]
    assert status["observed"]["probe_completeness"]["complete_for_upgrade"] is True


@pytest.mark.parametrize("state,expected", [("unfiltered", 0), ("filtered", errno.EPERM)])
def test_kernel_denies_worker_signal_permission_checks(state, expected):
    program = '''
import os, sys
from exsoftware.isolate.linux_seccomp import apply_parser_filter
if sys.argv[1] == "filtered":
    assert apply_parser_filter() == "applied"
try:
    os.kill(os.getpid(), 0)
except OSError as exc:
    print(exc.errno)
else:
    print(0)
'''
    assert int(subprocess.check_output([sys.executable, "-c", program, state], timeout=10)) == expected


def test_every_supported_signal_variant_is_required(monkeypatch):
    from unittest.mock import Mock

    from exsoftware.isolate import linux_seccomp

    names = {
        b"kill", b"tkill", b"tgkill", b"rt_sigqueueinfo", b"rt_tgsigqueueinfo", b"pidfd_send_signal",
    }
    library = Mock()
    monkeypatch.setattr(linux_seccomp, "_library", lambda: library)
    library.seccomp_attr_set.return_value = 0
    library.seccomp_rule_add_array.return_value = 0
    library.seccomp_load.return_value = 0
    for missing in names:
        library.seccomp_syscall_resolve_name.side_effect = lambda name: -1 if name == missing else 42
        assert linux_seccomp.apply_parser_filter() == "failed"
