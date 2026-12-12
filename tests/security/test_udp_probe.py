import socket

import pytest

from exsoftware.isolate.network_capability import (
    bind_udp_receivers, classify_udp_outcome, make_udp_tokens, receive_udp_probe, udp_control,
)
from exsoftware.isolate.diagnostic_analyzers import _send_udp_probe


CONTROLS = {"positive_received": True, "nonmatching_received": True}


@pytest.mark.parametrize(("attempt", "overrides", "expected"), [
    ({"stage": "send", "result": "accepted"}, {}, "incomplete"),
    ({}, {}, "incomplete"),
    ({"stage": "bind", "result": "error", "winerror": 10013}, {}, "incomplete"),
    ({"stage": "send", "result": "error", "winerror": 10051}, {}, "incomplete"),
    ({"stage": "send", "result": "error", "winerror": 10013}, {}, "denied"),
    ({"stage": "send", "result": "error", "winerror": 10013}, {"after": {}}, "incomplete"),
    ({"stage": "send", "result": "error", "winerror": 10013}, {"receiver_error": "error"}, "incomplete"),
    ({"stage": "send", "result": "error", "winerror": 10013}, {"completed": False}, "incomplete"),
    ({}, {"available": False, "unsupported": True}, "unavailable"),
    ({}, {"available": False}, "incomplete"),
    ({"stage": "send", "result": "error", "winerror": 10013},
     {"received": True, "completed": False, "after": {}}, "succeeded"),
])
def test_udp_evidence(attempt, overrides, expected):
    inputs = dict(available=True, received=False, completed=True,
                  before=CONTROLS, after=CONTROLS, receiver_error=None, attempt=attempt)
    assert classify_udp_outcome(**(inputs | overrides)) == expected


@pytest.mark.parametrize(("version", "family", "address"), [
    ("v4", socket.AF_INET, "127.0.0.1"),
    ("v6", socket.AF_INET6, "::1"),
])
def test_live_controls_and_exact_receipt(version, family, address):
    sockets = bind_udp_receivers()
    token = make_udp_tokens()["udp_probe_token_" + version]
    try:
        sock = sockets["udp_" + version]
        if sock is None and version == "v6":
            pytest.skip(f"IPv6 UDP loopback unavailable: {sockets['udp_v6_error']}")
        assert sock is not None
        before = udp_control(sock, worker_token=token)
        assert before["positive_received"] and before["nonmatching_received"]
        assert not before.get("worker_received")
        wrong = _send_udp_probe(family, address, sock.getsockname()[1], "unrelated-" + token)
        assert wrong["result"] == "accepted"
        assert not receive_udp_probe(sock, expected_token=token)["worker_received"]
        matched = _send_udp_probe(family, address, sock.getsockname()[1], token)
        assert matched["result"] == "accepted"
        assert receive_udp_probe(sock, expected_token=token)["worker_received"]
        after = udp_control(sock, worker_token=token)
        assert after["positive_received"] and after["nonmatching_received"]
        assert not after.get("worker_received")
    finally:
        for key in ("udp_v4", "udp_v6"):
            if sockets[key] is not None:
                sockets[key].close()
