"""Windows lab-only UDP delivery probe using the production AppContainer launcher.

Run as the ordinary guest user with the portable python.exe. All endpoints are
pinned to the lab addresses below. The audit collector runs separately.
"""
import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from exsoftware.isolate.output import finish_streams
from exsoftware.isolate.policy import IsolationPolicy
from exsoftware.isolate.process import _spawn_windows, child_env, close_job, create_output_streams
from exsoftware.isolate.workspace import create_workspace, read_workspace_file, rmtree_retry


ADDRESSES = {
    "loopback": {4: "127.0.0.1", 6: "::1"},
    "guest-local": {4: "198.18.0.1", 6: "fd7f:6578:736f::1"},
}

# The exact sender/receiver code also runs in the ordinary control child.
CHILD = """
import json, os, socket, sys, time
from pathlib import Path

work = Path(sys.argv[1])
req = json.loads((work / "packet.json").read_bytes())
address = req["address"]
family = socket.AF_INET if req["family"] == 4 else socket.AF_INET6
result = {"received": False, "wrong_received": False, "stage": "socket"}

def publish(name, value):
    tmp = work / (name + ".tmp")
    tmp.write_text(json.dumps(value), encoding="utf8")
    os.replace(tmp, work / name)

try:
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        result["stage"] = "bind"
        if family == socket.AF_INET6:
            udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        udp.bind((address, 0))
        result["port"] = udp.getsockname()[1]
        if req["reverse"]:
            result["stage"] = "receive"
            publish("ready.json", {"port": result["port"]})
            udp.settimeout(0.1)
            deadline = time.monotonic() + 1.25
            while time.monotonic() < deadline:
                try:
                    payload, _ = udp.recvfrom(1024)
                except TimeoutError:
                    continue
                result["received"] |= (payload == req["token"].encode("ascii"))
                result["wrong_received"] |= (payload == req["wrong"].encode("ascii"))
                if result["received"]:
                    break
        else:
            result["stage"] = "send"
            if req["control"]:
                udp.sendto(req["wrong"].encode("ascii"), (address, req["destination"]))
            result["sent"] = udp.sendto(req["token"].encode("ascii"), (address, req["destination"]))
except OSError as exc:
    result.update(error=str(exc), winerror=getattr(exc, "winerror", None), errno=exc.errno)

publish("result.json", result)
"""


def timestamp():
    return datetime.now(UTC).isoformat()


def read_result(workspace, name):
    return json.loads(read_workspace_file(workspace, name, max_bytes=2048))


@contextmanager
def worker(request, contained):
    workspace = create_workspace()
    proc = stdout = stderr = None
    state = {}
    try:
        (workspace / "packet.json").write_text(json.dumps(request), encoding="utf8")
        cmd = [sys.executable, "-I", "-B", "-c", CHILD, str(workspace)]
        if contained:
            policy = IsolationPolicy(timeout_seconds=12, max_cpu_seconds=5)
            stdout, stderr = create_output_streams(policy)
            stdout.start()
            stderr.start()
            proc, meta = _spawn_windows(cmd, workspace, child_env(test_mode=False, workdir=workspace),
                                        policy, stdout, stderr)
            state.update(appcontainer=meta["token_is_appcontainer"], job_assigned=meta["job_assigned"])
        else:
            proc = subprocess.Popen(cmd, cwd=workspace, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            state.update(appcontainer=False, job_assigned=False)
        state["worker_pid"] = proc.pid
        yield workspace, proc, state
    finally:
        if proc is not None:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            close_job(proc)
        if stdout is not None or stderr is not None:
            streams = finish_streams(stdout, stderr)
            if streams["stderr"].get("captured_bytes"):
                state["stderr"] = streams["stderr"]["preview"]
        if not rmtree_retry(workspace):
            raise RuntimeError("UDP test workspace cleanup failed")


def receive(sock, token, wrong):
    sock.settimeout(0.15)
    deadline = time.monotonic() + 0.75
    wrong_received = False
    while time.monotonic() < deadline:
        try:
            data, _ = sock.recvfrom(1024)
        except TimeoutError:
            continue
        wrong_received |= data == wrong
        if data == token:
            return True, wrong_received
    return False, wrong_received


def run_probe(address, version, reverse, contained, receiver=None):
    token = secrets.token_hex(16)
    wrong = "other-" + secrets.token_hex(16)
    request = dict(address=address, family=version, reverse=reverse, control=not contained,
                   token=token, wrong=wrong, destination=receiver.getsockname()[1] if receiver else None)
    result = {"started_utc": timestamp(), "received": False, "wrong_received": False}
    with worker(request, contained) as (workspace, proc, state):
        if reverse:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if not (workspace / "ready.json").is_file():
                    if proc.poll() is not None:
                        break
                    time.sleep(0.02)
                    continue
                ready = read_result(workspace, "ready.json")
                destination = ready["port"]
                if type(destination) is not int or not 1 <= destination <= 65535:
                    raise ValueError("invalid receiver port")
                with socket.socket(socket.AF_INET if version == 4 else socket.AF_INET6, socket.SOCK_DGRAM) as sender:
                    sender.bind((address, 0))
                    sender.settimeout(1.0)
                    result.update(source_port=sender.getsockname()[1], destination_port=destination)
                    try:
                        if not contained:
                            sender.sendto(wrong.encode("ascii"), (address, destination))
                        result["sent"] = sender.sendto(token.encode("ascii"), (address, destination))
                    except OSError as exc:
                        result.update(send_error=str(exc), send_winerror=getattr(exc, "winerror", None))
                break
        if proc.wait(timeout=10) != 0:
            raise RuntimeError("UDP probe child did not exit successfully")
        response = read_result(workspace, "result.json")
        result["child"] = response
        if reverse:
            result["received"] = response["received"]
            result["wrong_received"] = response["wrong_received"]
        else:
            result.update(source_port=response.get("port"), destination_port=request["destination"],
                          sent=response.get("sent"))
            result["received"], result["wrong_received"] = receive(receiver, token.encode(), wrong.encode())
    result.update(state, ended_utc=timestamp())
    return result


def run_case(scope, version, reverse):
    address = ADDRESSES[scope][version]
    case = dict(scope=scope, family=version, address=address,
                direction="parent-to-worker" if reverse else "worker-to-parent")
    try:
        if reverse:
            for name, contained in (("before", False), ("contained", True), ("after", False)):
                case[name] = run_probe(address, version, reverse, contained)
        else:
            family = socket.AF_INET if version == 4 else socket.AF_INET6
            with socket.socket(family, socket.SOCK_DGRAM) as receiver:
                if version == 6:
                    receiver.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                receiver.bind((address, 0))
                for name, contained in (("before", False), ("contained", True), ("after", False)):
                    case[name] = run_probe(address, version, reverse, contained, receiver)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        case["error"] = str(exc)
    return case


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--guest-local", action="store_true", help="also test the fixed lab aliases")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("the lab probe requires Windows")
    report = dict(schema="exsoftware.udp-matrix", parent_pid=os.getpid(), started_utc=timestamp(), cases=[])
    for scope in ("loopback", "guest-local") if args.guest_local else ("loopback",):
        for version in (4, 6):
            for reverse in (True, False):
                case = run_case(scope, version, reverse)
                report["cases"].append(case)
                print(case["scope"], version, case["direction"], flush=True)
    report["ended_utc"] = timestamp()
    with args.output.open("x", encoding="utf8") as output:
        json.dump(report, output, indent=2)
    return 1 if any(case.get("error") or not all(
        case.get(stage, {}).get("received") and case[stage].get("wrong_received") for stage in ("before", "after")
    ) or not case.get("contained", {}).get("appcontainer") or not case["contained"].get("job_assigned")
        or case["contained"].get("received") or case["contained"].get("wrong_received")
        for case in report["cases"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
