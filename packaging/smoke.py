"""Run with the extracted runtime/python.exe -I, including on an offline machine."""
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

start = time.perf_counter()
exe = Path(sys.executable)
env = dict(os.environ, PATH=str(exe.parent) + os.pathsep + os.environ["SystemRoot"] + r"\System32")
cmd = [str(exe), "-I", "-B", "-m", "exsoftware"]
subprocess.run(cmd + ["--version"], check=True, env=env)
server = subprocess.Popen(cmd + ["serve", "--no-open", "--port", "0"], env=env,
                          stdout=subprocess.PIPE, text=True)
try:
    launch = server.stdout.readline().strip().split()[-1]
    url, token = launch.split("#")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    assert b"Compare two versions" in opener.open(url, timeout=10).read()
    source = b'import socket\n# https://example.test/demo\n'

    def post(route, parts):
        data = b"".join(b'--demo\r\nContent-Disposition: form-data; name="' + name +
                        b'"; filename="sample.py"\r\n\r\n' + content + b'\r\n'
                        for name, content in parts) + b"--demo--\r\n"
        req = urllib.request.Request(url + "api/" + route, data, {
            "Authorization": "Bearer " + token, "Content-Type": "multipart/form-data; boundary=demo"})
        return json.load(opener.open(req, timeout=150))

    report = post("analyze", [(b"file", source)])
    assert report["hashes"]["sha256"] == hashlib.sha256(source).hexdigest()
    iso = report["limits"]["isolation"]
    print("First report seconds", round(time.perf_counter() - start, 2), flush=True)
    print(iso["mechanism"], iso["capabilities"], flush=True)
    for run in report["analyzer_runs"]:
        details = run["details"].get("isolation") or {}
        if details.get("spawn_error") or details.get("appcontainer_launch_retries"):
            print(run["analyzer_id"], details.get("spawn_error"), details.get("appcontainer_launch_retries"), flush=True)
    assert iso["worker_count"] and not iso["failed_worker_count"]
    assert iso["capabilities"]["filesystem_restriction"] == "enforced"
    diff = post("compare", [(b"before", b"import json\n"), (b"after", source)])
    assert any(g["group"] == "Dependencies" for g in diff["changes"])
    status_request = urllib.request.Request(url + "api/security-status", headers={"Authorization": "Bearer " + token})
    status = json.load(opener.open(status_request, timeout=150))
    evidence = status["observed"]
    print("Live controls", status["capabilities"], flush=True)
    for name in ("read", "write", "spawn"):
        assert evidence[name + "_worker_launched"], name
        assert evidence[name + "_mechanism"] == "appcontainer", name
    assert evidence["read_outside_succeeded"] is False
    assert evidence["write_outside_succeeded"] is False
    assert evidence["spawn_succeeded"] is False
    assert status["capabilities"]["filesystem_restriction"] == "enforced"
    assert status["capabilities"]["process_creation"] == "enforced"
    assert status["capabilities"]["network_restriction"] != "failed", status["reasons"]
    print("Portable smoke passed")
finally:
    server.terminate()
    server.wait(timeout=15)
