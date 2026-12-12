"""Deliberately broken analyzers for isolation tests.

Loaded only when EXSOFTWARE_ISOLATE_TEST=1. Never registered in ANALYZERS.
These are not malware samples. They do not execute submitted files.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

from ...analyzers.base import Analyzer


class IsolateRaiseAnalyzer(Analyzer):
    name = "isolate_test.raise"
    title = "Test: raise"
    version = "1.0.0"

    def analyze(self, ctx):
        raise RuntimeError("synthetic analyzer exception")


class IsolateExitAnalyzer(Analyzer):
    name = "isolate_test.exit"
    title = "Test: sys.exit"
    version = "1.0.0"

    def analyze(self, ctx):
        sys.exit(17)


class IsolateHangAnalyzer(Analyzer):
    name = "isolate_test.hang"
    title = "Test: hang"
    version = "1.0.0"

    def analyze(self, ctx):
        while True:
            time.sleep(60)


class IsolateInvalidJsonAnalyzer(Analyzer):
    name = "isolate_test.invalid_json"
    title = "Test: invalid JSON"
    version = "1.0.0"

    def analyze(self, ctx):
        path = Path(os.environ["EXSOFTWARE_ISOLATE_RESPONSE"])
        path.write_text("this is not json {", encoding="utf-8")
        os._exit(0)


class IsolateOversizedAnalyzer(Analyzer):
    name = "isolate_test.oversized"
    title = "Test: oversized response"
    version = "1.0.0"

    def analyze(self, ctx):
        path = Path(os.environ["EXSOFTWARE_ISOLATE_RESPONSE"])
        pad = "A" * (2 * 1024 * 1024)
        path.write_text('{"pad":"' + pad + '"}', encoding="utf-8")
        os._exit(0)


class IsolateWrongProtocolAnalyzer(Analyzer):
    name = "isolate_test.wrong_protocol"
    title = "Test: wrong protocol"
    version = "1.0.0"

    def analyze(self, ctx):
        path = Path(os.environ["EXSOFTWARE_ISOLATE_RESPONSE"])
        path.write_text(
            '{"protocol":"not-exsoftware","protocol_version":99,"analyzer_id":"isolate_test.wrong_protocol",'
            '"analyzer_version":"1.0.0","status":"completed","result":{"name":"isolate_test.wrong_protocol",'
            '"title":"x","applies":true,"status":"completed","analyzer_version":"1.0.0","findings":[]}}',
            encoding="utf-8",
        )
        os._exit(0)


class IsolateSegfaultAnalyzer(Analyzer):
    name = "isolate_test.segfault"
    title = "Test: native crash"
    version = "1.0.0"

    def analyze(self, ctx):
        _synthetic_native_crash()
        return self.result(details={"failed": True, "reason": "crash_not_taken"})


class IsolateSpawnHangAnalyzer(Analyzer):
    name = "isolate_test.spawn_hang"
    title = "Test: spawn hanging child"
    version = "1.0.0"

    def analyze(self, ctx):
        pid_file = (ctx.extra or {}).get("pid_file")
        creationflags = 0
        if sys.platform == "win32":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            child = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(3600)"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags,
                close_fds=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return self.result(details={"spawned": False, "error": str(exc), "reason": "spawn_denied"})
        if pid_file:
            Path(pid_file).write_text(str(child.pid), encoding="utf-8")
        while True:
            time.sleep(60)


class IsolateStdoutFloodAnalyzer(Analyzer):
    name = "isolate_test.stdout_flood"
    title = "Test: flood stdout"
    version = "1.0.0"

    def analyze(self, ctx):
        blob = "A" * 8192
        for _ in range(256):
            sys.stdout.write(blob)
            sys.stdout.flush()
        return self.result(details={"flooded": "stdout"})


class IsolateStderrFloodAnalyzer(Analyzer):
    name = "isolate_test.stderr_flood"
    title = "Test: flood stderr"
    version = "1.0.0"

    def analyze(self, ctx):
        blob = "B" * 8192
        for _ in range(256):
            sys.stderr.write(blob)
            sys.stderr.flush()
        return self.result(details={"flooded": "stderr"})


class IsolateSymlinkAnalyzer(Analyzer):
    name = "isolate_test.symlink"
    title = "Test: reparse response"
    version = "1.0.0"

    def analyze(self, ctx):
        workdir = Path(os.environ["EXSOFTWARE_ISOLATE_WORKDIR"])
        target = (ctx.extra or {}).get("sentinel_read")
        response = workdir / "response.json"
        details = {"symlink_ok": False, "denied": False}
        try:
            if response.exists():
                response.unlink()
            os.symlink(target, response)
            details["symlink_ok"] = True
        except OSError as exc:
            details["denied"] = True
            details["error"] = str(exc)
            details["winerror"] = getattr(exc, "winerror", None)
        if details["symlink_ok"]:
            os._exit(0)
        return self.result(details=details)


class IsolateOkAnalyzer(Analyzer):
    name = "isolate_test.ok"
    title = "Test: success"
    version = "1.0.0"

    def analyze(self, ctx):
        from ...models import Evidence, Finding

        return self.result(
            details={"ok": True, "analyzed_bytes": len(ctx.data), "name": ctx.name},
            findings=[
                Finding(
                    id="isolate_test.ok",
                    title="Isolation success fixture ran",
                    summary="The child analyzer process produced a valid AnalyzerResult.",
                    category="test",
                    severity="info",
                    confidence="high",
                    analyzer=self.name,
                    tags=["isolation", "test"],
                    evidence=[
                        Evidence(
                            kind="test",
                            summary="Controlled isolation fixture",
                            analyzer=self.name,
                            value=ctx.name,
                        )
                    ],
                )
            ],
        )


def _synthetic_native_crash() -> None:
    """Kill this process with a native abort. Not a malware sample.

    CPython on Windows often converts access-violation SEH into OSError, so
    RaiseException / null-pointer reads are not a reliable crash fixture there.
    abort() still terminates the child without returning an AnalyzerResult.
    """
    os.abort()


TEST_ANALYZERS: list[type[Analyzer]] = [
    IsolateRaiseAnalyzer,
    IsolateExitAnalyzer,
    IsolateHangAnalyzer,
    IsolateInvalidJsonAnalyzer,
    IsolateOversizedAnalyzer,
    IsolateWrongProtocolAnalyzer,
    IsolateSegfaultAnalyzer,
    IsolateSpawnHangAnalyzer,
    IsolateOkAnalyzer,
    IsolateStdoutFloodAnalyzer,
    IsolateStderrFloodAnalyzer,
    IsolateSymlinkAnalyzer,
]
