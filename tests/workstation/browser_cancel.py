"""Time cancellation of live Function Lab workers on an uploaded static fixture.

Usage: python tests/workstation/browser_cancel.py OUTPUT FILE
Use the same PYTHONPATH, psutil and Playwright installation as browser_large.py.
"""

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time

import psutil
from playwright.sync_api import sync_playwright

from browser_large import monitor


def workspaces():
    if os.name == "nt":
        return set(Path(os.environ["LOCALAPPDATA"]).glob("ExSoftware-Isolate-*"))
    return set(Path(f"/tmp/exsoftware-isolate-{os.geteuid()}").glob("w-*"))


def live_worker(server):
    # Ignore transient ACL helpers. Require a Python child of the local server.
    for child in server.children():
        try:
            if child.name().lower().startswith("python"):
                return child
        except psutil.NoSuchProcess:
            pass
    return None


def cancel(page, server, path, dest, row):
    initial = workspaces()
    with page.expect_file_chooser() as picker:
        page.click("#lab-open")
    picker.value.set_files(path)
    page.wait_for_selector("#lab-cancel:visible")
    deadline = time.perf_counter() + 45
    while not (worker := live_worker(server)):
        if time.perf_counter() >= deadline or not page.locator("#lab-body").evaluate(
            "e => e.inert"
        ):
            raise RuntimeError("No live analysis worker observed")
        page.wait_for_timeout(15)
    try:
        args = worker.cmdline()
        assert "exsoftware.isolate.worker" in args
        active = {Path(args[args.index("--workdir") + 1])}
    except psutil.AccessDenied:
        active = workspaces() - initial
    if len(active) != 1 or not all(p.is_dir() for p in active):
        raise RuntimeError("Could not identify a unique active workspace")
    row.update(worker_pid=worker.pid, stage=page.inner_text("#lab-meter"))
    if row["trial"] == 1:
        page.screenshot(path=dest / "progress.png", animations="disabled")
    if not worker.is_running():
        raise RuntimeError("Worker exited before the timed click")
    start = time.perf_counter()
    page.click("#lab-cancel")
    page.wait_for_function("() => !document.querySelector('#lab-body').inert")
    row["ui_s"] = round(time.perf_counter() - start, 5)
    row["banner"] = page.inner_text("#lab-banner")
    # A bodyless analysis probe must reach the upload format check (415)
    # rather than failing at the busy guard (429). It starts no analysis.
    while time.perf_counter() - start < 10:
        if not worker.is_running() and not server.children(recursive=True):
            if not any(p.exists() for p in active):
                state = page.evaluate("""async () => {
                    const headers = auth();
                    const res = await fetch('/api/workstation/resources', {headers});
                    if (!res.ok) throw Error('Resources unavailable');
                    const idle = await fetch('/api/workstation/analyze', {method:'POST',headers});
                    return {resources:await res.json(), probe:idle.status};
                }""")
                resources = state["resources"]
                if (
                    resources["stage"] is None
                    and resources["children"] == 0
                    and state["probe"] == 415
                ):
                    row.update(state, workspace_removed=True, worker_exited=True)
                    row["cancel_s"] = round(time.perf_counter() - start, 5)
                    break
        page.wait_for_timeout(15)
    else:
        raise RuntimeError("Worker cleanup, workspace removal or idle check timed out")
    assert "cancel" in row["banner"].lower(), "Expected explicit cancellation notice"
    if row["trial"] == 1:
        page.screenshot(path=dest / "cancelled.png", animations="disabled")


def trial(pw, path, dest, row):
    with tempfile.TemporaryDirectory(dir=dest) as db:
        server = subprocess.Popen(
            [sys.executable, "-m", "exsoftware", "serve", "--no-open", "--port", "0"],
            env=dict(os.environ, EXSOFTWARE_REVIEW_DIR=db),
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            url = server.stdout.readline().strip().split()[-1]
            assert url.startswith("http://127.0.0.1:") and "#" in url
            options = (
                {}
                if Path(pw.chromium.executable_path).is_file()
                else dict(channel="msedge")
            )
            browser = pw.chromium.launch(**options)
            try:
                page = browser.new_page(
                    viewport=dict(width=1680, height=1080), color_scheme="dark"
                )
                page.set_default_timeout(15000)
                page.goto(url)
                page.click('[data-page="lab"]')
                page.check("#lab-save")
                stop = threading.Event()
                row["rss"] = dict(peak_bytes=0, samples=0, max_children=0, denied=0)
                sampler = threading.Thread(
                    target=monitor, args=(stop, row["rss"]), daemon=True
                )
                sampler.start()
                try:
                    cancel(page, psutil.Process(server.pid), path, dest, row)
                finally:
                    stop.set()
                    sampler.join()
                with closing(
                    sqlite3.connect(Path(db) / "review-v1.sqlite3")
                ) as connection:
                    for table in ("sessions", "analyses", "decoded"):
                        row[table] = connection.execute(
                            f"SELECT COUNT(*) FROM {table}"
                        ).fetchone()[0]
                        assert row[table] == 0, f"Unexpected saved {table}"
                assert row["cancel_s"] <= 2, "Cancellation exceeded two seconds"
            finally:
                browser.close()
        finally:
            server.terminate()
            server.wait(timeout=15)


if __name__ == "__main__":
    dest, path = (Path(item).resolve() for item in sys.argv[1:])
    dest.mkdir(exist_ok=True, parents=True)
    with path.open("rb") as src:
        sha = hashlib.file_digest(src, "sha256").hexdigest()
    summary = dict(file=path.name, bytes=path.stat().st_size, sha256=sha, trials=[])
    with sync_playwright() as pw:
        for n in range(1, 4):
            row = dict(trial=n)
            try:
                trial(pw, path, dest, row)
            except Exception as exc:
                row["error"] = f"{type(exc).__name__}: " + str(exc).split("#")[0][:320]
            print(json.dumps(row), flush=True)
            summary["trials"].append(row)
            times = [r["cancel_s"] for r in summary["trials"] if "cancel_s" in r]
            if len(times) == 3:
                summary.update(median_s=statistics.median(times), worst_s=max(times))
            (dest / "cancel.json").write_text(
                json.dumps(summary, indent=2), encoding="utf8"
            )
    sys.exit(any("error" in r for r in summary["trials"]))
