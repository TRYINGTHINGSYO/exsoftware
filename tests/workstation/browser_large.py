"""Time real Function Lab file selections. Requires Playwright, Edge or Chromium and psutil.

Run with the source checkout on PYTHONPATH. Each trial starts a new local
server, evidence store and browser. Reading the SHA warms the OS file cache.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

import psutil
from playwright.sync_api import sync_playwright


def monitor(stop, stats):
    parent = psutil.Process()
    while True:
        start = time.perf_counter()
        rss = 0
        children = parent.children(recursive=True)
        for proc in [parent] + children:
            try:
                rss += proc.memory_info().rss
            except psutil.NoSuchProcess:
                continue
            except psutil.AccessDenied:
                stats["denied"] += 1
        stats["peak_bytes"] = max(stats["peak_bytes"], rss)
        stats["max_children"] = max(stats["max_children"], len(children))
        stats["samples"] += 1
        if stop.wait(max(0, 0.020 - (time.perf_counter() - start))):
            return


def measure(page, path, row):
    with page.expect_file_chooser() as picker:
        page.click("#lab-open")
    stop = threading.Event()
    rss = dict(peak_bytes=0, samples=0, max_children=0, denied=0)
    row["rss"] = rss
    sampler = threading.Thread(target=monitor, args=(stop, rss), daemon=True)
    sampler.start()
    try:
        with page.expect_response(
            lambda r: "/api/workstation/analyze?" in r.url
        ) as response:
            started = time.perf_counter()
            picker.value.set_files(path)
        reply = response.value
        row["http"] = reply.status
        page.wait_for_function("""() => !document.querySelector('#lab-body').inert &&
          (document.querySelector('#lab-banner').textContent ||
           document.querySelector('#lab-list button:enabled')?.getClientRects().length ||
           document.querySelector('#lab-list .lab-empty'))""")
        page.evaluate(
            "() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))"
        )
        row["elapsed_s"] = round(time.perf_counter() - started, 5)
        banner = page.inner_text("#lab-banner")
        if banner or not reply.ok:
            row["error"] = banner or f"HTTP {reply.status}"
            return
        rows = page.locator("#lab-list button:visible").count()
        if not rows:
            row["error"] = "No visible candidate"
            return
        row.update(
            page_s=row["elapsed_s"], rows=rows, summary=page.inner_text("#lab-summary")
        )
        result = reply.json()
        if result["sha256"] != row["sha256"]:
            raise ValueError("Analysis SHA-256 mismatch")
        row.update(
            cached=result["cached"], worker=result["isolation"], gaps=result["gaps"]
        )
        truth = path.with_name(path.name.removesuffix(".exe.bin") + ".truth.json")
        if truth.is_file():
            gold = set(json.loads(truth.read_text(encoding="utf8")))
            found = {int(f["start"], 16) for f in result["functions"]}
            row.update(tp=len(gold & found), fp=len(found - gold), fn=len(gold - found))
        if row["cached"] != (row["mode"] == "warm"):
            raise ValueError("Unexpected cache state")
    finally:
        stop.set()
        sampler.join()


def trial(pw, path, dest, n, sha):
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
                page.set_default_timeout(90000)
                errors = []
                page.on("pageerror", lambda e: errors.append(str(e)))
                for mode in ("cold", "warm"):
                    row = dict(
                        file=path.name,
                        bytes=path.stat().st_size,
                        sha256=sha,
                        trial=n,
                        mode=mode,
                        browser=browser.version,
                    )
                    try:
                        page.goto(url)
                        page.click('[data-page="lab"]')
                        page.check("#lab-save")
                        measure(page, path, row)
                        if errors:
                            row["error"] = str(errors)[:400]
                        if n == 1:
                            page.screenshot(
                                path=dest / f"{path.name}-{mode}.png",
                                animations="disabled",
                            )
                    except Exception as exc:
                        row["error"] = str(exc).replace(url, "[loopback]")[:400]
                    with (dest / "trials.jsonl").open("a", encoding="utf8") as out:
                        print(json.dumps(row), file=out)
                    print(
                        path.name,
                        n,
                        mode,
                        row.get("elapsed_s"),
                        row.get("error", "ok"),
                        flush=True,
                    )
                    if "error" in row:
                        break
            finally:
                browser.close()
        finally:
            server.terminate()
            server.wait(timeout=15)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dest", type=Path)
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--trials", type=int)
    args = parser.parse_args()
    args.dest.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        for path in args.files:
            with path.open("rb") as inp:
                sha = hashlib.file_digest(inp, "sha256").hexdigest()
            count = args.trials or (3 if path.stat().st_size >= 90 * 2**20 else 5)
            for n in range(1, count + 1):
                trial(pw, path.resolve(), args.dest.resolve(), n, sha)
