"""Browser checks for saved results. Arguments: new output folder and optional Google fixture."""

from hashlib import sha256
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

from browser_large import monitor
from browser_cancel import live_worker, workspaces

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_comparison_evidence import sample  # noqa: E402


def choose(page, path):
    with page.expect_file_chooser() as chooser:
        page.click("#lab-results")
    chooser.value.set_files(path)


def load(page, path):
    with page.expect_response(
        lambda r: "/api/workstation/comparison?" in r.url
    ) as reply:
        choose(page, path)
    page.wait_for_function("() => !document.querySelector('#lab-evidence').inert")
    assert reply.value.ok, page.inner_text("#lab-banner")[:200]
    page.wait_for_function(
        "() => document.querySelector('#lab-evidence').offsetHeight > 0"
    )
    page.evaluate(
        "() => new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(done)))"
    )
    return reply.value


def cancel(page, server, path, out):
    initial = workspaces()
    choose(page, path)
    page.wait_for_selector("#lab-cancel:visible")
    deadline = time.perf_counter() + 12
    while not (child := live_worker(server)):
        assert time.perf_counter() < deadline, "Worker observation timed out"
        assert page.is_visible("#lab-cancel"), "No worker seen"
        page.wait_for_timeout(5)
    try:
        args = child.cmdline()
        assert "exsoftware.isolate.worker" in args
        active = {Path(args[args.index("--workdir") + 1])}
    except psutil.AccessDenied:
        active = workspaces() - initial
    assert len(active) == 1 and all(p.is_dir() for p in active)
    assert child.is_running()
    start = time.perf_counter()
    page.click("#lab-cancel")
    page.wait_for_function("() => !document.querySelector('#lab-evidence').inert")
    assert "Cancelled" in page.inner_text("#lab-banner"), page.inner_text("#lab-banner")
    assert not child.is_running() and not server.children(recursive=True)
    assert not any(p.exists() for p in active)
    state = page.evaluate("""async () => {
      const headers=auth();
      const r=await fetch('/api/workstation/resources',{headers});
      const probe=await fetch('/api/workstation/analyze',{method:'POST',headers});
      return [await r.json(),probe.status]
    }""")
    assert state[0]["stage"] is None and state[0]["children"] == 0 and state[1] == 415
    elapsed = time.perf_counter() - start
    assert page.inner_text("#lab-source") == "Diaphora report"
    if not (out / "cancel.png").exists():
        page.screenshot(path=out / "cancel.png")
    return round(elapsed, 5)


def exercise(page, out, root, server, provider):
    dia = root / "example.diaphora"
    dia.write_bytes(sample("Diaphora"))
    big = root / "large.BinDiff"
    big.write_bytes(sample(count=15000))
    named = root / "example.BinDiff"
    named.write_bytes(sample(count=140))
    if provider:
        assert (
            sha256(provider.read_bytes()).hexdigest()
            == "3a45be5ee7fa8ee9c01d941c01d2b64bf3ed7e97a419438028ae4ec17a016317"
        )
        data = load(page, provider).json()
        assert len(data["rows"]) == 99 and not data["truncated"]
        assert page.locator("#lab-matches button").count() == 64
        page.click("#lab-forward")
        assert page.locator("#lab-matches button").count() == 35
        page.click("#lab-back")
    # Exercise the report drop target separately from the file chooser.
    with page.expect_response(
        lambda r: "/api/workstation/comparison?" in r.url
    ) as response:
        page.locator("#lab-results").evaluate(
            """(el, contents) => {
            const transfer = new DataTransfer();
            transfer.items.add(new File([Uint8Array.from(contents)], "example.BinDiff"));
            el.dispatchEvent(new DragEvent("drop", {dataTransfer:transfer, bubbles:true, cancelable:true}));
        }""",
            list(named.read_bytes()),
        )
    assert response.value.ok
    page.wait_for_function("() => !document.querySelector('#lab-evidence').inert")
    page.fill("#lab-find", "mesh_v2_138")
    assert page.locator("#lab-matches button").count() == 1
    assert "mesh_138" in page.inner_text("#lab-pair") and "91%" in page.inner_text(
        "#lab-pair"
    )
    page.fill("#lab-find", "does not exist")
    assert page.inner_text("#lab-range-ev") == "0 results"
    page.fill("#lab-find", "")
    page.screenshot(path=out / "named.png")
    page.click("#theme")
    page.screenshot(path=out / "light.png")
    page.click("#theme")
    load(page, dia)
    page.select_option("#lab-filter", "Ambiguous")
    assert "No unique match" in page.inner_text("#lab-pair")
    page.select_option("#lab-filter", "Unmatched")
    assert page.locator("#lab-matches button").count() == 2
    assert "No counterpart" in page.inner_text("#lab-pair")
    page.select_option("#lab-filter", "")
    page.fill("#lab-find", "140002080")
    assert page.locator("#lab-pair h3 b").count() == 0
    assert "<b>camera</b>" in page.inner_text("#lab-pair")
    page.fill("#lab-find", "")
    page.locator("#lab-matches button").nth(2).click()
    page.screenshot(path=out / "diaphora.png")
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
    page.set_viewport_size({"width": 1500, "height": 940})
    bad = root / "bad.db"
    bad.write_bytes(b"bad report")
    with page.expect_response(
        lambda r: "/api/workstation/comparison?" in r.url
    ) as reply:
        choose(page, bad)
    assert reply.value.status == 422
    page.wait_for_function(
        "() => document.querySelector('#lab-banner').textContent.includes('retained')"
    )
    cancel_times = []
    for _ in range(3):
        cancel_times.append(cancel(page, server, big, out))
        print("Cancellation", cancel_times[-1], flush=True)
    assert load(page, big).json()["truncated"]
    assert "Partial import" in page.inner_text("#lab-warning")
    page.click("#lab-return")
    assert page.is_visible("#lab-start") and not page.inner_text("#lab-pair")
    return cancel_times


def main(pw, out, provider):
    errors = []
    measurements = []
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        server = subprocess.Popen(
            [sys.executable, "-m", "exsoftware", "serve", "--no-open", "--port", "0"],
            env=dict(os.environ, EXSOFTWARE_REVIEW_DIR=str(root / "db")),
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            url = server.stdout.readline().strip().split()[-1]
            assert url.startswith("http://127.0.0.1:") and "#" in url
            browser = pw.chromium.launch()
            page = browser.new_page(
                viewport={"width": 1500, "height": 940}, color_scheme="dark"
            )
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.set_default_timeout(12000)
            page.goto(url)
            page.click('[data-page="lab"]')
            cancels = exercise(page, out, root, psutil.Process(server.pid), provider)
            for path in ([provider] if provider else []) + [
                root / "example.diaphora",
                root / "large.BinDiff",
            ]:
                sha = sha256(path.read_bytes()).hexdigest()
                for trial in (1, 2, 3):
                    rss = dict(peak_bytes=0, samples=0, max_children=0, denied=0)
                    stop = threading.Event()
                    sampler = threading.Thread(target=monitor, args=(stop, rss))
                    sampler.start()
                    try:
                        start = time.perf_counter()
                        reply = load(page, path)
                        elapsed = round(time.perf_counter() - start, 5)
                        data = reply.json()
                        assert data["sha256"] == sha and not rss["denied"]
                        assert page.locator("#lab-matches button").count() == min(
                            len(data["rows"]), 64
                        )
                        page.click("#lab-return")
                    finally:
                        stop.set()
                        sampler.join()
                    measurements.append(
                        dict(
                            file=path.name,
                            sha256=sha,
                            trial=trial,
                            rows=len(data["rows"]),
                            partial=data["truncated"],
                            seconds=elapsed,
                            rss=rss,
                            isolation=data["isolation"],
                        )
                    )
                    print(path.name, trial, elapsed, flush=True)
            assert not errors
            assert not list((root / "db").glob("*.sqlite3"))
            browser.close()
        finally:
            server.terminate()
            server.wait(timeout=15)
    (out / "results.json").write_text(
        json.dumps(dict(cancellations=cancels, trials=measurements), indent=2) + "\n",
        encoding="utf8",
    )


if __name__ == "__main__":
    dest = Path(sys.argv[1])
    dest.mkdir(parents=True, exist_ok=False)
    with sync_playwright() as playwright:
        main(playwright, dest, Path(sys.argv[2]) if len(sys.argv) > 2 else None)
