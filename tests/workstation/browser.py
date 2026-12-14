"""Headless workflow for the pricing corpus. Requires Playwright and Edge or Chromium."""

from pathlib import Path
import subprocess
import sys
import time
import os
import json
from playwright.sync_api import sync_playwright, expect

folder = Path(sys.argv[1]).resolve()
os.environ["EXSOFTWARE_REVIEW_DIR"] = str(folder / "browser-evidence")
server = subprocess.Popen(
    [sys.executable, "-m", "exsoftware", "serve", "--no-open", "--port", "0"],
    stdout=subprocess.PIPE,
    text=True,
)
try:
    url = server.stdout.readline().strip().split()[-1]
    assert url.startswith("http://127.0.0.1:") and "#" in url
    with sync_playwright() as pw:
        options = (
            {}
            if Path(pw.chromium.executable_path).is_file()
            else dict(channel="msedge")
        )
        browser = pw.chromium.launch(**options)
        page = browser.new_page(
            viewport=dict(width=1680, height=1080), color_scheme="dark"
        )
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on(
            "request",
            lambda r: errors.append("Unexpected network request")
            if not r.url.startswith(url.split("#")[0])
            else None,
        )
        page.goto(url)
        loc = page.locator

        def click(s):
            loc(s).click(timeout=5000)

        def capture(name):
            page.evaluate("window.scrollTo(0,0); document.activeElement.blur()")
            page.screenshot(path=folder / (name + ".png"), animations="disabled")

        def select(selector, paths):
            with page.expect_file_chooser() as chooser:
                click(selector)
            chooser.value.set_files(paths)
            expect(loc("#lab-body")).to_have_js_property("inert", False, timeout=90000)
            print(loc("#lab-banner").inner_text(), errors, flush=True)
            assert not loc("#lab-banner").inner_text()

        def files(v):
            exe = folder / f"checkout-x86_64-v{v}.exe"
            return [exe, Path(str(exe) + ".ghidra.json")]

        click('[data-page="lab"]')
        click("#lab-save")
        begin = time.perf_counter()
        select("#lab-open", files(1))
        expect(loc("#lab-focus h2")).to_have_text("checkout")
        assert "discount" in loc("#lab-content pre").inner_text()
        capture("01-function")
        click('[data-view="Calls"]')
        capture("02-call-graph")
        loc("#lab-content g[role=button]").filter(has_text="discount").first.click()
        expect(loc("#lab-focus h2")).to_have_text("discount")
        click('[data-view="Code"]')
        click('[data-ins="1"]')
        ident = loc("#lab-reference details p").first.text_content()
        click('[data-view="Hex"]')
        assert loc("#lab-content .lab-instruction").count() > 0
        click('[data-view="Control flow"]')
        assert loc(".lab-block").count() > 0
        loc("#lab-search").fill("discount")
        assert loc("#lab-list button").count() == 1
        loc("#lab-search").fill("")
        select("#lab-compare", files(2))
        expect(loc("#lab-focus")).to_contain_text("Changed")
        assert loc("#lab-content pre").count() == 2 and loc(".lab-new").count()
        capture("03-comparison")
        elapsed = time.perf_counter() - begin
        click("#lab-swap")
        click("#lab-close")
        page.reload()
        click('[data-page="lab"]')
        click("#lab-history")
        expect(loc("#lab-saved")).to_be_visible()
        loc("#lab-saved").select_option(index=3)
        expect(loc("#lab-content pre")).to_be_visible()
        loc("#lab-list button").filter(has_text="discount").click()
        click('[data-ins="1"]')
        assert ident == loc("#lab-reference details p").first.text_content()
        if (folder / "citation.json").is_file():
            select("#lab-import", [folder / "citation.json"])
            expect(loc("#lab-reference")).to_contain_text("Haxy")
            capture("04-citation")
        for width in [1440, 1024, 390]:
            page.set_viewport_size(dict(width=width, height=950))
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), (
                width
            )
        page.set_viewport_size(dict(width=1440, height=950))
        click('[data-page="inspect"]')
        expect(loc("#dropzone")).to_be_visible()
        click('[data-page="compare"]')
        expect(loc("#versions")).to_be_visible()
        assert not errors, errors
        (folder / "workflow.json").write_text(
            json.dumps(
                {
                    "seconds_including_screenshots": elapsed,
                    "passed": True,
                    "browser": browser.version,
                }
            )
        )
        browser.close()
        print("Workflow passed", elapsed)
finally:
    server.terminate()
    server.wait(timeout=15)
