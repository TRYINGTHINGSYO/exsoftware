"""Exercise the real loopback UI and capture the Northstar workspaces with Playwright."""
import argparse
import base64
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def drop_file(page, target, file):
    payload = [file.name, base64.b64encode(file.read_bytes()).decode("ascii")]
    transfer = page.evaluate_handle(
        """([name, base64]) => {
            const transfer = new DataTransfer();
            const bytes = Uint8Array.from(atob(base64), char => char.charCodeAt(0));
            transfer.items.add(new File([bytes], name));
            return transfer;
        }""",
        payload,
    )
    try:
        target.dispatch_event("drop", {"dataTransfer": transfer})
    finally:
        transfer.dispose()


def screenshot(page, directory, name):
    if directory is not None:
        page.evaluate("window.scrollTo(0, 0)")
        page.evaluate("document.activeElement.blur()")
        page.screenshot(path=directory / f"{name}.png", animations="disabled")


def axe_check(page, script, label):
    if script is None:
        return
    if not page.evaluate("Boolean(window.axe)"):
        page.evaluate(script)
    results = page.evaluate(
        """() => axe.run({ runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21aa'] } })"""
    )
    assert not results["violations"], (
        label,
        [(issue["id"], [(node["target"], node["failureSummary"]) for node in issue["nodes"]])
         for issue in results["violations"]],
    )
    print(f"Accessibility checks passed: {label}")


def test_layouts(page):
    for width, height in ((1920, 1080), (2560, 1440), (3840, 2160), (768, 1024), (390, 844)):
        page.set_viewport_size({"width": width, "height": height})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (width, height)


def exercise(page, origin, captures, axe):
    html = page.locator("html")
    expect(html).to_have_attribute("data-theme", "dark")
    expect(page.get_by_role("heading", name="Inspect software locally")).to_be_visible()
    page.keyboard.press("Tab")
    expect(page.get_by_role("link", name="Skip to workspace")).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.locator("#workspace")).to_be_focused()
    assert not page.evaluate("location.hash"), "Skip link must preserve the private launch session"
    screenshot(page, captures, "overview")
    axe_check(page, axe, "dark overview")
    test_layouts(page)
    page.locator("#menu").click()
    expect(page.locator("#menu")).to_have_attribute("aria-expanded", "true")
    page.keyboard.press("Escape")
    expect(page.locator("#menu")).to_be_focused()
    expect(page.locator("#menu")).to_have_attribute("aria-expanded", "false")
    page.set_viewport_size({"width": 1440, "height": 960})

    button = page.get_by_role("button", name="Choose a file to inspect")
    button.focus()
    with page.expect_file_chooser() as chooser:
        page.keyboard.press("Enter")
    chooser.value.set_files(EXAMPLES / "northstar-v2.zip")
    expect(page.locator("#progress-panel")).to_be_visible()
    expect(page.get_by_role("heading", name="Executive summary")).to_be_visible(timeout=90_000)
    expect(page.get_by_role("heading", name="northstar-v2.zip", exact=True, level=1)).to_be_visible()
    expect(page.locator("#report")).to_be_focused()
    screenshot(page, captures, "inspection")
    axe_check(page, axe, "dark inspection")

    hash_display = page.locator("#context-panel code").inner_text()
    page.get_by_role("button", name="Copy SHA-256", exact=True).click()
    assert page.evaluate("navigator.clipboard.readText()") == hash_display
    with page.expect_download() as saved:
        page.locator("#download-json").click()
    report = json.loads(saved.value.path().read_bytes())
    assert report["hashes"]["sha256"] == hash_display
    assert report["limits"]["executed"] is False
    assert report["limits"]["isolation"]["capabilities"]["network_restriction"] in {
        "degraded", "enforced", "failed", "unsupported"
    }
    with page.expect_download() as saved:
        page.locator("#plain").click()
    assert saved.value.suggested_filename == "inspection.txt"

    page.get_by_role("tab", name="Overview").focus()
    page.keyboard.press("ArrowRight")
    expect(page.get_by_role("tab", name="Composition")).to_be_focused()
    expect(page.get_by_role("heading", name="File explorer")).to_be_visible()
    page.locator("#component-filter").fill("check.py")
    page.locator("#component-type").select_option("python")
    page.locator("#component-tree").get_by_role("button", name="check.py").click()
    expect(page.locator("#context-panel").get_by_role("heading", name="check.py")).to_be_visible()
    page.locator("#component-filter").fill("no-such-file")
    expect(page.get_by_text("No matching components.")).to_be_visible()

    page.get_by_role("tab", name="Graph").click()
    socket_node = page.locator("#graph-map").get_by_role("button", name="socket", exact=True)
    expect(socket_node).to_be_visible()
    socket_node.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#context-panel").get_by_role("heading", name="socket")).to_be_visible()
    screenshot(page, captures, "graph")
    axe_check(page, axe, "dark graph")
    page.locator("#graph-search").fill("socket")
    expect(page.locator("#graph-count")).to_have_text("1 of 1 relationships")
    page.locator("#graph-zoom").select_option("150")
    expect(page.locator("#graph-map")).to_have_attribute("data-zoom", "150")
    page.locator("#graph-filter").select_option("contains")
    expect(page.get_by_text("No matching relationships.", exact=False)).to_be_visible()
    page.get_by_role("button", name="Artifacts", exact=True).click()
    expect(page.locator(".graph-table")).to_be_visible()

    page.get_by_role("tab", name="Security").click()
    expect(page.get_by_role("heading", name="Parser security controls")).to_be_visible()
    for control, name in (("network restriction", "network_restriction"), ("process creation", "process_creation")):
        row = page.locator("#panel-security .control-list > div").filter(has_text=control)
        assert row.locator(".badge").inner_text() == report["limits"]["isolation"]["capabilities"][name]
    screenshot(page, captures, "security")
    axe_check(page, axe, "dark security")

    page.get_by_role("tab", name="Findings").click()
    page.locator("#search").fill("socket")
    page.locator("#panel-findings .finding:visible").first.press("Enter")
    expect(page.locator("#panel-evidence")).to_be_focused()
    expect(page.locator("#context-panel")).to_contain_text("Selected finding")
    page.get_by_role("tab", name="Technical details").click()
    expect(page.locator(".analyzer").first).to_be_visible()

    page.get_by_role("button", name="Compare Versions", exact=True).click()
    for version, side in enumerate(("before", "after"), start=1):
        drop_file(page, page.locator(f'.slot[data-slot="{side}"]'), EXAMPLES / f"northstar-v{version}.zip")
        expect(page.locator(f'.slot[data-slot="{side}"] .slot-name')).to_have_text(f"northstar-v{version}.zip")
    page.locator("#compare-button").click()
    expect(page.locator("#export-diff")).to_be_visible(timeout=100_000)
    expect(page.locator(".comparison-summary")).to_contain_text("Different full-file SHA-256")
    expect(page.locator(".comparison-summary")).to_contain_text("socket")
    expect(page.locator(".archive-entry")).to_have_count(5)
    expect(page.locator("#archive-selection h3")).to_contain_text("check.py")
    screenshot(page, captures, "comparison")
    axe_check(page, axe, "dark comparison")
    page.locator("#archive-filter").fill("check.py")
    expect(page.locator(".archive-entry")).to_have_count(1)
    expect(page.locator("#archive-selection h3")).to_contain_text("plugins/healthcheck.zip")
    page.locator("#archive-state").select_option("before_only")
    expect(page.get_by_text("No matching paths.")).to_be_visible()
    page.locator("#archive-filter").fill("")
    expect(page.locator(".archive-entry")).to_have_count(1)
    page.locator("#archive-state").select_option("")
    raw = page.locator("[data-group]", has=page.locator("summary", has_text="strings / strings"))
    expect(raw).to_have_count(1)
    expect(raw.locator(".evidence-row")).to_have_count(0)
    raw.locator("summary").first.click()
    expect(raw.locator(".evidence-row").first).to_be_visible()
    with page.expect_download() as saved:
        page.locator("#export-diff").click()
    exported = json.loads(saved.value.path().read_bytes())
    assert exported["archive_changes"] and exported["summary"]["identity"] == "different_sha256"
    with page.expect_download() as saved:
        page.locator("#export-text").click()
    assert saved.value.suggested_filename == "comparison.txt"

    page.locator("#theme").click()
    expect(html).to_have_attribute("data-theme", "light")
    screenshot(page, captures, "comparison-light")
    axe_check(page, axe, "light comparison")
    test_layouts(page)
    page.set_viewport_size({"width": 1440, "height": 960})
    page.get_by_role("button", name="Analysis History").click()
    expect(page.locator(".history-row")).to_have_count(2)
    page.locator(".history-row").last.get_by_role("button", name="Open").click()
    expect(page.get_by_role("heading", name="Executive summary")).to_be_visible()
    axe_check(page, axe, "light inspection")
    page.get_by_role("button", name="Overview", exact=True).click()
    screenshot(page, captures, "overview-light")
    axe_check(page, axe, "light overview")
    drop_file(page, page.locator("#dropzone"), EXAMPLES / "before.py")
    expect(page.get_by_role("heading", name="before.py", exact=True, level=1)).to_be_visible(timeout=90_000)
    page.get_by_role("button", name="Settings").click()
    page.get_by_role("button", name="Clear history").click()
    page.get_by_role("button", name="Analysis History").click()
    expect(page.get_by_text("No recent analyses")).to_be_visible()
    page.get_by_role("button", name="Documentation").click()
    expect(page.get_by_text("Understand containment and coverage")).to_be_visible()

    rejected = page.context.new_page()
    rejected.goto(origin)
    rejected.locator("#file-input").set_input_files(EXAMPLES / "before.py")
    expect(rejected.get_by_role("alert")).to_contain_text("Open the private launch link again.")
    rejected.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", action="store_true", help="Write live screenshots to docs/screenshots")
    parser.add_argument("--capture-dir", type=Path, help="Write live screenshots to this directory")
    parser.add_argument("--axe-script", type=Path, help="Optional local axe-core browser script")
    parser.add_argument("--server-python", type=Path, help="Use the extracted portable runtime for the local server")
    options = parser.parse_args()
    captures = options.capture_dir or (ROOT / "docs" / "screenshots" if options.capture else None)
    if captures is not None:
        captures.mkdir(parents=True, exist_ok=True)
    axe = options.axe_script.read_text(encoding="utf-8") if options.axe_script else None

    server_python = str(options.server_python.resolve()) if options.server_python else sys.executable
    server = subprocess.Popen(
        [server_python, "-I", "-m", "exsoftware", "serve", "--no-open", "--port", "0"],
        stdout=subprocess.PIPE, text=True, cwd=ROOT,
    )
    try:
        line = server.stdout.readline().strip()
        url = line.rsplit(" ", 1)[-1]
        uri = urlsplit(url)
        assert uri.hostname == "127.0.0.1" and uri.fragment, "Server did not provide its private launch URL"
        origin = f"{uri.scheme}://{uri.netloc}/"
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            context = browser.new_context(
                viewport={"width": 1440, "height": 960}, color_scheme="dark",
                permissions=["clipboard-read", "clipboard-write"],
            )
            page = context.new_page()
            errors = []
            external = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            context.on("request", lambda request: external.append(request.url)
                       if request.url.startswith(("http:", "https:")) and not request.url.startswith(origin) else None)
            page.goto(url)
            exercise(page, origin, captures, axe)
            assert not errors, errors
            assert not external, external
            browser.close()
            print("Browser smoke passed")
    finally:
        server.terminate()
        server.wait(timeout=15)


if __name__ == "__main__":
    main()
