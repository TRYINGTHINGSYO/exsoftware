# ExSoftware workspace

The browser interface runs on the local ExSoftware service. Use **Inspect File** for one file or **Compare Versions** for an original and update. Each workspace accepts files from the picker or by drag-and-drop.

## Screenshots

These Chromium captures show the real application after analyzing the benign Northstar fixtures. The graph and security states come from those reports.

- [Overview, dark](screenshots/overview.png) and [Overview, light](screenshots/overview-light.png)
- [Inspection summary](screenshots/inspection.png)
- [Dependency graph](screenshots/graph.png)
- [Security details](screenshots/security.png)
- [Version comparison, dark](screenshots/comparison.png) and [Version comparison, light](screenshots/comparison-light.png)

## Workflows

- **Inspection.** Review key evidence and coverage first. Open Composition to search and filter the archive tree. Select a file, finding, or graph node to open its details. Use the hash copy buttons alongside SHA-256 values.
- **Comparison.** Navigate the change tree and inspect the before and after records side by side. One-sided listings describe the recorded archive evidence. Unlisted paths may reflect either matching records or unavailable evidence. Matching full-file SHA-256 values establish unchanged file bytes when neither version was truncated.
- **Graph.** Select nodes or edges to see provenance. Search by name or relationship, filter the graph, or zoom in. The interactive map displays the first 80 matching relationships and reports the total. The other views expose graph records. The JSON export retains the full report.
- **Privacy.** The UI uses local assets and the existing authenticated loopback API. Inspection and comparison history stay in the tab’s memory. The theme preference is the only UI preference saved across reloads on the same browser origin. Review report exports for private strings or paths before sharing.
- **Security.** The Security tab shows the controls reported for a particular analysis. Windows runtime network restriction remains degraded. The UDP lab verified tested paths within one Windows guest. Routed containment between Windows machines and Linux network restriction and complete process-creation denial remain unverified. [Security model](SECURITY_MODEL.md).

## Reproduce the browser checks

```sh
python -m pip install -e ".[dev]" playwright
python -m playwright install chromium
python tests/browser_smoke.py --capture
```

The browser run includes layouts at 1920×1080, 2560×1440, 3840×2160, 768×1024, and 390×844. Pass `--axe-script` with a local axe-core browser script to run automated WCAG A/AA checks. Use `--server-python` with the extracted bundle’s `runtime/python.exe` to exercise the same browser workflow against the portable build. NVDA 2026.3.2 with Chromium in an offline Windows Sandbox announced the overview heading during manual browse-mode navigation. The same guest passed scripted checks for navigation and file-select announcements, report tabs, both search fields, keyboard activation of a comparison row, and visibility of the degraded network state in the accessibility tree. This is a focused check of one screen reader and browser combination.

## Local validation

- Windows 11 with Python 3.14.4 ran 363 tests successfully, with 18 skipped and zero failures in 205.50 seconds.
- Ubuntu 24.04 under WSL2 with Python 3.12.3 ran 369 tests successfully, with 12 skipped and zero failures in 44.95 seconds.
- Chromium exercised the shipped portable UI. The eight automated axe-core checks passed across dark and light views. The browser also tested file selection and drag-and-drop, keyboard navigation, graph zoom and filters, comparison evidence, exports, local history, and rejection without the launch token.
- Two same-host Windows builds produced byte-identical unsigned ZIPs. SHA-256: `065e78968d1a2d14aae43d99f544957c3e868a4b773d8ad252407b6ad41cada7`. The exact bundle passed host smoke testing with filesystem and child-process denial and degraded network status.
- The portable build is a local QA artifact. [See the preview validation record](DEVELOPMENT_PREVIEW.md) for the guest result and the exact scope of containment verification.
