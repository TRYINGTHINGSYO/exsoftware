# Review the Northstar update

Northstar is an inert demonstration ZIP. It contains short scripts, configuration, and a nested ZIP. The sample scripts contain declarations and imports. They do not contact the example service.

Download or select [version 1](northstar-v1.zip) and [version 2](northstar-v2.zip) in the browser’s **Compare Versions** workspace. The same comparison is available from the CLI.

```sh
exsoftware compare examples/northstar-v1.zip examples/northstar-v2.zip
```

## What the reports show

1. **The files differ.** The full-file SHA-256 values differ and version 2 is 23 bytes larger.
2. **Five archive paths have different records.** The settings file, nested ZIP, and its `check.py` member have different recorded bytes. The quickstart is listed only in version 1 and release notes are listed only in version 2. `app.py` appears on neither side of the path changes.
3. **The dependency has a source.** The new `socket` import is recorded under `plugins/healthcheck.zip › check.py`. The corresponding capability rule is a medium-confidence inference about the ability to create sockets. It establishes no connection or runtime behavior.
4. **The URL changed as text.** The same nested script now names `https://updates.example.test/v2/manifest.json`. The parser never fetched either URL.

Open the [comparison JSON](reports/northstar-update.comparison.json) or the full inspection for [version 1](reports/northstar-v1.inspection.json) and [version 2](reports/northstar-v2.inspection.json). Use the matching side’s inspection to resolve evidence and relationship IDs. The example inspection copies omit local worker diagnostics and retain the actual summary control states. Timestamps, worker timings and host-specific containment can vary.

## Regenerate the evidence

```sh
python examples/make_demo.py
python examples/export_demo.py
python -m pip install playwright
python -m playwright install chromium
python tests/browser_smoke.py --capture
```

The ZIP generator fixes entry order, timestamps and attributes. The capture script opens the real loopback UI and writes screenshots to `docs/screenshots`. It checks file selection and drag-and-drop, tree and graph filtering, keyboard navigation, exports, both themes, and five viewport sizes.
