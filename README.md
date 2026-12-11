# ExSoftware

**See what changed inside a software update.**

ExSoftware inspects files and compares versions on your machine without executing submitted software. Follow a changed file into a nested archive, trace an import back to its source, and see where a report has gaps or limits.

[Walk through the Northstar demo](examples/WALKTHROUGH.md) · [View the comparison report](examples/reports/northstar-update.comparison.json) · [Read the security model](docs/SECURITY_MODEL.md)

![ExSoftware lists five changed archive paths and shows degraded network containment for both Northstar versions](docs/screenshots/comparison.png)

The screenshot shows the application comparing the benign Northstar files. The [workspace gallery](docs/WORKSPACE.md) includes the inspection summary, the dependency graph, security details, and both themes.

## Run from source

This is the **0.6.0 source development preview**. Local testing covered Windows 11 and Ubuntu 24.04 under WSL2. Use Python 3.11 or newer. This source preview is available from the repository.

From the repository root on Windows PowerShell:

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\exsoftware.exe serve
```

On Ubuntu or WSL, use a Linux Python with venv support:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/exsoftware serve
```

Open the private loopback URL printed in the terminal. Keep it private because it contains the session token. Choose **Compare Versions** in the sidebar, then select [Northstar v1](examples/northstar-v1.zip) and [Northstar v2](examples/northstar-v2.zip). Expand `plugins/healthcheck.zip › check.py` to see its before and after hashes. Under **Dependencies**, trace the new `socket` import to that script. Keep the terminal running while using the browser and press Ctrl+C to stop the server.

The CLI provides the same workflow. Use the `exsoftware` command from your virtual environment.

```sh
exsoftware analyze examples/northstar-v2.zip
exsoftware compare examples/northstar-v1.zip examples/northstar-v2.zip --json -o northstar-diff.json
exsoftware security-status
```

## What the reports cover

- **Confirmed observations.** Review full-file SHA-256 values, executable metadata, and differences in supported ZIP-family archive paths. Follow recorded imports, signatures, and strings to their evidence.
- **Inferences.** Capability rules explain what the observed evidence suggests. An import alone cannot establish execution or network activity.
- **Coverage.** Parsers cover PE, ELF, Mach-O, ZIP-family archives, OLE, PDF, images, and scripts. Coverage varies by format and analysis limits. Authenticode observations cover the embedded digest and CMS signature. Windows trust-chain and revocation validation are outside the preview scope.

Save JSON for automation or text for handoff. Reports can contain sensitive strings and paths. Review exports before sharing them.

## Containment and trust

Static inspection cannot determine whether a file is safe to run. The service binds to loopback and requires a private session token. Worker reports distinguish enforced, degraded, unsupported, and failed controls.

The redesigned portable application passed inspection, comparison, and live filesystem and child-process denial tests on the Windows host and in an offline Windows Sandbox. Windows runtime network reporting remained **degraded**. Independent UDP denial evidence covers the tested paths within one Windows guest. Routed peer traffic between separate machines remains **unverified**. Linux under WSL2 still lacks verified network restriction and complete process-creation denial. Use benign inputs while evaluating the preview. [Containment evidence and scope](docs/RELEASE_READINESS.md).

## Develop and verify

- [Development preview and test results](docs/DEVELOPMENT_PREVIEW.md), [workspace guide](docs/WORKSPACE.md), [packaging verification](docs/RELEASE.md), and [benchmarks](docs/BENCHMARKS.md).
- [Contributing](CONTRIBUTING.md), [contributors](CONTRIBUTORS.md), and [security reporting](SECURITY.md).
- [HTTP API](docs/API.md), [comparison format](docs/COMPARISON.md), [architecture](docs/PIPELINE.md), and [related tools](docs/TOOLS.md).

Apache-2.0. [Project license](LICENSE) · [Copyright notice](NOTICE) · [Third-party notices](docs/SOURCE_RIGHTS.md).
