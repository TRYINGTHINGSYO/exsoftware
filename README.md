# ExSoftware

**Inspect a file. See what changed between versions.**

ExSoftware is a local static analysis tool for inspecting files and comparing two versions side by side. Follow a changed member into a nested archive, trace a new import to its source, and see which parts of the file the parsers could cover. Use the browser workspace or export a report from the command line.

[![Source checks on preview](https://github.com/TRYINGTHINGSYO/exsoftware/actions/workflows/ci.yml/badge.svg?branch=preview&event=push)](https://github.com/TRYINGTHINGSYO/exsoftware/actions/workflows/ci.yml?query=branch%3Apreview)
[![License Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-2870b2)](LICENSE)
[![Python 3.11 and newer](https://img.shields.io/badge/python-3.11%2B-3776ab)](pyproject.toml)
[![Prerelease v0.6.0-preview.1](https://img.shields.io/badge/prerelease-v0.6.0--preview.1-6b52a3)](https://github.com/TRYINGTHINGSYO/exsoftware/releases/tag/v0.6.0-preview.1)

**[Download the source prerelease](https://github.com/TRYINGTHINGSYO/exsoftware/releases/tag/v0.6.0-preview.1)** · [Try the Northstar walkthrough](examples/WALKTHROUGH.md) · [Browse the workspace guide](docs/WORKSPACE.md) · [Open an example comparison report](examples/reports/northstar-update.comparison.json)

## See it in action

### Compare two versions

Northstar is a benign sample update with a nested ZIP. In **Compare Versions**, the dark workspace shows five changed archive paths. Follow the changed `check.py` to the recorded `socket` import and its capability inference.

![Dark comparison workspace with five changed Northstar archive paths and security status for both inputs](docs/screenshots/comparison.png)

### Inspect a single file

Open Northstar v2 in the light workspace to review its file identity, archive structure, reported observations, and analysis coverage. The [inspection report](examples/reports/northstar-v2.inspection.json) contains the structured evidence behind the workspace.

![Light inspection workspace showing the overview and evidence summary for Northstar v2](docs/screenshots/overview-light.png)

## Run from source

Download and extract the [source prerelease](https://github.com/TRYINGTHINGSYO/exsoftware/releases/tag/v0.6.0-preview.1), then open a terminal in the extracted directory. ExSoftware requires Python 3.11 or newer. Hosted checks cover Python 3.11 and 3.14 on Ubuntu 24.04 and Windows Server 2025.

**Windows PowerShell**

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\exsoftware.exe serve
```

**Linux or WSL**

Use a Python installation with virtual environment support. On Ubuntu, install the matching `python3-venv` package if needed.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/exsoftware serve
```

Open the loopback URL printed in your terminal. It contains a private session token. Keep the terminal running while using the workspace and press Ctrl+C to stop it.

1. In **Inspect File**, open [Northstar v2](examples/northstar-v2.zip) and review the overview.
2. In **Compare Versions**, select [Northstar v1](examples/northstar-v1.zip) and Northstar v2. Expand the nested ZIP to find `check.py`.
3. Check the **Dependencies** and **Security** views, or export the report as JSON or text.

The CLI supports the same workflows. Run these commands with the virtual environment active, or use the full path to its `exsoftware` command as above.

```sh
exsoftware analyze examples/northstar-v2.zip
exsoftware compare examples/northstar-v1.zip examples/northstar-v2.zip --json -o northstar-diff.json
exsoftware security-status
```

## What the reports can tell you

- **Evidence.** Inspect SHA-256 hashes, executable metadata, imports, selected strings, and changes in supported ZIP-family member paths. Evidence references trace observations back to recorded fields.
- **Inferred capabilities.** Rules interpret observations and show their basis. A socket import supports an inference about possible network use. Runtime behavior requires separate evidence.
- **Coverage.** Parsers inspect PE, ELF, Mach-O, ZIP-family archives, OLE documents, PDF, images, and scripts. Depth varies by format, input, and resource budgets. Authenticode reports the embedded image digest and CMS signature checks separately from certificate trust. Windows trust-chain validation, catalog signing, and revocation are outside the preview's coverage.

See the [report schema](docs/SCHEMA.md), [comparison format](docs/COMPARISON.md), and [API documentation](docs/API.md).

## How it fits alongside other tools

Use ExSoftware for local file inspection and evidence-linked review of two versions. These tools cover different parts of an investigation.

- **Ghidra** provides a reverse-engineering workspace for disassembly, decompilation, and program analysis. [Ghidra](https://github.com/NationalSecurityAgency/ghidra)
- **capa** applies a dedicated ruleset to identify executable capabilities. It also accepts supported dynamic reports. [capa](https://mandiant.github.io/capa/)
- **diffoscope** recursively compares files, archives, and directories, with detailed output for reproducible-build investigations. [diffoscope](https://diffoscope.org/)
- **VirusTotal** aggregates scanner results and other signals through an online service. Public submissions and their results are shared according to its service model. [VirusTotal documentation](https://docs.virustotal.com/docs/how-it-works)

## Security and containment

ExSoftware parses files without executing submitted programs. The browser service binds to loopback and uses a private session token. Parser reports distinguish enforced, degraded, unsupported, and failed controls. Static inspection cannot determine whether a file is safe to run. Use benign inputs while evaluating the preview and review exports for private paths or strings before sharing them.

Windows tests observed filesystem and child-process denial, while runtime network containment remains **degraded**. Independent UDP denial evidence is limited to tested paths inside one Windows guest. Windows traffic routed between machines remains unverified. On Linux under WSL2, network restriction and complete process-creation denial remain unverified. [Security model](docs/SECURITY_MODEL.md) · [Containment evidence](docs/RELEASE_READINESS.md) · [Report a vulnerability](SECURITY.md)

## Develop and contribute

[Development preview and validation](docs/DEVELOPMENT_PREVIEW.md) · [Architecture](docs/PIPELINE.md) · [Roadmap and first contributions](docs/ROADMAP.md) · [Contributing](CONTRIBUTING.md)

ExSoftware is licensed under [Apache-2.0](LICENSE). [Copyright notice](NOTICE) · [Contributors](CONTRIBUTORS.md) · [Third-party notices](docs/SOURCE_RIGHTS.md)
