# ExSoftware

**Experimental development branch** · [Function Lab setup and limits](docs/FUNCTION_LAB.md)
adds opt-in PE and ELF function review, Capstone decoding, Ghidra pseudocode
imports, evidence navigation, saved reviews and function comparison.
The published Windows beta linked below predates Function Lab.

**Inspect a file. See what changed between versions.**

ExSoftware is a local static analysis tool for inspecting files and comparing two versions side by side. Follow a changed member into a nested archive, trace a new import to its source, and see which parts of the file the parsers could cover. Use the browser workspace or export a report from the command line.

[![License Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-2870b2)](LICENSE)
[![Python 3.11 and newer](https://img.shields.io/badge/python-3.11%2B-3776ab)](pyproject.toml)

**[Install ExSoftware on Windows](docs/INSTALL.md)** · [Try the Northstar walkthrough](examples/WALKTHROUGH.md) · [Browse the workspace guide](docs/WORKSPACE.md)

## Windows x64 · v0.6.0 beta

**[Download the portable ZIP](https://github.com/TRYINGTHINGSYO/exsoftware/releases/download/v0.6.0/ExSoftware-win-x64.zip)** · [SHA-256 file](https://github.com/TRYINGTHINGSYO/exsoftware/releases/download/v0.6.0/ExSoftware-win-x64.zip.sha256) · [Release notes](https://github.com/TRYINGTHINGSYO/exsoftware/releases/tag/v0.6.0)

**Unsigned beta.** The build has no independent attestation. The runtime reported **degraded network verification**. This ZIP passed both standard-user smoke tests. Its cross-guest verification stopped before the matrix. The earlier 16 passes apply only to `8470917`. Use an independently isolated environment if network separation is required. [Verification scope](docs/SECURITY_LIMITATIONS.md)

1. In the download folder, run `(Get-FileHash .\ExSoftware-win-x64.zip -Algorithm SHA256).Hash` in PowerShell. Stop if it differs from the SHA-256 below.
2. Install the [Microsoft Visual C++ v14 x64 Redistributable](https://aka.ms/vc14/vc_redist.x64.exe) **14.51.36247.0 or newer**. Python is included.
3. Extract the entire ZIP into a new writable folder. Run `ExSoftware.cmd` as a standard user and open the private local link it prints. Keep the terminal open while working. Close it to stop the service.

```text
4b915c4db39e9f41afac17d47b95f9d27ec6b12a41cbf476a89da3713d1aaf22
```

[Installation details](docs/INSTALL.md) · [Redistribution notices](docs/BETA_DISTRIBUTION.md) · [Private vulnerability reporting](SECURITY.md)

## See it in action

### Compare two versions

Northstar is a benign sample update with a nested ZIP. In **Compare Versions**, the dark workspace shows five changed archive paths. Follow the changed `check.py` to the recorded `socket` import and its capability inference.

![Dark comparison workspace with five changed Northstar archive paths and security status for both inputs](docs/screenshots/comparison.png)

### Inspect a single file

Open Northstar v2 in the light workspace to review its file identity, archive structure, reported observations, and analysis coverage. The [inspection report](examples/reports/northstar-v2.inspection.json) contains the structured evidence behind the workspace.

![Light inspection workspace showing the overview and evidence summary for Northstar v2](docs/screenshots/overview-light.png)

## Run from source

Download and extract the v0.6.0 source archive, then open a terminal in that directory. ExSoftware requires Python 3.11 or newer. The GitHub test matrix covers Python 3.11 and 3.14 on Ubuntu 24.04 and Windows Server 2025. [Release downloads](https://github.com/TRYINGTHINGSYO/exsoftware/releases/tag/v0.6.0)

**Windows PowerShell**

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\exsoftware.exe serve
```

**Linux or WSL**

Use a Python installation with virtual environment support. The Linux parser workers require x86-64 and the system libseccomp library. On Ubuntu, install libseccomp2 if it is missing. Install the matching `python3-venv` package if needed.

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

Choose a new report path for `--output`. An existing file or link is preserved. An analysis that encounters parser failures returns a nonzero exit status and can still produce a partial report with diagnostic evidence.

## What the reports can tell you

- **Evidence.** Inspect SHA-256 hashes, executable metadata, imports, selected strings, and changes in supported ZIP-family member paths. Evidence references trace observations back to recorded fields.
- **Inferred capabilities.** Rules interpret observations and show their basis. A socket import supports an inference about possible network use. Runtime behavior requires separate evidence.
- **Coverage.** Parsers inspect PE, ELF, Mach-O, ZIP-family archives, OLE documents, PDF, images, and scripts. Depth varies by format, input, and resource budgets. Authenticode reports the embedded image digest and CMS signature checks separately from certificate trust. Windows trust-chain validation, catalog signing, and revocation are outside v0.6.0 coverage.

See the [report schema](docs/SCHEMA.md), [comparison format](docs/COMPARISON.md), and [API documentation](docs/API.md).

## How it fits alongside other tools

Use ExSoftware for local file inspection and evidence-linked review of two versions. These tools cover different parts of an investigation.

- **Ghidra** provides a reverse-engineering workspace for disassembly, decompilation, and program analysis. [Ghidra](https://github.com/NationalSecurityAgency/ghidra)
- **capa** applies a dedicated ruleset to identify executable capabilities. It also accepts supported dynamic reports. [capa](https://mandiant.github.io/capa/)
- **diffoscope** recursively compares files, archives, and directories, with detailed output for reproducible-build investigations. [diffoscope](https://diffoscope.org/)
- **malcontent** uses YARA-X and risk-weighted differences to look for supply-chain threats. Use ExSoftware alongside it for local, evidence-linked review of named entries in a vendor ZIP and explicit parser coverage. [malcontent](https://github.com/chainguard-dev/malcontent)
- **VirusTotal** aggregates scanner results and other signals through an online service. Public submissions and their results are shared according to its service model. [VirusTotal documentation](https://docs.virustotal.com/docs/how-it-works)

## Security and containment

ExSoftware parses files without executing submitted programs. The browser service binds to loopback and uses a private session token. Parser reports distinguish enforced, degraded, unsupported, and failed controls. Static inspection cannot determine whether a file is safe to run. Review exports for private paths or strings before sharing them.

Both Windows x64 QA guests passed standard-user smoke tests on `834b246`. The runtime network self-check reported **degraded**. The 16 cross-guest WFP passes belong to the previous `8470917` ZIP. The current cross-guest run aborted before the matrix. Linux workers require Landlock ABI 3 or later and the supported x86-64 seccomp policy. [Verification scope and limitations](docs/SECURITY_LIMITATIONS.md) · [Report a vulnerability](SECURITY.md)

## Develop and contribute

[Development preview and validation](docs/DEVELOPMENT_PREVIEW.md) · [Architecture](docs/PIPELINE.md) · [Roadmap and first contributions](docs/ROADMAP.md) · [Contributing](CONTRIBUTING.md)

ExSoftware is licensed under [Apache-2.0](LICENSE). [Copyright notice](NOTICE) · [Contributors](CONTRIBUTORS.md) · [Third-party notices](docs/SOURCE_RIGHTS.md)
