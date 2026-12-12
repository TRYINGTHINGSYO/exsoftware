# ExSoftware 0.6.0 source development preview

> This page records the earlier source preview. See [v0.6.0 security limitations](SECURITY_LIMITATIONS.md) for the release verification.

ExSoftware inspects a file and compares software versions on your machine without executing submitted software. The redesigned workspace combines an inspection summary, an archive explorer, a dependency map, and side-by-side comparison. Evidence, inferences, coverage, and parser control states appear separately. [Northstar walkthrough](../examples/WALKTHROUGH.md) · [Workspace gallery](WORKSPACE.md).

## Authenticode regression coverage

The certificate parser reads the encoded DER length before removing PE alignment padding.
The source tests include a fixed CMS fixture with a real zero byte at the end of its
cryptographic signature. They check padding counted inside and outside the certificate
entry length, malformed or truncated inputs, a changed CMS signature, and a changed PE
payload. Legacy PKCS#7 and CMS encapsulation are both covered. The certificate table is
walked and bounded before the first supported Authenticode entry is inspected.

The report tracks the PE image digest and the cryptographic CMS signature independently.
Windows root trust, catalog signing, and revocation are outside the preview's coverage.
The source and Windows portable Actions workflows validate the exact candidate commit.
The validation figures below record the earlier redesign checkpoint.

## Redesign checkpoint validation

- Windows 11 with Python 3.14.4. **363 passed, 18 skipped, zero failures** in **205.50 seconds**.
- Ubuntu 24.04 under WSL2 with Python 3.12.3. **369 passed, 12 skipped, zero failures** in **44.95 seconds**.
- Chromium passed the browser workflow using the extracted portable application. Tests covered file input and drag-and-drop, keyboard navigation, theme switching, graph and tree filters, exports, history, and unauthorized requests. Eight axe-core checks passed across dark and light views. Layout checks included 1080p, 1440p, 4K, and narrow viewports. Focused NVDA 2026.3.2 testing in the offline guest covered manual heading navigation plus scripted inspection and comparison announcements. [Accessibility scope](WORKSPACE.md).
- Two builds on the same Windows host produced identical unsigned ZIPs. The archive SHA-256 is `065e78968d1a2d14aae43d99f544957c3e868a4b773d8ad252407b6ad41cada7`. The bundle passed host smoke testing. Binary distribution remains a separate decision. [Packaging verification](RELEASE.md).
- The exact unsigned ZIP passed offline Windows Sandbox smoke testing on build 10.0.26100.9974 under the guest login. The guest independently matched SHA-256, had no Python commands on PATH and no active network adapters, and served all five expected UI files from the bundled runtime with the same-origin content policy. Inspection, comparison, filesystem denial, and child-process denial passed. First report took 2.62 seconds after extraction. Windows runtime network status remained degraded and the guest test did not exercise routed peer traffic.
- A fresh Windows source install using the README’s virtual environment workflow passed dependency consistency and version checks and included all five browser assets. A pinned Windows wheel advisory scan found no known vulnerabilities. The scan scope is Python dependencies.
- The configured GitHub workflows cover Windows and Linux regressions, known Python dependency advisories, and duplicate Windows builds and smoke verification. See the repository’s Actions runs for the status and scope of hosted checks.

## Containment and coverage

The Windows smoke tests observed AppContainer and Job Object application, filesystem denial, and child-process denial. The application's network restriction still reports **degraded**. Independent UDP denial evidence covers tested paths within one Windows guest. Cross-machine Windows routed traffic remains **unverified**. Linux under WSL2 lacks verified network restriction and complete process-creation denial. Native Linux and macOS have no current release validation. [Containment evidence](RELEASE_READINESS.md).

Static reports describe supported parsers and the evidence they collected. Use the benign demo to evaluate the preview. [Security policy](../SECURITY.md).
