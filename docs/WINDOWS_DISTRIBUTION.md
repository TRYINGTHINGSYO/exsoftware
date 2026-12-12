# Windows binary distribution gates

> **v0.6.0 beta** — See [the current distribution review](BETA_DISTRIBUTION.md). The historical holds and earlier package hashes below describe development snapshots.

> This page records the earlier Windows packaging work. For v0.6.0, see [installation](INSTALL.md) and [verification scope](SECURITY_LIMITATIONS.md).

The older package described below was held from public distribution. The verified local QA baseline is
revision `8bbe5278c9b81d5b7513035648f4f2d99ad9b4cd`. Three local copies of its
Windows x64 ZIP matched SHA-256
`ecf0a163be237fd1215c4d628c78430a9c69854aa9ce042d8d90fe2ff2008649`.
That exact ZIP passed the previous offline Windows Sandbox checks, including
actual launch through the desktop shortcut and removal of the shortcut.

## Native redistribution

| ZIP component | Evidence and terms |
| --- | --- |
| CPython 3.14.11 | The 32 executable files in the pinned NuGet runtime are byte-identical to their counterparts in the [official x64 embeddable archive](https://www.python.org/downloads/release/python-31411/). The archive's [SPDX inventory](https://www.python.org/ftp/python/3.14.11/python-3.14.11-embed-amd64.zip.spdx.json) identifies build inputs. The PSF license travels with Python. Expat, HACL*, mpdecimal, LibTomMath, liblzma, zlib-ng and Zstandard notices are included under `licenses/`; the CPython OpenSSL notice is separate. SQLite is [public domain](https://sqlite.org/copyright.html). See the separate Microsoft row for two of the 32 files. |
| Pillow 13.0.0 | The Windows wheel includes its license and codec notices and a CycloneDX inventory. Its vendored FriBiDi shim uses MIT-CMU. Pillow documents that its wheels omit the separate FriBiDi library and disable libimagequant. The archive has no FriBiDi DLL. [Pillow build documentation](https://pillow.readthedocs.io/en/latest/installation/building-from-source.html) and [13.0.0 release notes](https://pillow.readthedocs.io/en/latest/releasenotes/13.0.0.html). |
| cffi 2.1.1 | The wheel license and matching libffi notice travel with the Windows binary. |
| cryptography 51.0.1 and pydantic-core 2.50.5 | Both hash-pinned wheels retain their own licenses and vendor CycloneDX inventories. The added Rust notice covers the inventories' 33 and 101 registry entries respectively, or 126 distinct crate versions. Source archives or prior crate notices were matched against the wheel SHA-256 entries. The inventories can include build-time and other-target crates. Additional licenses cover the Rust standard-library revisions identified in the compiled extensions and OpenSSL 4.1.1 in cryptography. |
| Microsoft Visual C++ v14 runtime | `vcruntime140.dll` and `vcruntime140_1.dll` are version 14.51.36247.0 and match the Python release. Their hashes differ from the installed Build Tools copies. The standalone [2026 Build Tools terms](https://visualstudio.microsoft.com/license-terms/vs2026-ga-diagnostic-buildtools/) and [2022 Build Tools terms](https://visualstudio.microsoft.com/license-terms/vs2022-ga-diagnosticbuildtools/) do not establish a grant for this pair. The [runtime EULA](https://visualstudio.microsoft.com/license-terms/vs2026-ga-visualcpp-v14-redist-runtime/) restricts onward distribution. Keep the two DLLs on the public binary hold. |

Microsoft's [Distributable List](https://learn.microsoft.com/en-us/visualstudio/releases/2026/redistribution)
requires a valid license and eligible unmodified files. An individual maintainer
may qualify for free [Visual Studio Community](https://visualstudio.microsoft.com/license-terms/vs2026-ga-community/).
Using that route requires sourcing the approved files from the qualifying
product and meeting its distribution conditions, including end-user terms.
The free route that avoids rehosting Microsoft code is to omit both DLLs and
direct Windows users to install Microsoft's supported
[x64 Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/).
That approach needs a separate build and clean-guest validation with a
compatible runtime. The ZIP still needs a user-installed runtime on systems
where it is absent.

## Cross-machine Windows containment

The lab provisioned two dedicated Hyper-V VMs on its private switch. The
verified Windows 11 25H2 ISO is attached. Guest licensing and installation
must be completed before testing. The older guest-local WFP result applies to
one networking stack and leaves the two-machine gate open.

For each direction, family, transport and contained endpoint, a positive
control must deliver its unique token before and after the test. Verify WFP
permits for those controls. Correlate a test drop with addresses, ports,
protocol, worker PID, guest, time and an attributable WFP filter. Treat
confirmed token delivery as a failure. Keep results inconclusive when a
control, event or filter attribution is missing. Retain the events privately.
The application continues to report degraded network containment when its
ordinary runtime probes cannot establish denial.

## Targeted regression

On Windows 11 with Python 3.14, the containment, Windows worker and shortcut
tests completed with **39 passed and 2 skipped** in 12.28 seconds. The
network test skipped its full-denial assertion because the runtime reported
degraded verification. Windows denied the symlink privilege for the other
skip. No tests were disabled.

## Notice-only rebuild

Two local Windows x64 builds of `72534b75c84e339df9f6c4ea6bb65cfb3a0e43ba`
using Windows Python 3.14.4 produced SHA-256
`14c3cf4c2da7e674d748fa9ac6098ff3eec0fc7320939d2b0cd2d0b2b4ec90d6`.
An entry-by-entry comparison with the previous QA ZIP found three added
license texts and no removed or changed files. The rebuilt ZIP passed host
inspection, comparison, and the live filesystem and process denial checks.
Runtime network verification remained degraded. A fresh offline Sandbox
startup was blocked while the earlier disposable Sandbox was active.

Microsoft's [official x64 runtime download](https://aka.ms/vc14/vc_redist.x64.exe)
served version 14.52.37025.0 with a valid Microsoft signature. The package is
suitable for testing the separate runtime prerequisite. The two app-local
Microsoft DLLs remain in the private QA ZIP. This rebuild did not change
the public package's distribution eligibility.

A separate QA-only variant removed both runtime DLLs. Two local assemblies
matched SHA-256
`b7e0386cb6b651b5ae78f9f25ca22ea695ba4fa6e922c`. The host already had
Microsoft runtime 14.51.36247.0 installed. The packaged interpreter loaded
`vcruntime140.dll` from System32, and QA explicitly loaded `vcruntime140_1.dll`
from System32. The variant passed the same host smoke. This result verifies
the installed-runtime route on this workstation. Clean guest installation
with Microsoft's separate package remains pending.
