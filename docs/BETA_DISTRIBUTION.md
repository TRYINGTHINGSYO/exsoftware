# Windows x64 beta distribution review

## Artifact and source mapping

The unchanged portable ZIP was built from revision `834b246999cb185e650adb9ce91ce237dd9e3b0c`. The public tag contains the corresponding source snapshot and subsequent documentation corrections. The Git tree for `src` is `db6ef9deadbd441fc38f984eb49e65f4a394be1e` in both. The Windows lock file in Git has SHA-256 `24b4bad5309c80b50cdabe835e0601472bd43bf5903a8038cf43cf38d8fb3aab` with LF line endings. The build record identifies the original build revision. The beta is unsigned and has no independent build attestation.

See [installation and ZIP digest](INSTALL.md) and [security limitations](SECURITY_LIMITATIONS.md). The former build's 16-case result does not certify this ZIP.

## Redistribution scope

The review covers this intact ZIP and its retained notices. Keep the root LICENSE, NOTICE, runtime license, licenses directory, distribution metadata and embedded wheel intact when sharing. The product license is Apache-2.0. Dependencies retain their own terms.

- **Python runtime.** CPython 3.14.11 includes its [PSF license and third-party terms](https://docs.python.org/3/license.html). The portable subset omits the app-local Microsoft runtime pair and uses a separate installer. The runtime and supplemental notices cover the Python and venv launchers, bzip2, libffi, Expat, HACL*, mpdecimal, LibTomMath, liblzma, zlib-ng, Zstandard and OpenSSL 3.5.10. [SQLite](https://sqlite.org/copyright.html) is public domain.
- **Python packages.** The [23 locked distributions](../packaging/windows.lock) retain their own license files. See [the package inventory](SOURCE_RIGHTS.md). Additional notices cover Construct and cffi's libffi implementation. The separate cryptography OpenSSL component is 4.1.1.
- **Graphics.** Pillow and its wheel notices cover the image, font and compression libraries, including the FreeType License option. The supplemental file includes the JPEG Group and FreeType acknowledgments, AOM and libyuv licenses and patent terms, dav1d, Raqm, Unicode and pythoncapi_compat. Optional inventory entries do not establish inclusion. [Pillow documents its wheel policy](https://pillow.readthedocs.io/en/stable/installation/building-from-source.html) for libimagequant and externally loaded FriBiDi. Neither is shipped as a separate library. X11 screen capture is outside this Windows package.
- **Rust.** The cryptography and pydantic-core inventories match 126 distinct registry package versions in the supplemental notice collection. It covers build and other-target entries as well. The Rust standard library notices are included. Permissive alternatives apply where available, including Apache-2.0 for self_cell. Retain the accompanying Unicode and LLVM terms.
- **Bundled installer library.** The standard library's ensurepip directory contains pip 26.3 as a wheel. Its vendor inventory covers CacheControl, distlib (including six launcher executables), distro, msgpack, packaging, platformdirs, pyproject-hooks, requests, certifi, idna, urllib3, rich, Pygments, resolvelib, setuptools, tomli, tomli-w and truststore. Their notices are inside the wheel. The certifi certificate data is provided in readable PEM form under [MPL 2.0](https://www.mozilla.org/MPL/2.0/). Extract the wheel as a ZIP and see `pip/_vendor/certifi/cacert.pem` and the adjacent LICENSE.
- **Native inventory.** The outer archive contains 43 executable images, including DLLs and Python extensions. The nested wheel contains six more. Neither vcruntime140.dll nor vcruntime140_1.dll is distributed. Microsoft supplies the prerequisite independently.

The review found no unresolved license or notice issue for distribution of these unchanged files. It does not cover modified bundles, patent clearance for a particular use, or third-party applications installed separately.
