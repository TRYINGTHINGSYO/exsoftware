# Windows x64 packaging

The [v0.6.0 beta](BETA_DISTRIBUTION.md) is explicitly unsigned and unattested. The signing and provenance requirements below remain open for stable distribution.

For installation and the checksum of the v0.6.0 release ZIP, see [Install ExSoftware](INSTALL.md). The instructions below are for maintainer packaging and validation.

Use Windows x64 and Python 3.14 for the builder. Build directories must have unused output ZIP names. The builder verifies the CPython package digest and uses hash-locked wheels. It includes the project LICENSE and NOTICE and the supplemental Construct, OpenSSL, and CFFI bundled-libffi notices in `licenses/`.

```powershell
py -3.14 packaging/build.py --output dist/build-a
py -3.14 packaging/build.py --output dist/build-b
Get-FileHash dist/build-a/*.zip, dist/build-b/*.zip
Expand-Archive dist/build-a/ExSoftware-win-x64.zip dist/clean
& dist/clean/ExSoftware/runtime/python.exe -I packaging/smoke.py
```

The ZIP requires the [Microsoft Visual C++ v14 Redistributable (x64)](https://aka.ms/vc14/vc_redist.x64.exe), version 14.51.36247.0 or newer. Install it separately. For offline setup, transfer the signed Microsoft installer to the guest before disconnecting. Both Windows launchers check this prerequisite before starting Python.

The ZIP also contains the application icon and an optional per-user desktop shortcut helper. After extracting the package to a permanent location, open `DesktopShortcut.cmd`. Run `.\DesktopShortcut.cmd --remove` before removing that extracted folder. The helper leaves an ExSoftware shortcut belonging to a different installation in place.

The build writes a SHA-256 sidecar and an unsigned build record beside the ZIP. The record includes the source commit when built from a clean Git checkout, the pinned Python package, and the wheel-lock digest. Keep these records for reproduction. A public binary release also needs trusted signing, independently verifiable build provenance, and a completed redistribution review.

Test the selected ZIP in a clean Windows guest with networking disabled and no Python available on PATH. Before installing the prerequisite, run both CMD entry points and confirm the message points to Microsoft's x64 installer. Verify the installer's Microsoft signature, install it offline, then repeat the launcher checks and run the portable smoke test. Pass the ZIP and smoke script through a read-only share. Extract the ZIP to the guest disk. Run the smoke script with the bundled interpreter as the normal guest user. Open `ExSoftware.cmd` for a manual launcher check. The verification workflow builds twice, compares the digests, and smoke-tests the unsigned archive on its Windows runner. It records the matching digest without uploading a binary or creating a release.

The smoke test checks file identity, a meaningful comparison change, AppContainer, and active filesystem and child-process denial probes. Review the reported network state separately. A degraded result is unresolved until the probe logs explain what could and could not be confirmed. See [current validation and release gates](RELEASE_READINESS.md).

Before approval, verify the release artifact, preserve all applicable bundled notices, and attach release notes and SHA-256 to the draft. Describe the v0.6.0 ZIP as unsigned. Keep hosted reproducibility results separate from the provenance of the exact guest-tested release ZIP. [Release verification scope](SECURITY_LIMITATIONS.md)

## Native redistribution evidence

The packager retains the CPython runtime license and the upstream wheel notices.
OpenSSL 3.5.10 is the CPython runtime dependency. The cryptography 51.0.1
Windows x64 wheel carries a CycloneDX record for its separate, statically
linked OpenSSL 4.1.1 build. The archive includes the official license for
each version. CFFI 2.1.1 builds libffi from its bundled x86/x64 source tree
on MSVC, so the archive also carries the matching source license headers.
Pillow 13.0.0 ships its primary codec notices inside its wheel license.
The additional Windows notice carries the libavif encoder and decoder notices,
libyuv license and patent text, the vendored Raqm and Unicode data notices,
and the required JPEG Group and FreeType acknowledgments.

The build excludes both app-local Microsoft runtime DLLs. Users obtain the
redistributable installer directly from Microsoft. The ZIP retains the Rust
wheels' upstream notices and CycloneDX inventories, supplemental crate notices,
and the license for the Rust standard library used for the Windows builds.

- [CPython 3.14.11 Windows external dependencies](https://github.com/python/cpython/blob/v3.14.11/PCbuild/get_externals.bat)
- [CPython Windows distributable code conditions](https://github.com/python/cpython/blob/v3.14.11/PC/crtlicense.txt)
- [Microsoft redistribution terms and REDIST lists](https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files)
- [Pillow 13.0.0 Windows dependency pins](https://github.com/python-pillow/Pillow/blob/13.0.0/.github/dependencies.json)
- [CFFI 2.1.1 Windows build](https://github.com/python-cffi/cffi/blob/v2.1.1/setup.py)
