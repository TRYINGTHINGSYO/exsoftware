# Windows x64 packaging

Use Windows x64 and Python 3.14 for the builder. Build directories must have unused output ZIP names. The builder verifies the CPython package digest and uses hash-locked wheels. It includes the project LICENSE and NOTICE and the standalone Construct license corresponding to the pinned pyelftools 0.33 wheel.

```powershell
py -3.14 packaging/build.py --output dist/build-a
py -3.14 packaging/build.py --output dist/build-b
Get-FileHash dist/build-a/*.zip, dist/build-b/*.zip
Expand-Archive dist/build-a/ExSoftware-win-x64.zip dist/clean
& dist/clean/ExSoftware/runtime/python.exe -I packaging/smoke.py
```

Test the selected ZIP in a clean Windows guest with networking disabled and no Python available on PATH. Pass the ZIP and smoke script through a read-only share. Extract the ZIP to the guest disk. Run the smoke script with the bundled interpreter as the normal guest user. Open `ExSoftware.cmd` for a manual launcher check. The verification workflow builds twice, compares the digests, and smoke-tests the unsigned archive on its Windows runner. It records the matching digest without uploading a binary or creating a release.

The smoke test checks file identity, a meaningful comparison change, AppContainer, and active filesystem and child-process denial probes. Review the reported network state separately. A degraded result is unresolved until the probe logs explain what could and could not be confirmed. See [current validation and release gates](RELEASE_READINESS.md).

Before approval, verify artifacts on target Windows versions, include the project license and copyright notice, preserve all applicable bundled notices, and publish release notes and SHA-256 beside the approved signed artifact. Treat the matching-build check as a local reproducibility check. Verify an independent build before making a broader reproducibility claim.
