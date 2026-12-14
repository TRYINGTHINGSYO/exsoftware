# Install ExSoftware v0.6.0 beta

## Windows x64 portable ZIP

The beta is unsigned and unattested. Network status was **degraded** and cross-guest verification of this build is incomplete. [Security limitations](SECURITY_LIMITATIONS.md)

1. Download `ExSoftware-win-x64.zip` and `ExSoftware-win-x64.zip.sha256` from the v0.6.0 release. [GitHub release](https://github.com/TRYINGTHINGSYO/exsoftware/releases/tag/v0.6.0)
2. Open PowerShell in the download folder and run the command below. Compare the output with the published checksum. The ZIP is unsigned. The checksum verifies the file against the published digest.

   ```powershell
   (Get-FileHash .\ExSoftware-win-x64.zip -Algorithm SHA256).Hash.ToLowerInvariant()
   ```

   `4b915c4db39e9f41afac17d47b95f9d27ec6b12a41cbf476a89da3713d1aaf22`

3. Install the Microsoft Visual C++ v14 Redistributable for x64, version **14.51.36247.0 or newer**. The Microsoft installer can be downloaded separately for offline setup. [Microsoft x64 installer](https://aka.ms/vc14/vc_redist.x64.exe)
4. Extract the entire ZIP to a writable folder. Open `ExSoftware.cmd` and follow the private loopback link printed in the terminal. Keep the terminal open while using the workspace. Close it to stop the service.

The ZIP includes its own Python runtime. To add a desktop shortcut, run `DesktopShortcut.cmd`. To remove it, run `DesktopShortcut.cmd --remove`.

## Source installation

Use Python 3.11 or later in a virtual environment. On Linux, the supported parser-worker path requires x86-64, libseccomp, and Landlock ABI 3 or later. [Source quickstart](../README.md#run-from-source) · [Security limitations](SECURITY_LIMITATIONS.md)

## Offline release check for maintainers

From this source checkout, put the original ZIP and its matching .build.json together.
Use the independently recorded revision and ZIP digest below only for the published v0.6.0 candidate.

```powershell
python packaging/verify_bundle.py ExSoftware-win-x64.zip 834b246999cb185e650adb9ce91ce237dd9e3b0c 4b915c4db39e9f41afac17d47b95f9d27ec6b12a41cbf476a89da3713d1aaf22
```

This checks the ZIP, CRCs and embedded dependency lock. Keep the original build manifest.
A matching hash cannot establish who produced the build or prove network containment.
For dependency review run pip-audit --require-hashes -r packaging/windows.lock in a separate environment.

## Portable first run and rollback

Use a fresh folder per build. Verify the digest before extraction. Run CheckRuntime.cmd, then
ExSoftware.cmd. Keep the console open. Choose a small file you created and check the
containment panel before any further use. A degraded network verdict is incomplete evidence.
To roll back, close the console and launch the prior extracted copy. Keep reports separate.
When reporting a startup problem include the build digest, Windows version and failed step.
Remove file names, private links, tokens and sample data.
