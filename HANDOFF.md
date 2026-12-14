# Phase 3A handoff · 14 December 2026

The corrected step 8 measurements are in [the engineering report](docs/PHASE_3A_RESULTS.md) and [checkpoint 8](docs/PHASE_3A_PROGRESS.md#8--frozen-trials-and-function-recovery). This supersedes the WIP snapshot at 07218d7. The final CI result belongs to the exact checkpoint push. See [Source checks](https://github.com/TRYINGTHINGSYO/exsoftware/actions?query=branch%3Acodex%2Fnext-generation-workstation) and the delivered report for its conclusion.

- Branch `codex/next-generation-workstation`. Last measurement commit `6ad39e8`, report commit `454e10cc51b3b9ccd216545e3896398e8b581978`. Application source matches `349aa51`.
- All 52 final browser observations, three cancellations, three map comparisons, both regression replays, the Windows suite and compatibility checks finished. No benchmark or trial is pending. Earlier pilot results are superseded. No analyzed file was executed. Keep Windows network verification degraded.
- The two local helpers are committed in `tests/workstation`. The final browser rows are in `work/final`, cancellations in `work/cancel-final` and per-address data in `work/verified-map`. Keep the original frozen files local. Do not commit inputs, databases or private launch URLs.
- For a repeat, use fresh output paths and the [report commands](docs/PHASE_3A_RESULTS.md#reproduction) after the environment and hash checks below. Never append to the original trial files.

## Resume in PowerShell on the measured PC

Use the existing Python 3.14.4 environment with Capstone 5.0.9, psutil and Playwright. Run with normal Windows AppContainer support. Never launch an analyzed file or weaken containment. The scratch directory is local and must be retained. Do not commit uploads, compiled fixtures, databases or private launch URLs.

```powershell
$repo = Join-Path $env:USERPROFILE 'Documents\ChatGPT\github\exsoftware'
$w = 'A:\Conversation Files\2026-12-14\files-pasted-by-the-user-exsoftware\work'
$p2 = 'A:\Personal Files\Personal Projects\ExSoftware\Phase 2 - Experimental Workstation 2026-12-14'
Set-Location -LiteralPath $repo
git status -sb
git log -3 --oneline
git ls-remote origin refs/heads/codex/next-generation-workstation
Get-Content docs/PHASE_3A_PROGRESS.md -Tail 16
$env:PYTHONPATH = "$repo\src"
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:TEMP = $env:TMP = $w
$env:PLAYWRIGHT_BROWSERS_PATH = Join-Path $env:LOCALAPPDATA 'ms-playwright'
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
```

### Frozen input checks

Verify hashes against the frozen manifest before measuring. The browser harness appends rows. Use a fresh destination if any trial file has since appeared. Keep earlier attempts and explain any failed trials.

```powershell
$manifest = Get-Content docs/benchmarks/phase-3a-before.json -Raw | ConvertFrom-Json
foreach ($kind in 'fixtures','programs') {
    foreach ($item in $manifest.$kind) {
        $path = Join-Path "$w\$kind" $item.file
        if ((Get-FileHash -LiteralPath $path).Hash -ne $item.sha256) { throw $path }
        if ($kind -eq 'fixtures') {
            $stem = $path.Replace('.exe.bin','')
            if ((Get-FileHash "$stem.truth.json").Hash -ne $item.truth_sha256) { throw $stem }
            if ((Get-FileHash "$stem.map").Hash -ne $item.map_sha256) { throw $stem }
        }
    }
}
```

### Only if a completed check needs repeating

```powershell
python -m pytest -p no:cacheprovider -q --tb=short --junitxml="$w/regression-repeat.xml"
node tests/graph_page.cjs
$env:PYTHONPATH = "$p2\ExSoftware\src"
try {
    python "tests/workstation/replay.py" "$p2" "$w/phase2-repeat.json"
} finally {
    $env:PYTHONPATH = "$repo\src"
}
python "tests/workstation/replay.py" "$p2" "$w/current-repeat.json"
python tests/workstation/restart.py "$w/fixtures/100.exe.bin"
$legacy = Join-Path $w ('legacy-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $legacy | Out-Null
Get-ChildItem -LiteralPath "$w/legacy" -File | Where-Object { $_.Name -match '^checkout|^citation' } | Copy-Item -Destination $legacy
python tests/workstation/browser.py $legacy
python tests/browser_smoke.py --capture-dir "$w/northstar-repeat" --server-python "$w/smoke-env/Scripts/python.exe"
```

The existing local `smoke-env` selects this checkout for the isolated Python server. Check the actual imported path if moving machines.
