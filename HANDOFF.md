# Phase 3A handoff · 14 December 2026

**Step 8 is WIP.** Read [checkpoint 7b](docs/PHASE_3A_PROGRESS.md#7b--compatibility-correction-during-final-validation) first. The next unfinished action is the corrected frozen-file browser matrix and cancellation run. The full Windows suite and Phase 2 accuracy replays from that checkpoint's action list have since finished.

## Source and work in progress

- Branch `codex/next-generation-workstation`. Last verified commit before this handoff was `349aa515f6e8c5d1f6e31c403b3c325adf6820a3` (7b record), with implementation `d5e91021601f089ab75e2845cc75d446f87d27cd`. Local HEAD and GitHub matched. [Actions run 49241765015](https://github.com/TRYINGTHINGSYO/exsoftware/actions/runs/49241765015) completed successfully for 349aa51. Verify the next pushed revision separately.
- Steps 1–7b are committed. CI installs workstation dependencies. Function Lab has a separate 128 MiB upload budget, bounded x64 PE unwind discovery, a compact candidate index, 64-row paging and full-index name/address search, isolated on-demand decoding, opt-in versioned SQLite evidence and cancellation. Step 7b binds Windows staging to parser versions and keeps modest reviews eligible for eager comparison. Paged reviews have limited cross-references and no comparison. Network verification remains degraded on Windows.
- No matching test, browser benchmark, replay, restart or ExSoftware Python process was running at handoff. The queued follow-on command was stopped. Neither `work/final` nor `work/cancel-final` existed. No partial final rows to resume.
- The primary repo had one registered worktree and was clean. The separate `A:\chatgptcodex\exsoftware` UI checkout at `df04379`, Phase 1 preview at `aa78639` and the older ExSoftware source checkouts checked had no uncommitted work. An unrelated `ExSoftware-Staging-Readiness\shortcut-crlf-checkout` was clean and one commit ahead (`8bbe527`). Leave it alone. Haxy was clean at `b38cb32`.
- `work/dev` is a source snapshot without Git metadata. Compared with 349aa51 ignoring CRLF, its only differing tracked file was its **stale** `docs/PHASE_3A_PROGRESS.md` (checkpoint 1). Never sync that copy over the repo. Its only extra files were `tests/workstation/replay.py` and `tests/workstation/summarize_large.py`. These local helpers have not been committed. Preserve them and `work/finish_data.py`. The latter is a WIP collector that writes into the snapshot, hard-codes the measured revision and has not produced final results. Review before use.

## What finished

Paths below are relative to the conversation's `work` directory defined in the commands.

| Check | Evidence and status |
|---|---|
| Corrected Windows regression | **Passed** at 349aa51. `regression-final.log` reports 472 passed, 32 skipped in 149.34 s. `regression-final.xml` records 504 cases, zero failures and zero errors. Skipped checks remain unverified. No repeat of the skip investigation. |
| Phase 2 regression reruns | **Passed**. `phase2-replay.json` and `current-replay.json` each contain 12 builds × 5 trials. Per pass, both sets had 60 matching reference starts and names, zero extra and zero missed, 100% precision and recall, zero percentage-point change. All 496 instruction byte checks per pass and retained signatures matched. These are the original development builds and Ghidra reference addresses. Service times overlapped regression work. |
| Original browser workflows and restart | **Passed**. `legacy-final/workflow.json`, `legacy-final.log`, `northstar-final.log` and `restart-final.json`. The 100 MiB restart check reopened 212 instruction rows at `0x142d7a120` from a 113,665-candidate index. Prior step 7 also recorded byte-identical Northstar comparisons and ten reopened historical sessions in [workflow evidence](docs/benchmarks/phase-3a-workflows.json). |
| Frozen-file trials | Baseline `b8040a0` finished 26 cold attempts and 10 successful warm repeats in `before/trials.jsonl` and [baseline data](docs/benchmarks/phase-3a-before.json). CPack returned 237 candidates with gaps. qBittorrent, Deno and 50/100 MiB builds returned HTTP 413 on every attempt. The **superseded** `08accfb` run in `after/trials.jsonl` has 26 cold and 26 warm observations. **Open on 349aa51** for all six files. |
| 10 MiB accuracy | Baseline TP/FP/FN 53/91/11,493, precision 36.806%, recall 0.459%. Preliminary 08accfb 11,425/0/121, precision 100%, recall 98.952%. **Open** for the corrected after measurement. |
| 50 and 100 MiB accuracy | Baseline rejected uploads, no precision estimate. Preliminary 08accfb 50 MiB 56,833/0/599, 100% precision and 98.957% recall. Preliminary 100 MiB 113,665/0/1,197, 100% precision and 98.958% recall. **Open** for corrected results. Counts compare distinct candidate VAs with independently retained linker starts. Real-world precision and recall are **not verified**. |
| What the 1,197 misses are | **Open**. The map has 114,862 starts. There were 113,664 primary unwind starts and 1,198 functions without primary records. Entry plus primary records is consistent with missing dispatch functions. Counts alone do not identify each miss. Export the actual recovered VAs and join the exact set difference to `fixtures/100.map` before claiming a cause. |
| Whole-app peak memory and latency | **Open on corrected build**. Preliminary 100 MiB cold median/worst 1.869/1.905 s and warm 0.703/0.770 s. Highest sampled tree RSS there was 890,159,104 bytes. The baseline 10 MiB maximum was 897,306,624 bytes. Target sampling interval 20 ms, including harness, Playwright, browser, server and workers. Short spikes may be missed and shared pages counted twice. No external Ghidra, Rizin or AI engines ran. Timing starts at file selection in an open app. SHA reads warm the OS file cache. Cold means fresh server/browser and empty analysis DB, with possible runtime staging reuse. |
| Cancellation | Earlier live-worker trials in `cancel/cancel.json` finished in 0.22152, 0.21280 and 0.20663 s including cleanup. **Open** for the corrected build. |
| Remaining deliverables | **WIP**. Corrected measurements, screenshots, final acceptance table, report, next checkpoint and its Actions verification remain. Optional 500 MB trial skipped. No suitable local sample was found and the upload budget is 128 MiB. |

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

### First unfinished commands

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
if ((Test-Path "$w\final") -or (Test-Path "$w\cancel-final")) { throw 'Review existing outputs before continuing' }
python tests/workstation/browser_cancel.py "$w/cancel-final" "$w/fixtures/100.exe.bin"
python tests/workstation/browser_large.py "$w/final" "$w/programs/cpack.bin" "$w/programs/qbittorrent.bin" "$w/programs/deno.bin" "$w/fixtures/10.exe.bin" "$w/fixtures/50.exe.bin" "$w/fixtures/100.exe.bin"
python "$w/dev/tests/workstation/summarize_large.py" "$w/final/trials.jsonl" "$w/summary.json"
```

The default is five cold/warm pairs per smaller file and three for Deno and the 100 MiB fixture. Require 52 observations and three separate live-worker cancellations. The summarizer asserts successful cases. If it stops, retain the raw rows and investigate.

For the misses, the browser harness deletes each temporary database. In a separate diagnostic run with the same settings, persist a fresh opt-in review in a scratch database. Use `tests/workstation/browser_large.py` function `score` as the reference for unpacking all index records. Save sorted actual starts before cleanup. Compute both set differences against `100.truth.json`, join missing VAs to the map using the builder's `truth` logic, and group by function name family. Never infer correctness from a nonempty listing.

### Only if a completed check needs repeating

```powershell
python -m pytest -p no:cacheprovider -q --tb=short --junitxml="$w/regression-repeat.xml"
node tests/graph_page.cjs
$env:PYTHONPATH = "$p2\ExSoftware\src"
try {
    python "$w/dev/tests/workstation/replay.py" "$p2" "$w/phase2-repeat.json"
} finally {
    $env:PYTHONPATH = "$repo\src"
}
python "$w/dev/tests/workstation/replay.py" "$p2" "$w/current-repeat.json"
python tests/workstation/restart.py "$w/fixtures/100.exe.bin"
$legacy = Join-Path $w ('legacy-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $legacy | Out-Null
Get-ChildItem -LiteralPath "$w/legacy" -File | Where-Object { $_.Name -match '^checkout|^citation' } | Copy-Item -Destination $legacy
python tests/workstation/browser.py $legacy
python tests/browser_smoke.py --capture-dir "$w/northstar-repeat" --server-python "$w/smoke-env/Scripts/python.exe"
```

The existing local `smoke-env` selects this checkout for the isolated Python server. Check the actual imported path if moving machines.

## Closeout

Report individual trials, medians and worst cases. Check cold ≤30 s, warm ≤3 s, combined memory under 8 GB and cancellation ≤2 s, plus browsing, search, detail, evidence, cache and regression gates. Separate synthetic truth from independent programs. Keep degraded Windows network status. Save the report, actual screenshots and measurement evidence in `A:\Personal Files\Personal Projects\ExSoftware\Phase 3A - Large Binary Analysis`. Update `docs/PHASE_3A_PROGRESS.md`, commit and push only the workstation branch. Verify the exact pushed SHA in Actions before marking step 8 complete.
