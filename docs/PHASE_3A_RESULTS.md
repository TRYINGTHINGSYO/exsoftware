# Phase 3A · Large-binary analysis

The 100 MiB build opened to 64 usable rows in **1.670 s cold and 0.690 s cached** at the median. Across three pairs, the slowest cold page took 1.689 s. All **1,197 missing starts** belong to two levels of dispatch code. The index recovered every generated processor and the entry point. These timings cover the first page. Decoding a selected function costs additional time.

## Acceptance

| Criterion | Status | Evidence |
|---|---|---|
| 100 MiB cold ≤30 s and warm ≤3 s | Passed | Worst 1.68907 s and 0.70594 s. Deno also met both limits. |
| Combined peak <8 GB | Passed | Highest sampled tree RSS across all 52 observations was 842.4 MiB. |
| Cancel ≤2 s and release resources | Passed | Three live 100 MiB workers exited and cleaned up within 0.224 s. |
| Browse, search, inspect | Passed | 52 first pages, page changes, address searches and detail views. |
| Existing precision and recall within 1 pp | Passed | Both unchanged at 100% on the 12 original builds. |
| Measure new fixture accuracy | Passed | Complete address comparisons at all three sizes. Dispatchers remain missing. |
| Label uncertainty and limits | Passed | UI shows partial coverage, uncertain boundaries, unavailable comparison and degraded network status. |
| Cache invalidation and evidence | Passed | Identity and storage tests plus cross-process reopen. |
| Regression suite | Passed | 472 Windows passes, zero failures. The 32 skipped checks remain not verified. |
| CI on final push | not verified | See verification record below. |
| Independent program accuracy | not verified | No reference set of complete function starts. |
| Windows network restriction | not verified | AppContainer reports degraded network verification. |
| Optional 500 MB trial | not verified | Skipped. No suitable frozen sample and the current budget is 128 MiB. |

## Controlled fixtures

Pairs show **median / worst**. The baseline column gives cold rows or an HTTP rejection and elapsed seconds. HTTP 413 measures time to rejection. There was no page or warm repeat after rejection. Peak is the combined process-tree maximum per observation, summarized over both modes. Individual measurements follow below.

| File | Pairs | Before · rows or HTTP status, s | Starts | Cold s | Warm s | Peak MiB |
|---|---|---|---|---|---|---|
| 10 MiB | 5 | 144 in 2.169 / 2.256 | 11,425 | 0.710 / 0.725 | 0.122 / 0.127 | 591.4 / 633.5 |
| 50 MiB | 5 | 413 in 0.187 / 0.222 | 56,833 | 1.140 / 1.189 | 0.357 / 0.371 | 703.9 / 722.1 |
| 100 MiB | 3 | 413 in 0.289 / 0.305 | 113,665 | 1.670 / 1.689 | 0.690 / 0.706 | 831.3 / 842.4 |

| File | Next page ms | Search ms | Fresh detail s | Reused detail s |
|---|---|---|---|---|
| 10 MiB | 91.1 / 98.3 | 230.4 / 247.1 | 0.614 / 0.619 | 0.102 / 0.104 |
| 50 MiB | 89.6 / 94.5 | 245.8 / 247.5 | 0.800 / 0.849 | 0.100 / 0.105 |
| 100 MiB | 90.7 / 97.2 | 246.7 / 247.9 | 1.082 / 1.093 | 0.099 / 0.102 |

### Accuracy by unique function start

| Build | Map starts | Matched | Extra | Missed | Precision | Recall |
|---|---|---|---|---|---|---|
| 10 MiB before | 11,546 | 53 | 91 | 11,493 | 36.806% | 0.459% |
| 50 / 100 MiB before | 57,432 / 114,862 | HTTP 413 | — | — | not verified | not verified |
| 10 MiB after | 11,546 | 11,425 | 0 | 121 | 100.000% | 98.952% |
| 50 MiB after | 57,432 | 56,833 | 0 | 599 | 100.000% | 98.957% |
| 100 MiB after | 114,862 | 113,665 | 0 | 1,197 | 100.000% | 98.958% |

Precision divides exact start matches by all distinct reported starts. Recall divides by all distinct linker starts. Each successful trial scored the entire persisted index after timing. The 10 MiB baseline exhausted its 12,000-instruction budget. Rejected files have no accuracy estimate. Function lengths, semantic correctness and complete reference coverage are **not verified** by these scores.

### Where the 1,197 went

A separate contained analysis exported the stored addresses. All 1,777 ordered pages reconstructed the same set. Subtracting that set from the frozen linker map identified exactly [these 1,197 names, object files and addresses](benchmarks/phase-3a-100-missed.csv).

- **1,184 group dispatchers**, `group_0` through `group_1183`, starting with `0x14001a220` in `g0.obj`.
- **13 hub dispatchers**, `hub_0` through `hub_12`, all in `main.obj`. The first is at `0x140001000`.
- **Recovered** · `start` and `process_0` through `process_113663`. The reverse difference was empty.

None of the missing starts had a `.pdata` start or was a direct call target in the three-function preview. Entry branches targeted all 13 hubs. The generator returns the next dispatcher's result directly. This pattern is consistent with tail jumps. Discovery uses the entry, unwind starts and direct calls in the initial traversal. A branch alone does not establish a new function. This explains why the index stops at 113,665 candidates. It does not establish that every branch is a function. The smaller builds missed the same families (119 groups and 2 hubs, then 592 groups and 7 hubs).

### Build and controls

| File | Bytes | Executable bytes | Share | SHA-256 |
|---|---|---|---|---|
| 10 MiB | 10,569,728 | 9,601,066 | 90.84% | `4cec70db255faa8b16a14a884e8c41fdc7c346aeece8c44624f80d08128c3a4c` |
| 50 MiB | 52,475,904 | 47,673,978 | 90.85% | `27439b5f3c9570aa6d275ddf88e5b28d172f5f63a6d987f632a9ad898fd7c285` |
| 100 MiB | 104,897,536 | 95,310,090 | 90.86% | `5b74ac63183cc33415a6301189402ca9fc4a281ed041c79091817f74660be951` |

One nested family of freestanding MSVC 19.50.35730 x64 builds uses varied compiled telemetry routines with loops, conditionals and two dispatch levels. Executable bytes count the mapped code section, including normal compiler alignment. No bulk filler was added. The [builder](../tests/workstation/build_large.py) uses noinline functions, `/O2 /Gy- /GL-`, `/OPT:NOICF /OPT:NOREF` and `/Brepro`. It checks the expected names and unique addresses in LINK `/MAP` before stripping, retains the map and truth separately and checks unchanged code. The analyzer receives only stripped bytes. The [frozen manifest](benchmarks/phase-3a-before.json) includes all flags, tool hashes, pre-strip and post-strip hashes, section layouts and reference hashes. Repetition within this family limits generalization.

## Independent release programs

These three x64 Windows releases have no COFF symbol table entries. Version, provenance, license links and debug metadata are in the frozen manifest. Counts are **candidates**. Real-program precision and recall are **not verified**. CPack had partial baseline coverage. qBittorrent and Deno previously exceeded the upload limit. All final runs returned pages and selectable details.

| File | Pairs | Before · rows or HTTP status, s | Starts | Cold s | Warm s | Peak MiB |
|---|---|---|---|---|---|---|
| CPack 4.4.4 | 5 | 237 in 1.833 / 2.002 | 19,436 | 0.739 / 1.456 | 0.140 / 0.157 | 575.0 / 629.5 |
| qBittorrent 5.1.4 | 5 | 413 in 0.154 / 0.156 | 60,471 | 1.254 / 1.288 | 0.364 / 0.374 | 685.7 / 696.3 |
| Deno 2.8.3 | 3 | 413 in 0.286 / 0.294 | 123,680 | 2.389 / 2.470 | 0.672 / 0.721 | 782.8 / 800.8 |

| File | Next page ms | Search ms | Fresh detail s | Reused detail s |
|---|---|---|---|---|
| CPack 4.4.4 | 93.4 / 95.0 | 245.1 / 247.5 | 0.615 / 0.615 | 0.098 / 0.103 |
| qBittorrent 5.1.4 | 100.9 / 107.0 | 239.2 / 247.5 | 0.920 / 0.956 | 0.098 / 0.102 |
| Deno 2.8.3 | 93.3 / 93.9 | 244.5 / 247.0 | 1.354 / 1.798 | 0.100 / 0.105 |

| File | Bytes | Executable bytes | Share | SHA-256 |
|---|---|---|---|---|
| CPack 4.4.4 | 13,538,896 | 10,836,444 | 80.04% | `437f945bae36b3421b58fffe7472e128684616186f7f1ab816eec8e6e113acd0` |
| qBittorrent 5.1.4 | 42,179,072 | 23,458,092 | 55.62% | `3d46bbfc2eb76573981b8d698f22e0483f8afb04287c5d445b0d45cf65854fd7` |
| Deno 2.8.3 | 101,070,112 | 65,229,656 | 64.54% | `c5db43554211b07181bf92702789466d3403e450cffc09e123583f1c315063ec` |

## Trial design and resource limits

- **Host** · Windows x64, Ryzen 7 7800X3D, 67810459648 bytes RAM, Python 3.14.4, Capstone 5.0.9. Chromium 148.0.7778.96. Baseline `b8040a0`, final measurement `6ad39e8`. Identical inputs and user settings. SHA-256 checked before use. No analyzed program ran. Workers retained Windows AppContainer controls.
- **Cold** · Fresh server, browser and empty opt-in database. Timing starts when supplying the file to an open picker and ends at an enabled list after two animation frames. Hash reads primed the OS file cache and staged runtimes could be reused. Launch time and disk-cold performance are **not verified**.
- **Warm** · Reload in the same pair, resubmit identical bytes, verify a persistent cache hit. Stored worker timings describe the original analysis. After each successful final page, browse page two, search for row 65 by address, select the sole match and verify a nonempty listing. The 100 MiB selection at `0x1400133f0` showed 236 instructions.
- **Memory** · Sum resident bytes of the harness and descendants including Playwright, Chromium, server and workers at a target 20 ms interval. Sampling continued through search and detail in the final runs. Baseline sampling ended at the result or rejection. First-page peaks are also recorded in the final data. No denied samples in the final matrix. Shared pages may count twice and short peaks can escape sampling. No external Ghidra, Rizin or AI engine participated. Dedicated GPU memory is outside RSS.
- **Limits** · The 128 MiB upload ceiling and bounded initial traversal remain. Paged reviews lack comparison and complete incoming references. Partial decoding, indirect calls and unreferenced functions remain coverage risks.

### Cancellation

| Trial | UI ready s | Cleanup verified s | Peak MiB | Saved analyses / sessions / details |
|---|---|---|---|---|
| 1 | 0.20816 | 0.22322 | 635.2 | 0 / 0 / 0 |
| 2 | 0.15621 | 0.17818 | 632.7 | 0 / 0 / 0 |
| 3 | 0.20071 | 0.21688 | 635.1 | 0 / 0 / 0 |
| Median / worst | 0.20071 / 0.20816 | 0.21688 / 0.22322 | 635.1 / 635.2 | 0 / 0 / 0 |

Each cancel targeted an active 100 MiB analysis. Timing includes the click, worker exit, workspace removal, idle service, re-enabled controls and an availability probe returning the expected HTTP 415. Progress polling can lag worker transitions. Other cancellation points are **not verified**.

## Verification record

- The relevant Phase 2 gaps were independent discovery, boundary and reference coverage, stable evidence and cache identity, resource accuracy, responsiveness and workflow parity. The prior audit and skipped-test investigation were left intact.
- At `349aa51`, Windows pytest finished with 472 passed, 32 skipped and zero failures in 149.34 s. The measured application source is unchanged since that run. Five passes per version on the same 12 Phase 2 builds each matched 60/60 reference starts and names, with zero extras or misses, matching signatures and 496 instruction-byte checks. Both precision and recall changed by 0 percentage points. These are development references. Replay timings overlapped the suite.
- Function Lab and Northstar walkthroughs passed. A fresh process reopened 212 instruction rows at `0x142d7a120` without source bytes. [Earlier workflow results](benchmarks/phase-3a-workflows.json) cover ten historical sessions and comparison parity. Checkpoint 5 tested invalidation for contents, parser, adapter, settings, budgets and schema.
- [Checkpoint 7b CI](https://github.com/TRYINGTHINGSYO/exsoftware/actions/runs/49241765015) and [helper CI](https://github.com/TRYINGTHINGSYO/exsoftware/actions/runs/49361600094) passed. Final CI is **not verified** at commit time. Check the exact pushed SHA in [Actions](https://github.com/TRYINGTHINGSYO/exsoftware/actions?query=branch%3Acodex%2Fnext-generation-workstation) before closing.

[Checkpoint history](PHASE_3A_PROGRESS.md) · [Machine-readable measurements](benchmarks/phase-3a-after.json) · [Frozen inputs and baseline](benchmarks/phase-3a-before.json)

## Recommended Phase 3B work

1. Evaluate tail dispatch against held-out maps with internal branches as negative controls. Track new false positives alongside recovered dispatchers.
2. Obtain independent symbol-matched release builds from other compilers. Score starts, boundaries and references separately.
3. Independently test Windows network restrictions, later cancellation stages and true cold-start memory before broadening claims.

## Individual observations

Times are seconds to page or rejection, in trial order. Each RSS entry is that trial's peak in MiB. The machine-readable measurements retain full precision, first-page peaks and individual navigation and detail times.

### Controlled fixtures

| File | Mode | Trial seconds | Median / worst s | Peak MiB per trial | Median / worst MiB |
|---|---|---|---|---|---|
| 10 MiB | Before · cold | 2.103, 2.171, 2.256, 2.124, 2.169 | 2.169 / 2.256 | 736.8, 780.2, 811.0, 841.6, 855.7 | 811.0 / 855.7 |
| 10 MiB | Before · warm | 0.153, 0.170, 0.156, 0.173, 0.156 | 0.156 / 0.173 | 664.7, 699.8, 734.9, 744.9, 770.0 | 734.9 / 770.0 |
| 10 MiB | After · cold | 0.721, 0.708, 0.706, 0.725, 0.710 | 0.710 / 0.725 | 594.9, 595.5, 603.2, 612.9, 633.5 | 603.2 / 633.5 |
| 10 MiB | After · warm | 0.121, 0.122, 0.121, 0.127, 0.124 | 0.122 / 0.127 | 578.0, 577.6, 584.3, 584.2, 587.9 | 584.2 / 587.9 |
| 50 MiB | Before · cold · 413 | 0.203, 0.172, 0.187, 0.186, 0.222 | 0.187 / 0.222 | 713.1, 713.0, 712.7, 714.1, 712.9 | 713.0 / 714.1 |
| 50 MiB | After · cold | 1.154, 1.189, 1.140, 1.139, 1.138 | 1.140 / 1.189 | 707.7, 709.0, 716.5, 713.9, 722.1 | 713.9 / 722.1 |
| 50 MiB | After · warm | 0.371, 0.357, 0.356, 0.371, 0.356 | 0.357 / 0.371 | 688.9, 690.1, 696.3, 695.9, 700.1 | 695.9 / 700.1 |
| 100 MiB | Before · cold · 413 | 0.286, 0.289, 0.305 | 0.289 / 0.305 | 470.8, 477.0, 478.5 | 477.0 / 478.5 |
| 100 MiB | After · cold | 1.689, 1.670, 1.669 | 1.670 / 1.689 | 839.6, 837.5, 842.4 | 839.6 / 842.4 |
| 100 MiB | After · warm | 0.690, 0.688, 0.706 | 0.690 / 0.706 | 821.2, 820.5, 825.1 | 821.2 / 825.1 |

### Independent programs

| File | Mode | Trial seconds | Median / worst s | Peak MiB per trial | Median / worst MiB |
|---|---|---|---|---|---|
| CPack 4.4.4 | Before · cold | 2.002, 1.838, 1.833, 1.771, 1.771 | 1.833 / 2.002 | 618.1, 700.4, 683.1, 702.6, 722.3 | 700.4 / 722.3 |
| CPack 4.4.4 | Before · warm | 0.202, 0.171, 0.188, 0.179, 0.154 | 0.179 / 0.202 | 612.0, 671.5, 637.8, 672.1, 665.1 | 665.1 / 672.1 |
| CPack 4.4.4 | After · cold | 1.456, 0.739, 0.722, 0.723, 0.789 | 0.739 / 1.456 | 593.5, 600.1, 576.2, 560.9, 573.8 | 576.2 / 600.1 |
| CPack 4.4.4 | After · warm | 0.157, 0.139, 0.139, 0.140, 0.156 | 0.140 / 0.157 | 598.9, 572.2, 525.1, 629.5, 535.4 | 572.2 / 629.5 |
| qBittorrent 5.1.4 | Before · cold · 413 | 0.138, 0.154, 0.154, 0.156, 0.155 | 0.154 / 0.156 | 601.5, 607.8, 608.6, 613.5, 617.8 | 608.6 / 617.8 |
| qBittorrent 5.1.4 | After · cold | 1.238, 1.254, 1.222, 1.288, 1.272 | 1.254 / 1.288 | 678.7, 686.3, 685.1, 690.0, 696.3 | 686.3 / 696.3 |
| qBittorrent 5.1.4 | After · warm | 0.370, 0.364, 0.355, 0.374, 0.359 | 0.364 / 0.374 | 676.0, 680.3, 679.0, 687.2, 691.4 | 680.3 / 691.4 |
| Deno 2.8.3 | Before · cold · 413 | 0.286, 0.294, 0.274 | 0.286 / 0.294 | 623.2, 571.9, 574.4 | 574.4 / 623.2 |
| Deno 2.8.3 | After · cold | 2.470, 2.389, 1.888 | 2.389 / 2.470 | 795.7, 791.5, 800.8 | 795.7 / 800.8 |
| Deno 2.8.3 | After · warm | 0.721, 0.672, 0.640 | 0.672 / 0.721 | 768.4, 762.1, 774.0 | 768.4 / 774.0 |

### Reproduction

Use the PowerShell environment and frozen paths in [HANDOFF.md](../HANDOFF.md). From the repository root, use new output directories. The map check runs separately from timing.

```powershell
python tests/workstation/browser_cancel.py "$w/cancel-repeat" "$w/fixtures/100.exe.bin"
python tests/workstation/browser_large.py "$w/matrix-repeat" "$w/programs/cpack.bin" "$w/programs/qbittorrent.bin" "$w/programs/deno.bin" "$w/fixtures/10.exe.bin" "$w/fixtures/50.exe.bin" "$w/fixtures/100.exe.bin"
python tests/workstation/summarize_large.py "$w/matrix-repeat/trials.jsonl" "$w/summary-repeat.json"
python tests/workstation/map_difference.py "$w/fixtures" "$w/map-repeat"
```
