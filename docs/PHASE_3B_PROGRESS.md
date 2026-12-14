# Phase 3B progress

Branch `codex/next-generation-workstation`. Starting commit `621610d48812127df330f85a86c153ea253f07ba` matched the remote. Read the Phase 3A handoff, progress and delivered report. Earlier audits remain closed. Run `git log --oneline -- docs/PHASE_3B_PROGRESS.md` for checkpoint SHAs. Windows network verification stays degraded. Never execute an analyzed program.

## 1 · Release inputs

Selected the [Assimp CLI](https://github.com/assimp/assimp) at v5.4.2 and v5.4.3. Both unmodified revisions built with MSVC x64 and debug information. Linked the CLI target only, with the static library and zlib. Disabled tests, installation and the optional viewer, which needs a missing DirectX library. These are unoptimized builds. Earlier FlatBuffers candidates were under 5 MiB and excluded.

[Input manifest](benchmarks/phase-3b-inputs.json) records revision IDs, flags, file sizes and SHA-256 values. Both inputs passed the 10 MiB floor (13,501,440 and 13,523,456 bytes). Verified zero COFF symbols and exports, removed the debug directory and payloads from copies and verified unchanged executable bytes and other sections outside read-only data. Retained full PDBs, maps, sources, command logs and the source diff (123 files) in the local Phase 3B workspace, separate from the two .bin files. No analyzed image ran. No accuracy inference from symbols alone.

Next action — commit the reference population, outcome definitions, updated precision and recall gates and holdout protocol before comparison work.

## 2 · Scoring contract

Inputs checkpoint `d163bc185c623d6c113768a79ab365908ffc7a1d`. [Scoring protocol](PHASE_3B_SCORING.md) written before comparison implementation or baseline scoring. Precision and recall gates are 90% and 80% respectively for both matching and changed functions. Unknown identities and unassessed transformations require explicit reporting. Discovery misses stay in the relevant denominators. Three trials per applicable cache state. Preserve Phase 3A gates.

Checked denominator examples including missed discoveries, false assignments, no predictions and the threshold boundary. No changes to the analyzer. Full reference labels and coverage remain not verified.

Next action — measure the existing workflow on the stripped pair and determine whether an established comparator can be used under its license and the required isolation.

## 3 · Baselines

Measured `e8e5be8a06f46893618bf339d097dbfc4281e9e4`. [Individual measurements and summary](benchmarks/phase-3b-baseline.json). Three cold/cached pairs per stripped file. All 12 opens passed page, search, selection and degraded-network checks. Function Lab showed 71,395 and 71,528 candidates. Compare was disabled in all 12. Median cold/cached first page was 0.874/0.190 s and 0.873/0.205 s. Highest combined sampled tree RSS was 640.7 MiB. There was no comparison, so function accuracy and comparison timings are not verified. The difference in candidate totals does not count additions.

[Git binary diff](https://git-scm.com/docs/git-diff) 2.50.1.windows.1 ran locally under [GPLv2 section 0](https://www.gnu.org/licenses/old-licenses/gpl-2.0.en.html). Three independent runs emitted the same 5,213,884-byte binary patch, median/worst 0.752/0.757 s. No application cache. This is a whole-file baseline only. No established function-level comparator was verified under the existing containment requirements.

Next action — resolve the scope of step 4 before implementing comparison. Keep the benchmark key separate and the second program untouched. No Phase 3B matching or comparison gate has passed.

## 4 · Bounded evidence import under the revised scope

Baseline checkpoint `3e813288ec9a04b9489c932e155f79a216c02e0e`. The revised request permits read-only provider integration in place of a new automatic matcher. [Provider formats, license review and isolation](PHASE_3B_PROVIDERS.md). Implemented a job-scoped import of BinDiff and Diaphora result summaries with parent validation. Neither external tool executes inside ExSoftware. Independent matching, change classification and a real Diaphora export remain not verified.

56 focused tests passed, including 18 importer tests. AppContainer read Google's published 99-row BinDiff fixture without truncation and both generated samples. These measurements concern format compatibility only. At the baseline checkpoint, separate comparisons of single-build discovery with each complete linker map found 15,793 of 87,188 starts absent in 5.4.2 and 15,840 of 87,368 in 5.4.3. No inference of cross-version identity. The previous Phase 3A rerun passed 52 browser observations, three cancellations, restart, Phase 2 replay, graph and 472 Windows tests with 32 skips. Repeat after the UI commit.

Next action — add searchable evidence review with bounded pagination, paired provider fields, uncertainty and cancellation. Verify in the real browser and retain the independent program for a future frozen matcher.

## 5 · Function Lab report review and freeze

Reader checkpoint `4b41174fc42b8bd92633345dca1b5548041d2743`. The review is separate from the two live binary slots. It displays reported names, addresses and supplied metadata side by side, searches 64-row pages, filters categories and flags uncertainty. It does not attach a report to a binary, decode paired instructions or produce change labels.

Chromium verified picker and drop, paging, address and name search, filters, literal markup, mobile width, malformed replacement, close and cancellation. Three actual clicks on live imports took 0.20583, 0.19788 and 0.20363 s through cleanup, idle probe and UI availability. Nine import measurements finished on the upstream BinDiff fixture and two generated schemas. [Timing and sampled RSS](benchmarks/phase-3b-import.json). JS syntax and browser harness lint passed.

Freeze the code and limits at this checkpoint for independent validation. No matching settings exist. Do not tune the reader after seeing the second program. Keep automatic matching metrics not verified.

Next action — check coexistence with independent release builds, rerun Phase 3A and the existing workflows, and verify hosted CI on the last pushed SHA.

## 6 · Independent compatibility check

Frozen application and tests at `13cce5afdb44bd4f92058ffbb781711d7a25545b`. No tuning after selection. [Independent data](benchmarks/phase-3b-independent.json) records pinned Windows AMD64 CTest 4.4.3 and 4.4.4 inputs from SHA-256-checked [CMake distributions](https://cmake.org/licensing/), hashes and all three cold/cached pairs per file. These are upstream builds with compiler settings and complete labels not verified.

All 12 observations passed opening, paging, searching, obtaining detail, viewing a separate BinDiff report, paging that report and restoring the exact earlier selection and search. The report was unrelated to the binaries by design. This checks separation and compatibility only. No program was executed. Baseline and holdout file timings are not comparison timings.

The revised evidence-review path is implemented. Automated pairing, actual change counts, added/removed classifications, inlined/split/merged relations, paired code inspection and the original two-program matching and change accuracy gates remain unsupported or not verified. Do not derive those values from row counts, unmatched labels or similarity scores. Windows network verification remains degraded.

Next action — collect the Phase 3A matrix, restart, replay and walkthrough reruns on the frozen application. Verify the Windows suite and Source checks on the exact final pushed SHA. Record the conclusions and outstanding limits in the delivered report. At commit time these final results are not verified.
