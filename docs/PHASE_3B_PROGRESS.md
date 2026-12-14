# Phase 3B progress

Branch `codex/next-generation-workstation`. Starting commit `621610d48812127df330f85a86c153ea253f07ba` matched the remote. Read the Phase 3A handoff, progress and delivered report. Earlier audits remain closed. Run `git log --oneline -- docs/PHASE_3B_PROGRESS.md` for checkpoint SHAs. Windows network verification stays degraded. Never execute an analyzed program.

## 1 · Release inputs

Selected the [Assimp CLI](https://github.com/assimp/assimp) at v5.4.2 and v5.4.3. Both unmodified revisions built with MSVC x64 and debug information. Linked the CLI target only, with the static library and zlib. Disabled tests, installation and the optional viewer, which needs a missing DirectX library. These are unoptimized builds. Earlier FlatBuffers candidates were under 5 MiB and excluded.

[Input manifest](benchmarks/phase-3b-inputs.json) records revision IDs, flags, file sizes and SHA-256 values. Both inputs passed the 10 MiB floor (13,501,440 and 13,523,456 bytes). Verified zero COFF symbols and exports, removed the debug directory and payloads from copies and verified unchanged executable bytes and other sections outside read-only data. Retained full PDBs, maps, sources, command logs and the source diff (123 files) in the local Phase 3B workspace, separate from the two .bin files. No analyzed image ran. No accuracy inference from symbols alone.

Next action — commit the reference population, outcome definitions, updated precision and recall gates and holdout protocol before comparison work.
