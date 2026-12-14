# Function Lab · experimental source build

This development branch adds a local static workspace to ExSoftware. The published 0.6.0 package does not include it. Ordinary inspection and comparison still use the original registry and v1 reports. Treat the Windows network check as degraded. Use independently isolated environments for data that requires network separation.

## Start on Windows

Use a standard account, Python 3.11 or newer, and a fresh checkout of this branch. An initial dependency installation needs access to packages. After installation the app runs offline.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[workstation]"
.\.venv\Scripts\python.exe -m exsoftware serve --port 0
```

If the current Python already has the dependencies, open **Start Function Lab.cmd**. The launcher prefers a local .venv. Keep the console and its private URL private. Choose **Function Lab** in the sidebar.

1. Select **Open binary**. Choose a PE or ELF file with its optional matching Ghidra JSON export in the same picker. You can also attach JSON later using **Import evidence**. The service never launches the submitted program.
2. Pick a function, search by instruction text or address and select an instruction for its file offset, bytes and stable ID. **Calls** follows direct targets and incoming references. **Control flow** groups instructions into blocks with navigable outgoing edges. **Hex** covers decoded instructions. **Symbols** lists recorded imports and exports.
3. Select **Compare binary** and choose the second build and optional JSON export. Compare uses unique exports or symbols within the same architecture. Markers identify byte changes at a relative position. Check ambiguous cases manually. Use **Swap sides** to inspect unmatched functions. To attach an export to the second build after opening, make it primary first.
4. Select **Save evidence locally** before opening to retain decoded bytes, engines, settings, sidecar text, references and snapshots in the SQLite database at `~/.exsoftware/reviews/review-v1.sqlite3`. Override the directory with `EXSOFTWARE_REVIEW_DIR` before launch. No original file is stored wholesale. The database is plaintext. Protect it like source code. **Saved reviews** reopens recent single-build sessions. Reopen the first session and select the other build again to compare. The ordinary clear-history action only clears the original in-memory history.
5. The local explanation control under an instruction requires a saved review, a separately installed local Ollama service at 127.0.0.1 port 11434 and locally installed qwen3.5:4b. Set OLLAMA_NO_CLOUD=1 for the server. Both sides must be saved and uniquely matched to request a change summary. Up to 24 instructions per side are sent only on request. A single-function explanation samples entry, exit and distributed control-flow rows, including known direct call target labels when available. The displayed evidence coverage distinguishes sampled instructions from the decoded listing and flags partial decoding. Samples may omit important logic; labels are not proof of purpose. Two-build explanations retain the previous initial-row input. Pseudocode, API references and strings are not yet supplied to the model. CPU is the default. Partial GPU requests 12 layers, with actual allocation determined by Ollama. No automatic downloads. Click a cited address to verify each interpretation. The model can misread valid evidence.

## Review a comparison report

Choose **Open comparison report** in Function Lab or drop a saved BinDiff or Diaphora result database onto that button. Use a closed, standalone SQLite file up to 4 MiB. The view is separate from your binary review. It requires no source, symbols, build identifiers or installed comparison tools.

Search either address, either name or a supplied description. Filter by the provider's category or the review status. Select a row to inspect the two reported endpoints. **Close report** discards the imported fields and returns to the previous review. Reports are never added to the saved evidence store. Cancel stops the current import and keeps the previous report available.

The rows come from the external report. ExSoftware neither creates matches nor determines which instructions changed. There is no linked disassembly in this view. A ratio is distinct from a confidence score. Ambiguous endpoints, missing metadata, partial imports and unmatched rows require independent review. See [formats, licenses, limits and isolation](PHASE_3B_PROVIDERS.md).

## Large reviews

Open the binary as usual. Larger indexes show at most 64 candidates per page. Search by name or hexadecimal address across the entire recovered index. Select a candidate to request its instructions from a fresh contained worker. Page and search do not launch workers. The service retains at most two live paged views. Expired views require reopening. Instruction-text search, unique-name comparison and local explanations require a fully loaded review.

The index is a snapshot. Discovery uses executable mappings, available symbols, x64 PE unwind records and calls from the initial traversal. It merges verified contiguous chained ranges, omits ambiguous fragments and cannot reliably find leaf functions without metadata. Declared sizes are hints. The preview decodes at most three functions and 1,800 instructions when there are more than 1,024 initial seeds. Smaller sets that fit the eager budget retain comparison and instruction-text search. Sparse programs keep the eager traversal budget. Index limits are 262,144 candidates and 786,432 unwind records. Worker output remains bounded. Results disclose gaps, uncertain boundaries and incomplete traversal. Selected details do not silently change the discovery snapshot. Incoming references in large reviews cover decoded functions on the current page only.

### Progress and cancellation

During an upload or a fresh decode, **Cancel** targets only the current request. The parent reports stages, elapsed time and sampled server and child RSS. Counts can lag by one refresh. Cancellation checks run during upload, runtime preparation, worker polling and result validation. The worker is terminated through its existing process controls. The request finishes after cleanup. A short final commit cannot be interrupted. A completed analysis may remain saved if a later detail request is cancelled.

### Reopening and reuse

With saving enabled, SQLite stores a checked index, preview and any subsequently decoded selections. Saved details are shared across sessions of the same run, including sessions with new sidecars. Select a row marked **Saved detail** to inspect it without the original. Open the same file with saving enabled to add new detail. Each run allows 2,048 extra listings and 256 MiB of additional evidence, up to 2 MiB per listing. At the limit, the current listing displays a warning and earlier evidence stays available.

The reuse key covers the binary SHA-256, adapter, Capstone version and package fingerprint, PE and ELF parser versions, Python, platform, application fingerprint, budgets and schema versions. Renaming a file preserves a hit. Changing a key component starts a separate analysis. Reopening historical evidence does not require the current decoder to match. Original worker controls describe the original observation only. Checksums detect accidental corruption and do not authenticate a database against a malicious writer.

## Ghidra headless adapter

The app cannot run a JVM and native decompiler inside the one-process analyzer policy. In a separate, appropriately isolated analysis environment, use Ghidra 12.2 with 64-bit JDK 25 and this repository’s `integrations/ghidra/ExportReview.java`. For the self-built fixture, create an empty scratch project directory and run this example from the checkout with absolute paths for the three variables.

```powershell
$scriptDir = (Resolve-Path .\integrations\ghidra).Path
& "$ghidra\support\analyzeHeadless.bat" $scratch Pricing -import "$samples\checkout-x86_64-v1.exe" -analysisTimeoutPerFile 45 -scriptPath $scriptDir -postScript ExportReview.java "$samples\checkout-x86_64-v1.exe.ghidra.json" -deleteProject
```

Use a disposable project name and a new output path. The script exports at most 512 functions, bounds individual decompilation time and limits the output to 4 MiB. A matching SHA-256 and virtual address bind code to the selected build. A digest does not authenticate an export. External isolation is unknown. Unmatched or failed decompilations have no pseudocode. Only the bounded JSON is imported through a contained worker.

## Haxy bridge

The matching Haxy branch supports `python -m htmai.app --repo demo git-export EVIDENCE_ID citation.json` after indexing. Import a selected citation in Function Lab. The reader checks the excerpt checksum and recalculates the ID from historical coordinates and text. User-selected source context is unverified as a build relation. A new attachment creates a new saved session if saving was enabled. Replacing evidence leaves prior saved sessions intact.

## Limits and validation

- Windows x64 host exercised with little-endian x86, x86-64 and ARM64 targets, PE and linked ELF. No support claim for other hosts. Symbols, exports, entry points, x64 PE unwind metadata and direct calls provide candidate starts. Stripped programs, indirect branches, thunks, overlapping code and data, dynamic linking, unusual calling conventions and compiler transforms limit results. No emulation or comprehensive indirect-call recovery.
- A binary is limited to 128 MiB in Function Lab. The separate eager review response allows up to 2,048 functions, 16,384 instructions and 2,048 instructions per function. Reported sizes count decoded bytes. Results mark gaps and partial traversal. Worker ceilings are one process, 30 seconds, 1 GiB memory, 8 MiB response and the existing workspace and stream limits. An optional engine failure never enables in-process decoding.
- Cached runs are specific to content, adapter, staged package fingerprints, interpreter, parser versions and limits. Original control records reflect the saved run. A cache hit does not run a new control test. Function and instruction IDs include the whole binary digest, so cross-version matches remain distinct.
- `python tests/workstation/build_samples.py PATH_TO_ZIG NEW_FOLDER` builds the synthetic fixtures. `python tests/workstation/profile_pair.py` measures overlapping parent intervals. Run `python -m pytest -q` with the dev extra. The optional browser check requires Playwright and Chromium or Edge, the synthetic PE pair and their matching sidecars. Run `python tests/workstation/browser.py SAMPLE_FOLDER`. The standalone measurement harness is only for the controlled fixture directory with matching reference exports. It invokes Rizin externally, outside application containment. Never point it at third-party samples.
- Code license is Apache-2.0. The source distribution excludes third-party engines, models, compiler and runtime binaries. [Capstone](https://github.com/capstone-engine/capstone/tree/5.0.9) requires its BSD notices and applicable LLVM terms. [psutil](https://github.com/giampaolo/psutil) carries BSD terms. Review notices for [Ghidra](https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.2_build), its JDK and dependent components before any bundled release. [Rizin](https://github.com/rizinorg/rizin/tree/v0.9.1) is only a benchmark comparator. See its COPYING, COPYING.LESSER and component licenses. [Ollama](https://github.com/ollama/ollama/blob/main/LICENSE) and [model weights](https://huggingface.co/Qwen/Qwen3.5-4B) are separate installations. No existing beta distribution review covers this new build.
