# Phase 3B · Saved comparison evidence

The integration reviews reports produced elsewhere. It reads neither the source project nor any symbol file. It does not execute programs, launch external engines or run a matcher. A report can be fabricated. Its SHA-256 identifies the uploaded bytes only. It cannot authenticate a provider or bind the results to an open binary.

## Provider assessment

| Provider | License and dependencies | Supported evidence |
|---|---|---|
| [BinDiff](https://github.com/google/bindiff) | The repository uses [Apache 2.0](https://github.com/google/bindiff/blob/main/LICENSE). The engine consumes disassembler exports. [Host integrations](https://github.com/google/bindiff/blob/main/docs/disassemblers.md) have separate dependencies and terms. | Read the [SQLite function table](https://github.com/google/bindiff/blob/1f0db7e6ed3087de66f327cd21c0c59d72f7fd05/database_writer.cc) with two addresses, optional names, similarity and confidence. No inference of unmatched functions. |
| [Diaphora](https://github.com/joxeankoret/diaphora) | [AGPLv3](https://github.com/joxeankoret/diaphora/blob/master/LICENSE). The publisher also offers commercial licensing. The [documented workflow](https://github.com/joxeankoret/diaphora/wiki/How-can-I-automate-the-diffing-process%3F) uses separate exports and produces a saved results database. | Read the [results and unmatched tables](https://github.com/joxeankoret/diaphora/blob/fcd7bdffb05b91951b5b56a5fb368b52964354f5/diaphora.py#L2161-L2211). Preserve reported categories, ratios, endpoint node counts and descriptions. A ratio is not a confidence probability. |

These are independently written readers of selected data fields. No provider code, host or sample database is bundled. No redistribution or linking clearance is claimed. The published table layouts are implementation references. Compatibility with other revisions is not verified.

ExSoftware does not stage or authorize these external toolchains inside the existing single-process worker. Automated identification of changed functions across arbitrary stripped targets is outside this implementation. The supported operation starts with a user-supplied result database. No build-generated identifier is required.

## Containment and limits

- Import a closed, single-file SQLite snapshot up to 4 MiB. WAL snapshots, attachments, views, triggers, virtual tables and unsupported schemas are rejected. Configuration paths are never followed. No SQLite file is opened from a supplied path. Python's [in-memory SQLite deserialization](https://docs.python.org/3/library/sqlite3.html#sqlite3.Connection.deserialize) must be available in the worker.
- Only the isolated worker reads SQLite. Fixed read-only queries, restricted authorizer, disabled trusted schema, resource limits and an instruction callback bound the work. The existing process, memory, wall-time, wire, cleanup and cancellation checks still apply. Windows network verification remains degraded.
- Return at most 8,192 rows and 3 MiB of encoded row data within the 8 MiB worker response. The shorter limit wins. Results beyond the cap are omitted with an explicit partial flag. Diaphora paired rows precede unmatched rows. Fields are bounded to 180 characters for display. Oversized or malformed fields can reject a document.
- A second validation pass checks the returned data and flags multi-matches and repeated endpoints within the imported portion. Unmatched endpoints do not establish additions or removals. Neither equal scores nor identical instructions prove equivalent behavior. The original databases are never edited. Imports are transient and independent of saved binary reviews.
- The reader accepted 99 rows from Google's [legacy test snapshot](https://github.com/google/bindiff/blob/1f0db7e6ed3087de66f327cd21c0c59d72f7fd05/fixtures/insider/insider_gcc_vs_insider_lcc.BinDiff) (SHA-256 `3a45be5ee7fa8ee9c01d941c01d2b64bf3ed7e97a419438028ae4ec17a016317`). Named BinDiff and Diaphora schema tests use constructed, non-operational result files. Real Diaphora output is not verified.
