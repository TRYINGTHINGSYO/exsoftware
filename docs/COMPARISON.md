# Version comparison

`launched_worker_count` counts workers started for that side. `reused_worker_count` counts results obtained under containment earlier in the same comparison. `worker_count` includes both as well as launch failures. Reused records keep the original mechanism and capabilities in the conservative aggregate. Previously exported comparisons can omit the newer counts.

Use the local browser’s comparison form, the CLI’s `compare` command, or the [loopback API](API.md). Each side passes through the same static inspection pipeline.

## Reading a comparison

- **Identity** shows whether available full-file SHA-256 values match. A prefix-limited inspection leaves identity unverified.
- **Archive paths** use the full sequence of containers and member names. A path with one extracted entry on each side can establish a byte change when the SHA-256 values differ. Duplicate names and unextracted entries can establish differences in the records. Their payload correspondence remains uncertain. One-sided listings describe evidence in the current reports.
- **Dependencies** come from individual graph relationships and retain their source location. Shared content can appear at multiple paths. The report shows one representative path, the count of paths, and a digest of the complete recorded path set.
- **Strings** compare recorded values, including their encoding where available. Byte offsets and source evidence remain in the per-file inspection. Moving an otherwise identical string does not create a value change. Caps on stored strings and indicators are disclosed for sampled comparisons.
- **Capability differences** are inferences. Read the rule statement, confidence, and source alongside deterministic details such as import records and archive hashes.

The browser loads changed evidence groups when expanded and renders up to 20 records per side at a time. Archive path filtering and pagination affect presentation only. JSON and text exports still contain the complete recorded differences.

## Data format and limits

Comparison JSON uses `schema: exsoftware.comparison` and version 1. The top-level `before`, `after`, and `changes` fields remain. The additive `summary` contains identity, size delta and group counts. The additive `archive_changes` groups versioned records by nested path. `changes[].before[]` and `changes[].after[]` still carry a value, count and references. Dependency values now carry named fields for the name, relationship and source. These group-specific values are not uniform across analyzers.

Archive path expansion is limited to 512 occurrences and a depth of 32 during comparison. A cap adds a gap to the side’s evidence. The extraction limits and worker isolation described in [the security model](SECURITY_MODEL.md) remain in force.

References resolve within the matching side’s inspection graph. Keep both source inspections for a shareable, verifiable handoff. See [the Northstar walkthrough](../examples/WALKTHROUGH.md) for a complete example.
