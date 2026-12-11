# Release gates and initial review

Starting revision 5ab8f3f includes the graph UI beyond upstream main. The review covered the 127 tracked files by inventory, with targeted code inspection and execution. This is an engineering review, not independent security certification. The restricted Windows baseline on Python 3.14.4 had 331 passes, 18 skips and two filesystem sentinel failures in 241.05 s. AppContainer startup failed there and Job-only fallback could not enforce file denial.

## In priority order

1. **HTTP boundary.** Arbitrary path reads, unrestricted bind, no caller authentication and unbounded multipart reads make the original API unsuitable even on shared desktops. Reject foreign peers, authorities and origins, require a private session, retire server paths and test oversized chunked requests before analysis.
2. **Worker integrity.** Preserve registry-only parent imports, validated bootstrap, Job limits, Landlock, slot extraction and weakest-worker reporting. Reject ambiguous and excessively nested JSON across all three protocols. Hash exactly the extracted bytes. Gate hostile use on independent denial probes, aggregate time/storage limits, cleanup under interruption and a reviewed fail-closed policy. A successful parser exit proves none of these.
3. **Update review.** Keep schema 1 intact. Compare two benign versions through library, CLI and UI. Separate changes in reported data from capability rules, preserve references and gaps, test identical inputs, duplicate members and partial results. Avoid volatile paths, timestamps of inspection and worker IDs as comparison keys.
4. **Delivery.** Bundle a relocatable interpreter because workers launch Python modules and stage selected packages. Require two matching builds, an offline clean Windows extraction and a timed first report under 60 seconds. Check dependency advisories, notices and owner licensing before distribution.
5. **Usability and validation.** Exercise keyboard and mobile layouts, both themes, search, exports and failed containment. Record real screenshots, parent coverage, timings and memory. Run Linux, Windows and macOS jobs and audit skipped assertions before support claims.

## Findings that affect interpretation

* PE exports and ELF sections are capped. Universal Mach-O inspects only the first slice in detail. Signature digest/CMS checks cannot establish OS trust. String indicators can be incidental. Entropy alone cannot identify packing.
* ZIP recursion has size, depth, count and ratio budgets. Listed stubs lack content identity. No general unpacking guarantee. OLE refinement is isolated. PDF, image and script parsers expose selected metadata or patterns and cannot establish runtime actions.
* Legacy sections duplicate graph run details in serialized reports. Composition deduplicates dependency names and can lose source distinctions. Large reports amplify parent memory and eager DOM rendering. Measure process-tree peaks before increasing any limits.
* Existing CI exercises two OS families. UI tests mostly check source strings. Dependency floors are open ended. No release pipeline, project license or clean installation evidence was present. The README contained a developer path.
* Future acceptance requires per-format accuracy corpora, schema validation of analyzer-specific details, sustained fuzzing, assistive technology review and independent platform containment verification. Track measured progress in the validation notes.
