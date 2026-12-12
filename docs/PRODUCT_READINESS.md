# Product readiness

**The [v0.6.0 beta](BETA_DISTRIBUTION.md) is for evaluation. Stable distribution remains on hold.**

The developed workflow answers a concrete question. Compare an old distribution with an update, follow changed entries to their nested archive paths, and inspect the dependency and other evidence that changed. Capability inferences and missing coverage stay visible alongside those differences.

## What has been demonstrated

- The reproducible [Northstar example](../examples/WALKTHROUGH.md) produces five archive path changes, preserves the unchanged app entry, and attaches the new Python socket import to its nested source. The two inspection exports retain the corresponding graph IDs.
- Moved string offsets alone no longer create value changes. Malformed URL-like literals stay in the report without aborting the strings analyzer or inventing a hostname. Strings are sampled with bounded retained lists and explicit indicator limits.
- The [workspace gallery](WORKSPACE.md) shows live analysis of the Northstar fixtures. The packaged browser workflow passed in Chromium, including eight automated axe-core checks across dark and light views. A focused NVDA and Chromium check included manual heading navigation. Broader assistive technology coverage remains open.
- The browser shows the version identity and archive paths first. Expanding a large evidence group creates 20 rows per side at a time. The browser test exercised file selection, drag-and-drop, path filtering, deferred evidence, export, keyboard navigation, and five viewport sizes.
- The full regression suites passed on Windows and Ubuntu under WSL2 with platform skips. The [preview validation record](DEVELOPMENT_PREVIEW.md) gives the exact totals.
- Competitive review identified a useful starting role alongside [specialist analysis tools](TOOLS.md). The difference is the packaging of file changes, evidence and limits in a single local workflow. There is no measured accuracy or format-coverage lead over those products.

## What still blocks release

- **Containment and distribution.** The existing [release gates](RELEASE_READINESS.md) are unchanged. Network reporting remains conservative. The comparison reuses completed results within a single operation. The candidate passed local Windows and WSL regressions. Routed peer network verification requires a private test network that is currently unavailable.
- **Breadth of evidence.** The polished demo is a small controlled ZIP pair. PE, ELF and Mach-O are covered by the existing analyzer fixtures, but a larger redistributable corpus and an independent review of comparison accuracy are still due. Archive listing limits, duplicate names and parser failures can still leave unknowns.
- **Scale and accessibility.** The [benchmarks](BENCHMARKS.md) cover bounded string retention and a small end-to-end update review. The quiet run showed 36% lower median sampled memory for strings and a 31.252-second median Northstar ZIP comparison. Large archives and adversarial formats need wider latency and resource testing. Chromium smoke coverage does not establish screen-reader support or full keyboard accessibility.
- **Release artifact.** The unsigned QA ZIP matched across two local builds and passed host and clean guest smoke tests. See the [development preview preflight](DEVELOPMENT_PREVIEW.md) for test results and containment scope. See [source rights and notices](SOURCE_RIGHTS.md) and the [distribution gates](RELEASE_READINESS.md).

The local QA ZIP remains unsigned and requires separate distribution approval.
