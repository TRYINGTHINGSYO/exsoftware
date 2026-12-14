# Changelog

## v0.6.0

### Reliability and security

- Require a new CLI report output path and create reports exclusively, preserving existing files and links. Return a nonzero result for failed analysis while retaining report diagnostics when available.
- Use private per-user worker directories with ownership or ACL checks before staging input.
- Check the Landlock ABI before launching Linux parser workers and deny process signaling in the supported seccomp policy.
- Keep synthetic fault-injection fixtures out of the portable ZIP and wheel. Expand malformed-input and containment regressions.
- Shorten text comparison reports and identify direct shell download pipelines as evidence for capability inferences.

### Inspection and comparison

- Reduced redundant work during comparisons while retaining contained worker verification.
- Added path-independent WSL validation and both HTTP clients needed across the supported Starlette test versions.

- Added nested archive path comparison with explicit states for changed content, one-sided listings, and ambiguous records.
- Kept dependency deltas tied to source artifacts and removed differences caused solely by moved string offsets.
- Streamed string extraction with bounded retained samples and resilient URL parsing.
- Added the Northstar walkthrough, captured browser views, and a reproducible benchmark.

- Added local two-version comparison with hashes, recorded structural changes, inferred capabilities and coverage.
- Restricted HTTP access to authenticated loopback sessions, bounded multipart reads, and retired server-side path analysis.
- Validated worker JSON, anchored hashes in the parent and fixed Windows runtime publishing and Unix venv imports.
- Required AppContainer and Job Object controls before Windows worker startup.
- Added responsive browser review, evidence navigation, and report downloads.

### Windows distribution

- Ship an unsigned Windows x64 portable ZIP. Install the Microsoft x64 Visual C++ v14 Redistributable separately.
- Correct Windows workspace SID alias comparisons in `834b246`. Both guest smoke tests passed. Only the earlier `8470917` ZIP completed all 16 cross-guest WFP cases. The runtime network state remained `degraded`. [Installation](docs/INSTALL.md) · [Verification scope](docs/SECURITY_LIMITATIONS.md)

## Unreleased archive and investigation updates

- ZIP previews read a bounded prefix of the selected entry, including duplicate names. Prefixes do not prove CRC integrity.
- TAR listing stops after 400 rows and one lookahead. Both formats flag truncated listings.
- Investigation tables support paging and open the page of a referenced result.
- Next steps include independent cross-guest verification in issue #16 and review of signing and build attestations.
