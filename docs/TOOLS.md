# Where ExSoftware fits

ExSoftware is built for the first review of a software update. Give it the previous and new files, trace changes inside supported ZIP paths, and see whether the recorded dependencies or capability clues changed. Keep the data local and export the evidence for a second review. The [Northstar walkthrough](../examples/WALKTHROUGH.md) demonstrates this workflow without third-party samples.

## Choose by question

- **What format, compiler, or packer might this be?** Detect It Easy supports format-aware signatures and advanced heuristics. Use it when identification or an unfamiliar packer is the main question. [Detect It Easy documentation](https://github.com/horsicq/Detect-It-Easy).
- **Which Windows executable indicators stand out?** PEStudio specializes in the initial assessment of Windows binaries. Use it for a deeper Windows-focused view once a comparison identifies the PE you care about. [PEStudio](https://www.winitor.com/).
- **What executable capability can a rule support?** capa uses features and rules to identify capabilities in executable files. ExSoftware’s current capability clues have a smaller scope. Use capa when you need instruction- or function-level evidence. [capa](https://github.com/mandiant/capa).
- **Does a known pattern occur in this collection?** YARA applies rules based on text and binary patterns. Use it for repeatable matching across many specimens when you know what to look for. [YARA documentation](https://yara.readthedocs.io/en/stable/).
- **Which functions or data changed in a binary?** Ghidra’s Version Tracking matches code and data between binaries and supports analyst review of those matches. An ExSoftware report can help you choose the files to import. [Ghidra Version Tracking](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/VersionTracking/src/main/help/help/topics/VersionTrackingPlugin/Version_Tracking_Intro.html).
- **Which recursive differences explain a reproducible-build mismatch?** diffoscope recursively unpacks many formats and transforms their contents into comparable representations. Use it for deep structural differences across supported packages and directories. ExSoftware’s narrower workflow pairs a nested ZIP inventory with changed imports, inference provenance, and analysis gaps. [diffoscope](https://diffoscope.org/).

This comparison is based on the projects’ documentation. It does not establish a speed, detection, accuracy, or coverage lead. The demonstrated advantage is the workflow: identify the changed package path, see the dependency or other evidence in that path, and keep the inference and analysis limits alongside the observation.
