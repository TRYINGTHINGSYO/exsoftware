# Practical software understanding

## First checkpoint

Base: `883d40cc672a5306116ab35b5d97f227477008c1`.

- Removed the single-input/return-value assumption from single-function explanations.
- Select bounded instruction evidence from entry, exit and distributed control flow; provide known direct call target labels and show sample/decoder coverage.
- Preserve the previous comparison input, instruction citation mapping, loopback-only model access, model settings, and analyzer containment.
- Added focused mocked model tests. Local isolated harness: six checks passed (four selection checks and two payload/citation checks with mocked storage/model). Full repository tests, Windows browser, and live Ollama evaluation were not run in that harness.

This is an input-quality change, not evidence of improved model accuracy. Pseudocode, function-level API/string evidence, configurable models, suggested names, software overview, and automatic Ghidra execution remain pending. Windows network verification remains degraded. Do not weaken isolation.

Next: evaluate actual single-function answers against held-out reference source on the user's Windows machine, then add provenance-aware pseudocode context. Do not declare acceptance without real explanations and documented errors.
