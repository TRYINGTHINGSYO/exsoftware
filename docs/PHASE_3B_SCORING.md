# Phase 3B scoring protocol

Fixed before comparison development or baseline scoring. Apply the same rules to the independent program. Keep a record of any cases the evidence cannot resolve. Do not revise the rules after seeing scores.

## Reference population

The reference unit is a concrete function body emitted in the linked program, including linked libraries and compiler-generated functions. Use the full symbol build and retained source revision for each side. Record each unique entry once. Keep aliases associated with the same entry. Count discovery against all reference entries on each side, even if no pair or change label can be established. Retain unresolved cases in the coverage report. Do not substitute the discovered subset for the reference.

Establish identity independently of the matcher using debug identities, linkage, source context and version history. Check source differences for renames, moves, generated code and changes of arity. A changed address or a changed name alone does not establish a new function. Do not assume a missing symbol is a deletion. Mark conflicting identities unresolved. Retain correspondence evidence and the reason for each exclusion. Report unresolved totals and do not claim a complete accuracy result when the key is incomplete.

## Labels

- **Unchanged** means a one-to-one identity whose emitted instructions and non-address operands agree after accounting for proven placement and relocation changes. Padding between bodies is outside the function. Equality of measured code does not prove equivalent behavior.
- **Changed** means a one-to-one identity with an actual instruction or constant change. Count changed operations, registers, constants, branch destinations within the body and changes in the identity of a referenced target. Preserve numeric operands unless there is evidence they encode placement. A change only in absolute location, relative distance to the same target or relocation encoding does not qualify. Source edits alone do not prove a machine-code change.
- **Added** and **removed** require a confirmed new or retired identity in the linked program. An unmatched prediction, failed decode, discovery miss or absent address alone is insufficient.
- **Inlined**, **split** and **merged** are separate transformation categories. Require debug or source evidence for each. Record involved identities on each side. Do not force the relation into a one-to-one match or an addition/removal. Report unassessed transformations as not verified, never zero by default.
- **Ambiguous** indicates competing identities. **Uncertain** indicates inadequate evidence. Show these separately. A specific proposed match or class counts as a prediction even when low confidence. An explicit abstention with no proposal has no precision credit and still costs recall for a known reference case.

## Scoring and freeze

Use unique predicted pairs for matching. A changed prediction must have both endpoints correct and the correct label. Added and removed predictions must identify the correct endpoint on the corresponding side. Penalize duplicate assignments and wrong endpoints. Precision is correct predictions divided by all predictions for that metric. Recall is correct predictions divided by all relevant reference cases, including undiscovered functions. Report numerator, denominator and percentage. An empty denominator is undefined. Report each category separately and provide per-side discovery misses as counts and shares. Include the overlap between discovery misses and missed true changes without double counting.

Both matching and changed classification require at least 90% precision and 80% recall on each program. Report added and removed precision and recall without inventing a threshold. Keep hashes, maps, symbols, source diffs and reference labels out of matching decisions. No address, name, source path or answer-key identity may choose a match. Keep the evaluator separate. Freeze the matcher revision, all settings and budgets before examining the second program. No tuning on it.

## Measurement

Use three independent uncached trials and three paired cache-hit trials wherever caching exists. Time from supplying files to a usable comparison. Also report comparison-only time and cache scope. Use fresh state for cold trials and document OS cache effects. Sample the combined process tree through interaction and record sampling limitations. Retain failures and report each trial, median and worst. Targets are 300 seconds and less than 8 GB. For three cancellations time the request through worker exit, temporary workspace removal, service availability and responsive controls, with a two-second limit. Verify no partial comparison was saved. Treat incomplete trials as not verified.

Recheck the Phase 3A gates on the final application. Require hosted CI for the final pushed SHA. Keep Windows network verification degraded. Analyze stripped data only. Never launch an input or weaken worker isolation.
