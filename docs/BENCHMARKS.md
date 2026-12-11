# Product benchmarks

Run from an editable install and install the optional sampling dependency. The command measures this checkout. To compare with another available revision of the strings analyzer, supply a trusted local Git ref with `--baseline-revision`.

```sh
python -m pip install -e . psutil
python tests/product_benchmark.py
```

The runner makes two measurements.

- **Strings analyzer.** A separate Python process analyzes 24,000 benign URL-bearing lines totaling 1,128,000 bytes. Five runs of each implementation alternate order. When requested, the baseline loads the strings analyzer from the specified local Git revision. The saved captures include a historical baseline whose source is outside this snapshot. The runner checks the total string and pattern counts and the retained sample size. It measures the algorithm directly to separate the memory change from Windows AppContainer startup.
- **ZIP update review.** Three full CLI comparisons of the two Northstar archives run through the configured parser containment. The runner checks worker completion and the expected changed nested member. Its time includes process startup, static analysis, comparison and JSON output.

The runner samples resident memory every 20 ms. Shared pages may count more than once across a process tree, and short-lived memory peaks can be missed. These fixtures are deliberately small or repetitive. They establish no latency or memory guarantee for large packages or adversarial inputs.

## Measured results

Windows 11 build 26300, Python 3.14.4, 16 logical CPUs and 64,669 MiB visible RAM. See the recorded runs for per-trial data. The original measurement overlapped with the regression suite. It is retained for context rather than used as a latency baseline.

| Workload | Median wall time | Median analyzer time | Median sampled peak RSS |
| --- | ---: | ---: | ---: |
| Strings baseline | 1.094 s | 0.804 s | 46.87 MiB |
| Strings with bounded retention | 1.107 s | 0.831 s | 30.16 MiB |
| Full Northstar ZIP comparison | 31.252 s | — | 182.55 MiB |

For the string fixture, median sampled memory was **36% lower** and median time inside the analyzer was **3.4% higher**. This is a memory improvement on this workload. It does not establish a speedup. The nested comparison took 31.101 to 34.552 seconds over three runs and emitted 34,603 bytes of JSON each time. End-to-end latency remains a product issue even for this small archive pair.

## Profile of the 31.252-second benchmark

The accompanying Northstar inspection captures on Windows record 49 workers per version, including 47 analyzers and two ZIP brokers. Run `python tests/product_benchmark.py --recorded-profile` to reproduce the [capture breakdown](benchmarks/windows-baseline-profile.json).

| Captured analyzer timing | Before | After |
| --- | ---: | ---: |
| Sum of worker times measured by the parent | 45.536 s | 53.924 s |
| Sum of timings reported by the child analyzers | 0.489 s | 0.557 s |
| Sum of the longest parent-side analyzer per artifact | 7.148 s | 8.513 s |

Analyzer processes overlap, so worker times cannot be added to obtain total wall time. The profile uses separate saved inspections rather than tracing the exact benchmark trials. The gap points to cost outside child analyzer timing. Parent-side timings include workspace setup, interpreter staging and launch, startup, and response handling. The captures do not attribute time to individual operations within this interval.

The new code computes the analyzed-buffer hashes once, uses SHA-256 alone for child input verification, snapshots filesystem metadata only when requested, and computes the staged application fingerprint once per Windows launch. CLI and HTTP comparison serialize only the report fields they consume. Per-comparison reuse is limited to 128 results and a 4 MiB payload budget. An exact archive match can reuse validated extraction. Eligible members require a matching parent-computed content hash, name, identity, depth, and analyzer version and limits. Changed archives still go through contained extraction. In the Northstar pair, `app.py` and `plugins/healthcheck.zip > README.txt` have matching SHA-256 values on both sides and are candidates for analyzer reuse. No result persists between comparisons. Errors, failed cleanup, and incomplete archive extraction are ineligible for reuse. A longer-lived cache would need explicit compatibility, retention, and invalidation rules for results and isolation evidence.

The maintainer later validated the comparison in a normal Windows environment. In five trials, the median improved from **16.8604 s** to **13.5555 s**, a **19.6% reduction**. This is a separate run from the 31.252-second capture above. The sub-10-second target remains open. See [preview validation](DEVELOPMENT_PREVIEW.md) for the environment and scope.

Raw results are available for the [quiet run](benchmarks/windows-quiet.json) and the [run during regression testing](benchmarks/windows-during-regression.json).
