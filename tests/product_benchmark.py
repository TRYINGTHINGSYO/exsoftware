"""Reproduce measured strings and ZIP-update performance with benign data.

Run from an editable install. Optional baseline is a trusted local Git revision.
"""
import argparse
import importlib.util
import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

import psutil


ROOT = Path(__file__).resolve().parents[1]
STRING_LINES = 24_000
SAMPLE_INTERVAL = 0.02


def string_worker(source):
    from exsoftware.analyzers.strings import StringsAnalyzer
    from exsoftware.context import load_from_bytes

    if source:
        spec = importlib.util.spec_from_file_location("exsoftware.analyzers.baseline_strings", source)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        StringsAnalyzer = module.StringsAnalyzer
    line = b"https://example.test/manifest.json udp context\n"
    ctx = load_from_bytes(line * STRING_LINES, name="fixture.txt")
    started = time.perf_counter()
    report = StringsAnalyzer().analyze(ctx).details
    elapsed = time.perf_counter() - started
    assert report["ascii_count"] == STRING_LINES and report["stored_count"] == 800
    assert report["pattern_hit_counts"]["http-url"] == STRING_LINES
    print(json.dumps({"analyzer_seconds": elapsed, "fixture_bytes": ctx.size}))


def measure(command, outfile):
    started = time.perf_counter()
    peak = 0
    with outfile.open("wb") as stream:
        child = subprocess.Popen(command, cwd=ROOT, stdout=stream)
        try:
            while child.poll() is None:
                try:
                    proc = psutil.Process(child.pid)
                    tree = [proc, *proc.children(recursive=True)]
                except psutil.NoSuchProcess:
                    break
                total = 0
                for item in tree:
                    try:
                        total += item.memory_info().rss
                    except psutil.NoSuchProcess:
                        continue
                peak = max(peak, total)
                time.sleep(SAMPLE_INTERVAL)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
    code = child.wait()
    if code:
        raise subprocess.CalledProcessError(code, command)
    if not peak:
        raise RuntimeError("No memory sample captured")
    return {"wall_seconds": round(time.perf_counter() - started, 3),
            "sampled_tree_rss_mib": round(peak / 2**20, 2)}


def aggregate(runs):
    return {"runs": runs,
            "median_wall_seconds": statistics.median(row["wall_seconds"] for row in runs),
            "median_tree_rss_mib": statistics.median(row["sampled_tree_rss_mib"] for row in runs)}


def recorded_profile():
    """Summarize trusted checked-in captures from the baseline ZIP pair."""
    rows = []
    for path in sorted((ROOT / "examples" / "reports").glob("northstar-*.inspection.json")):
        report = json.loads(path.read_bytes())
        runs = [run for run in report["analyzer_runs"] if run["status"] == "completed"]
        isolation = report["limits"]["isolation"]
        per_artifact = defaultdict(list)
        for run in runs:
            per_artifact[run["artifact_id"]].append(run["duration_ms"])
        rows.append({
            "report": path.name,
            "worker_count": isolation["worker_count"],
            "completed_analyzer_count": len(runs),
            "analyzer_launches": dict(sorted(Counter(run["analyzer_id"] for run in runs).items())),
            "parent_analyzer_elapsed_sum_seconds": round(sum(run["duration_ms"] for run in runs) / 1000, 3),
            "child_analyzer_elapsed_sum_seconds": round(
                sum(run["details"]["child_duration_ms"] for run in runs) / 1000, 3),
            "sum_of_longest_analyzer_per_artifact_seconds": round(
                sum(max(durations) for durations in per_artifact.values()) / 1000, 3),
        })
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-revision", help="Optional trusted local Git revision for strings")
    parser.add_argument("--recorded-profile", action="store_true", help="Profile the checked-in ZIP captures")
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--zip-repeat", type=int, default=3)
    parser.add_argument("--strings-worker", nargs="?", const="")
    args = parser.parse_args()
    if args.recorded_profile:
        print(json.dumps(recorded_profile(), indent=2))
        return
    if args.strings_worker is not None:
        string_worker(args.strings_worker)
        return
    if min(args.repeat, args.zip_repeat) < 1:
        parser.error("repeat counts must be positive")
    report = {"platform": platform.platform(), "python": platform.python_version(),
              "logical_cpus": psutil.cpu_count(), "visible_ram_mib": psutil.virtual_memory().total // 2**20,
              "rss_sample_seconds": SAMPLE_INTERVAL}
    with tempfile.TemporaryDirectory() as folder:
        output = Path(folder)
        baseline = None
        if args.baseline_revision:
            baseline = output / "baseline_strings.py"
            source = subprocess.check_output(
                ["git", "show", args.baseline_revision + ":src/exsoftware/analyzers/strings.py"], cwd=ROOT)
            baseline.write_bytes(source)
            report["baseline_revision"] = subprocess.check_output(
                ["git", "rev-parse", args.baseline_revision], cwd=ROOT, text=True).strip()
        strings_runs = {"current": []}
        if baseline:
            strings_runs["baseline"] = []
        for index in range(args.repeat):
            order = list(strings_runs)
            if index % 2:
                order.reverse()
            for key in order:
                command = [sys.executable, __file__, "--strings-worker"]
                if key == "baseline":
                    command.append(str(baseline))
                result = output / f"{key}-{index}.json"
                row = measure(command, result)
                details = json.loads(result.read_text(encoding="utf8"))
                row.update(analyzer_seconds=round(details["analyzer_seconds"], 3),
                           fixture_bytes=details["fixture_bytes"])
                strings_runs[key].append(row)
        report["strings"] = {
            key: aggregate(rows) | {"median_analyzer_seconds": statistics.median(
                item["analyzer_seconds"] for item in rows)}
            for key, rows in strings_runs.items()
        }

        archive_runs = []
        sizes = [Path(ROOT / "examples" / f"northstar-v{v}.zip").stat().st_size for v in (1, 2)]
        for index in range(args.zip_repeat):
            result = output / f"archive-{index}.json"
            row = measure([sys.executable, "-m", "exsoftware", "compare",
                           "examples/northstar-v1.zip", "examples/northstar-v2.zip", "--json"], result)
            diff = json.loads(result.read_text(encoding="utf8"))
            assert all(diff[side]["isolation"]["worker_count"] > 0 and
                       diff[side]["isolation"]["failed_worker_count"] == 0
                       for side in ("before", "after"))
            assert any(change["path"] == ["plugins/healthcheck.zip", "check.py"] and
                       change["state"] == "content_changed" for change in diff["archive_changes"])
            archive_runs.append(row | {
                "input_bytes": sizes, "output_bytes": result.stat().st_size,
                "workers": {side: diff[side]["isolation"] for side in ("before", "after")},
            })
        report["nested_zip_compare"] = aggregate(archive_runs)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
