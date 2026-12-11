"""Generate publishable reports for the inert Northstar fixtures."""
import argparse
import json
from pathlib import Path

from exsoftware import analyze_bytes
from exsoftware.compare import compare


EXAMPLES = Path(__file__).resolve().parent
ISOLATION_FIELDS = frozenset({
    "mechanism", "capabilities", "sandbox", "containment", "analyzers",
    "protocol", "protocol_version", "worker_count", "failed_worker_count",
    "launched_worker_count", "fallback_used", "all_workers_launched",
    "mode", "reason", "platform", "returncode", "workdir_removed",
})


def clean_runtime(value):
    """Keep control observations but omit local worker diagnostics from examples."""
    if isinstance(value, list):
        return [clean_runtime(item) for item in value]
    if not isinstance(value, dict):
        return value
    return {
        key: ({name: item for name, item in val.items() if name in ISOLATION_FIELDS}
              if key == "isolation" and isinstance(val, dict) else clean_runtime(val))
        for key, val in value.items()
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=EXAMPLES / "reports")
    opts = parser.parse_args()
    opts.output.mkdir(parents=True, exist_ok=True)
    reports = []
    for version in (1, 2):
        target = EXAMPLES / f"northstar-v{version}.zip"
        raw = analyze_bytes(target.read_bytes(), name=target.name).to_dict()
        assert raw["limits"]["isolation"]["worker_count"] > 0
        assert raw["limits"]["isolation"]["failed_worker_count"] == 0
        report = clean_runtime(raw)
        report["example_notes"] = ["Local worker diagnostics were removed. Capability states are from the actual run."]
        reports.append(report)
        (opts.output / f"northstar-v{version}.inspection.json").write_text(
            json.dumps(report, separators=(",", ":")) + "\n", encoding="utf8")
    diff = compare(*reports)
    assert any(row["state"] == "content_changed" and tuple(row["path"]) == ("plugins/healthcheck.zip", "check.py")
               for row in diff["archive_changes"])
    (opts.output / "northstar-update.comparison.json").write_text(
        json.dumps(diff, indent=2) + "\n", encoding="utf8")


if __name__ == "__main__":
    main()
