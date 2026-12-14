"""Validate paired measurements and produce machine-readable summaries.

Run from the repository root with a trial JSONL and a destination JSON.
The baseline embeds hashes of the fixtures and MAP-derived truth files.
"""

from collections import defaultdict
import json
from pathlib import Path
from statistics import median
import sys


def stats(values):
    return {"median": median(values), "worst": max(values)}


def summarize(rows):
    xs = defaultdict(list)
    for r in rows:
        xs[r["file"], r["mode"]].append(r)
    result = {}
    for (file, mode), group in xs.items():
        first = group[0]
        fields = [
            "elapsed_s",
            "page_s",
            "next_s",
            "search_s",
            "decode_s",
            "first_peak_bytes",
        ]
        summary = {
            key: stats([r[key] for r in group]) for key in fields if key in first
        }
        summary["peak_bytes"] = stats([r["rss"]["peak_bytes"] for r in group])
        summary.update(
            n=len(group),
            status=first["http"],
            starts=first.get("total", first.get("rows")),
        )
        if "tp" in first:
            tp, fp, fn = (first[k] for k in ["tp", "fp", "fn"])
            assert all(
                [r[k] for k in ("tp", "fp", "fn")] == [tp, fp, fn] for r in group
            )
            summary.update(
                tp=tp,
                fp=fp,
                fn=fn,
                precision=tp / (tp + fp) if tp + fp else None,
                recall=tp / (tp + fn),
            )
        result.setdefault(file, {})[mode] = summary
    return result


def validate(before, rows):
    frozen = {r["file"]: r for r in before["fixtures"] + before["programs"]}
    truth = {r["file"]: r["functions"] for r in before["fixtures"]}
    expected = {
        (r["file"], r["trial"], mode)
        for r in before["trials"]
        if r["mode"] == "cold"
        for mode in ("cold", "warm")
    }
    assert len(rows) == len(expected) == 52
    for r in rows:
        name = r["file"]
        expected.remove((name, r["trial"], r["mode"]))
        assert frozen[name]["sha256"] == r["sha256"]
        assert r.get("page_s") and "error" not in r and r["http"] == 200
        assert r["cached"] == (r["mode"] == "warm")
        assert r["rows"] == 64 and r["instructions"] and r["total"] > 64
        assert r["rss"]["samples"] and not r["rss"]["denied"]
        assert r["worker"]["capabilities"]["network_restriction"] == "degraded"
        if name in truth:
            assert r["tp"] + r["fn"] == truth[name]
            assert r["tp"] + r["fp"] == r["total"]
        else:
            assert "tp" not in r
    assert not expected


if __name__ == "__main__":
    before = json.loads(
        Path("docs/benchmarks/phase-3a-before.json").read_text(encoding="utf8")
    )
    rows = [
        json.loads(line)
        for line in Path(sys.argv[1]).read_text(encoding="utf8").splitlines()
    ]
    validate(before, rows)
    for r in rows:
        r.pop("summary", None)
    data = dict(before=summarize(before["trials"]), after=summarize(rows), trials=rows)
    Path(sys.argv[2]).write_text(json.dumps(data, indent=2) + "\n", encoding="utf8")
