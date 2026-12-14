"""Repeat Phase 2 recovery scoring without running reference tools or fixtures.

Supply the saved Phase 2 report directory and an output JSON path. Use
PYTHONPATH to select the original or current source tree. These are service
accuracy checks, separate from end-to-end browser benchmarks.
"""

from hashlib import sha256
import json
from pathlib import Path
import sys
from time import perf_counter

from exsoftware.workstation.service import analyze

EXPECTED = {"checkout", "start", "delivery", "subtotal", "discount"}


def score(actual, truth):
    return dict(tp=len(actual & truth), fp=len(actual - truth), fn=len(truth - actual))


def check(folder, reference):
    name = reference["file"]
    data = (folder / (name + ".bin")).read_bytes()
    saved = json.loads((folder / (name + ".ghidra.json")).read_text(encoding="utf-8"))
    digest = sha256(data).hexdigest()
    assert digest == reference["sha256"] == saved["sha256"]
    targets = {
        int(f["address"], 16) for f in saved["functions"] if f["name"] in EXPECTED
    }
    assert len(targets) == 5
    trials = []
    for n in range(5):
        start = perf_counter()
        report = analyze(data, name)
        elapsed = perf_counter() - start
        assert not report["cached"] and report["sha256"] == digest
        functions = report["functions"]
        names = {f["name"].lstrip("_") for f in functions}
        addresses = {int(f["start"], 16) for f in functions}
        rows = [i for f in functions for i in f["instructions"]]
        for i in rows:
            raw = bytes.fromhex(i["raw"])
            assert data[i["offset"] : i["offset"] + len(raw)] == raw
        signatures = {f["name"]: f["signature"] for f in functions if not f["partial"]}
        trials.append(
            dict(
                trial=n + 1,
                service_s=round(elapsed, 5),
                entries=score(addresses, targets),
                names=score(names, EXPECTED),
                instructions=len(rows),
                same_signatures=signatures == reference["signatures"],
                same_count=len(rows) == reference["instructions"],
            )
        )
    return dict(file=name, sha256=digest, trials=trials)


if __name__ == "__main__":
    root = Path(sys.argv[1])
    original = json.loads((root / "Benchmarks.json").read_text(encoding="utf-8"))
    runs = []
    for ref in original["comparisons"]["runs"]:
        runs.append(check(root / "Samples", ref))
        print(ref["file"], runs[-1]["trials"][0], flush=True)
        Path(sys.argv[2]).write_text(
            json.dumps(runs, indent=2) + "\n", encoding="utf-8"
        )
    assert len(runs) == 12 and all(
        r["same_signatures"]
        and r["same_count"]
        and r["entries"] == r["names"] == dict(tp=5, fp=0, fn=0)
        for build in runs
        for r in build["trials"]
    )
