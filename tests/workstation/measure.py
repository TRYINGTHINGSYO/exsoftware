"""Score the twelve self-compiled pricing fixtures. Never use this external-tool harness on uploads."""

import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import threading
import time

import psutil
from exsoftware.workstation import service, store

ROOT = Path(sys.argv[1]).resolve()
os.environ["EXSOFTWARE_REVIEW_DIR"] = str(ROOT / "score-db")
RIZIN = Path(sys.argv[2]).resolve()
EXPECTED = {"subtotal", "delivery", "discount", "checkout", "start"}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def measure(action):
    parent = psutil.Process()
    stop = threading.Event()
    peak = 0

    def sample():
        nonlocal peak
        while not stop.is_set():
            try:
                peak = max(
                    peak,
                    sum(
                        p.memory_info().rss
                        for p in [parent] + parent.children(recursive=True)
                    ),
                )
            except psutil.Error:
                pass
            stop.wait(0.02)

    monitor = threading.Thread(target=sample)
    monitor.start()
    start = time.perf_counter()
    try:
        result = action()
        return result, round(time.perf_counter() - start, 5), peak
    finally:
        stop.set()
        monitor.join()


def score(actual, expected):
    return dict(
        tp=len(actual & expected), fp=len(actual - expected), fn=len(expected - actual)
    )


def metrics(file):
    data = file.read_bytes()
    ghpath = Path(str(file) + ".ghidra.json")
    refs = read(Path(str(file) + ".rizin.json"))
    raw, t, rss = measure(lambda: service.analyze(data, file.name, False))
    package, dt, import_rss = measure(
        lambda: service.document(ghpath.read_bytes(), raw["sha256"])
    )
    gh = package["document"]["functions"]
    gold = {int(f["address"], 16) for f in gh if f["name"] in EXPECTED}
    assert len(gold) == 5
    addresses = {int(f["start"], 16) for f in raw["functions"]}
    named = {f["name"].lstrip("_") for f in raw["functions"]}
    rows = [i for f in raw["functions"] for i in f["instructions"]]
    observed = {(int(i["va"], 16), len(i["raw"]) // 2) for i in rows}
    # Rizin is a comparison, not an independent instruction oracle.
    command = "aaa;" + ";".join("pdfj @ " + hex(addr) for addr in sorted(gold))
    run = subprocess.run(
        [str(RIZIN), "-q", "-c", command, str(file)],
        capture_output=True,
        timeout=45,
        check=True,
    )
    other = set()
    for line in run.stdout.splitlines():
        if line.startswith(b"{"):
            for op in json.loads(line).get("ops", []):
                other.add((op["offset"], op["size"]))
    name_map = {f["name"]: f["signature"] for f in raw["functions"] if not f["partial"]}
    sess = store.save(raw, file.name, False)
    reopened = store.reopen(sess)
    assert raw["functions"] == reopened["functions"]
    citations = sum(
        data[i["offset"] : i["offset"] + len(i["raw"]) // 2].hex() == i["raw"]
        for i in rows
    )
    cached, hit_time, _ = measure(lambda: service.analyze(data, file.name, True))
    assert cached["cached"] and cached["functions"] == raw["functions"]
    print(
        file.name,
        raw["arch"],
        len(addresses),
        len(rows),
        len(other),
        named - EXPECTED,
        flush=True,
    )
    return dict(
        file=file.name,
        sha256=raw["sha256"],
        arch=raw["arch"],
        format=raw["format"],
        seconds=t,
        peak_tree_rss_bytes=rss,
        ghidra_import_seconds=dt,
        import_peak_rss=import_rss,
        cache_seconds=hit_time,
        engine_load_ms=raw["load_ms"],
        gaps=raw["gaps"],
        ex_names=score(named, EXPECTED),
        ex_entry_parity=score(addresses, gold),
        ghidra_names=score({f["name"] for f in gh}, EXPECTED),
        rizin_entry_parity=score({f["offset"] for f in refs}, gold),
        rizin_boundary_parity=score(observed, other),
        instructions=len(rows),
        resolved=citations,
        partial=[f["name"] for f in raw["functions"] if f["partial"]],
        pseudocode=sum(
            bool(f["code"]) and int(f["address"], 16) in addresses for f in gh
        ),
        signatures=name_map,
        worker=raw["isolation"],
    )


if __name__ == "__main__":
    result = dict(
        reference_runs=read(ROOT / "reference-times.json"),
        runs=[],
        comparisons=[],
        failures=[],
    )
    for arch in ("x86_64", "aarch64", "x86"):
        for ext in ("exe", "elf"):
            pair = []
            for v in (1, 2):
                file = ROOT / f"checkout-{arch}-v{v}.{ext}"
                try:
                    m = metrics(file)
                except Exception as exc:
                    result["failures"].append(dict(file=file.name, error=str(exc)))
                    print(file.name, repr(exc), flush=True)
                    continue
                result["runs"].append(m)
                pair.append(m["signatures"])
            if len(pair) == 2:
                a, b = pair
                shared = set(a) & set(b)
                changed = {k.lstrip("_") for k in shared if a[k] != b[k]}
                result["comparisons"].append(
                    dict(
                        arch=arch,
                        ext=ext,
                        matched=len(shared),
                        changed=sorted(changed),
                        change_score=score(changed, {"discount"}),
                    )
                )
    with store.connect() as db:
        samples = []
        for _ in range(100):
            t = time.perf_counter_ns()
            result["search_rows"] = len(
                db.execute(
                    "SELECT id FROM symbols WHERE name LIKE ?", ("%count%",)
                ).fetchall()
            )
            samples.append((time.perf_counter_ns() - t) / 1e6)
        result["query_ms"] = dict(
            median=statistics.median(samples),
            p95=sorted(samples)[94],
            n=100,
            rows=db.execute("SELECT COUNT(*) FROM symbols").fetchone()[0],
        )
    (ROOT / "scores.json").write_text(json.dumps(result, indent=2))
    assert not result["failures"], result["failures"]
