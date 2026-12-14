"""Instrument parent work. Durations overlap and must not be summed as wall time."""

import collections
import json
import time
import tracemalloc
from pathlib import Path
from exsoftware import pipeline as p
from exsoftware.isolate import runner, container_runner, winruntime
from exsoftware.compare import compare, comparison_input

times = collections.defaultdict(list)


def wrap(module, name):
    original = getattr(module, name)

    def measured(*a, **kw):
        started = time.perf_counter()
        try:
            return original(*a, **kw)
        finally:
            times[name].append(time.perf_counter() - started)

    setattr(module, name, measured)


if __name__ == "__main__":
    for mod in [container_runner, runner]:
        for fn in [
            "spawn_worker",
            "wait_or_timeout",
            "create_workspace",
            "rmtree_retry",
            "read_workspace_file",
        ]:
            if hasattr(mod, fn):
                wrap(mod, fn)
    for fn in [
        "load_from_path",
        "digest_bytes",
        "_maybe_open_container",
        "_walk_container_members",
    ]:
        wrap(p, fn)
    wrap(winruntime, "ensure_staged_cpython")
    wrap(winruntime, "application_package_fingerprint")
    wrap(Path, "read_bytes")
    wrap(Path, "write_bytes")
    tracemalloc.start()
    start = time.perf_counter()
    pair = p.ComparisonAnalysis()
    reports = [
        p.analyze_path(Path(f"examples/northstar-v{i}.zip"), comparison=pair)
        for i in (1, 2)
    ]
    result = compare(*(comparison_input(r) for r in reports))
    assert result["summary"]["archive_paths"] == 5
    print(
        json.dumps(
            dict(
                wall=time.perf_counter() - start,
                parent_peak_allocated=tracemalloc.get_traced_memory()[1],
                workers=[result[k]["isolation"] for k in ("before", "after")],
                timings={k: [len(v), round(sum(v), 6)] for k, v in times.items()},
            ),
            indent=2,
        )
    )
