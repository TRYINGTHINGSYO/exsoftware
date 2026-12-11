"""Optional psutil benchmark. Sample the entire CLI process tree every 20 ms."""
import json
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import psutil

times, peaks = [], []
with tempfile.TemporaryDirectory() as folder:
    for index in range(5):
        dest = Path(folder) / f"{index}.json"
        start = time.perf_counter()
        child = subprocess.Popen([sys.executable, "-m", "exsoftware", "compare",
                                  "examples/before.py", "examples/after.py", "--json", "-o", str(dest)])
        proc = psutil.Process(child.pid)
        peak = 0
        while child.poll() is None:
            try:
                total = sum(p.memory_info().rss for p in [proc, *proc.children(recursive=True)])
                peak = max(peak, total)
            except psutil.NoSuchProcess:
                pass  # A child exited between enumeration and sampling.
            time.sleep(.02)
        if child.returncode:
            raise SystemExit(child.returncode)
        times.append(round(time.perf_counter() - start, 3))
        peaks.append(round(peak / 2**20, 1))
        diff = json.loads(dest.read_text(encoding="utf8"))
        assert all(not diff[k]["isolation"]["failed_worker_count"] for k in ("before", "after"))
        assert any(g["group"] == "Dependencies" for g in diff["changes"])
print(dict(seconds=times, median=statistics.median(times), sampled_peak_tree_MiB=peaks))
