"""Synthetic in-process analyzer cost only. Never accepts external files."""
import io
import statistics
import tarfile
import time
import tracemalloc
import zipfile
from types import SimpleNamespace
from exsoftware.analyzers.archive import ArchiveAnalyzer


def measure(kind, data):
    ctx = SimpleNamespace(data=data, identity=SimpleNamespace(detected_type=kind))
    analyzer = ArchiveAnalyzer()
    analyzer.analyze(ctx)
    samples = []
    for _ in range(9):
        start = time.perf_counter()
        analyzer.analyze(ctx)
        samples.append(1000 * (time.perf_counter() - start))
    tracemalloc.start()
    analyzer.analyze(ctx)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    print(kind, round(statistics.median(samples), 3), 'ms median', peak, 'peak Python bytes')


if __name__ == '__main__':
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w', zipfile.ZIP_DEFLATED) as archive:
        for i in range(25):
            archive.writestr(str(i), b'x' * 990000)
    measure('zip', data.getvalue())
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for i in range(5000):
            archive.addfile(tarfile.TarInfo(str(i)))
    measure('tar', data.getvalue())
