"""Build synthetic static test inputs with Zig 0.14.1. No sample is executed."""

from pathlib import Path
import os
import subprocess
import sys

source = Path(__file__).with_name("sample.c").resolve()
cc = Path(sys.argv[1]).resolve(strict=True)
folder = Path(sys.argv[2]).resolve()
folder.mkdir(parents=True, exist_ok=False)
env = dict(
    os.environ,
    ZIG_GLOBAL_CACHE_DIR=str(folder / "zig-global"),
    ZIG_LOCAL_CACHE_DIR=str(folder / "zig-local"),
)
for cpu in ("x86_64", "x86", "aarch64"):
    for system, ext, options in (
        ("windows", "exe", ["-Wl,--entry,start", "-Wl,--subsystem,console"]),
        ("linux", "elf", ["-Wl,-e,start", "-no-pie"]),
    ):
        for revision in (1, 2):
            subprocess.run(
                [
                    str(cc),
                    "cc",
                    "-target",
                    f"{cpu}-{system}-gnu",
                    "-nostdlib",
                    "-ffreestanding",
                    "-fno-stack-protector",
                    "-fno-asynchronous-unwind-tables",
                    "-O1",
                    f"-DREVISION={revision}",
                    *options,
                    str(source),
                    "-o",
                    f"checkout-{cpu}-v{revision}.{ext}",
                ],
                cwd=folder,
                check=True,
                env=env,
            )
