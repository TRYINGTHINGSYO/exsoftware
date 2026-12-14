"""Compile synthetic telemetry processors. No fixture is ever executed.

python build_large.py "path/to/MSVC/version/bin/Hostx64/x64" fresh-directory

Use CPython 3.14.4 and MSVC 19.50.35730 on Windows x64. The map pins expected starts before
the stripped build. These freestanding test images have no CRT or runtime
dependencies. Never run them. Retain the .map, truth and metadata separately.
"""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
import re
import struct
import subprocess
import sys
import time


GROUP = 96
JOBS = 7
CC = ["/nologo", "/c", "/TC", "/Zl", "/O2", "/Gy-", "/GS-", "/GL-", "/WX"]
LD = [
    "/nologo",
    "/nodefaultlib",
    "/machine:x64",
    "/entry:start",
    "/subsystem:console",
    "/incremental:no",
    "/opt:noicf",
    "/opt:noref",
    "/debug:none",
    "/Brepro",
]
HEADER = """typedef unsigned U;
#define FN __declspec(noinline) U
#define ARGS const U* p, U n, U seed
"""


def processor(index):
    # Each schema has a different record stride and field decoding recipe.
    rng = Random(1000003 + index)
    stride = rng.randrange(14, 30)
    code = [
        f"""FN process_{index}(ARGS) {{
    U a=seed^{rng.getrandbits(32)}u, b=seed+{index}u, c=n, d=1;
    U lo=~0u, hi=0, count=0;
    for (; n >= {stride}u; n -= {stride}u, p += {stride}u) {{
        U x;
        if ((p[0] & {1 << rng.randrange(31)}u) == 0) continue;
"""
    ]
    for field in rng.sample(range(1, stride), stride - 1):
        shift = rng.randrange(1, 25)
        scale = rng.randrange(1, 65536, 2)
        bias = rng.randrange(1, 1 << 20)
        lhs, rhs, aux = rng.sample("abcd", 3)
        code.append(f"        x = p[{field}] ^ {bias}u;")
        code.append(
            rng.choice(
                [
                    f"        if (x < {scale}u) {{ {lhs} += x * {bias}u; ++count; }} else {rhs} ^= x;",
                    f"        if (x > hi) hi=x; if (x < lo) lo=x; {lhs} ^= x >> {shift};",
                    f"        {lhs} += (x * {scale}u) >> {shift}; {rhs} ^= {lhs} + {aux};",
                    f"        {lhs} = ({lhs} ^ x) * {scale}u; {rhs} += ({lhs} >> {shift}) | ({lhs} << {32 - shift});",
                    f"        if ((x & {1 << shift}u) != 0) {lhs} -= {rhs} * x; else {aux} += x + {bias}u;",
                    f"        for (; x > {scale}u; x >>= {shift}) {{ {lhs} += x & 255u; {rhs} ^= {lhs}; ++count; }}",
                    f"        if (x == {scale}u) continue; {lhs} ^= (x + {rhs}) * {bias}u;",
                ]
            )
        )
    return (
        "\n".join(code)
        + """
    }
    return a ^ (b+c) ^ (d * 31u) ^ (hi-lo) ^ count;
}
"""
    )


def dispatch(name, prefix, indices):
    # Each dispatcher references every processor in its schema group.
    return (
        f"FN {name}(ARGS) {{\n"
        + "".join(
            f"    if (seed % {len(indices)}u == {slot}u) return {prefix}_{i}(p,n,seed / {len(indices)}u);\n"
            for slot, i in enumerate(indices)
        )
        + "    return seed;\n}\n"
    )


def unit(i):
    indices = range(i * GROUP, (i + 1) * GROUP)
    return (
        HEADER
        + "".join(processor(j) for j in indices)
        + dispatch(f"group_{i}", "process", indices)
    )


def build_env(folder):
    env = dict(os.environ, TMP=str(folder), TEMP=str(folder))
    for key in ("CL", "_CL_", "LINK", "_LINK_"):
        env.pop(key, None)
    return env


def compile_unit(tool, folder, name, source):
    (folder / f"{name}.c").write_text(source, encoding="ascii", newline="\n")
    subprocess.run(
        [tool / "cl.exe", *CC, name + ".c"],
        cwd=folder,
        env=build_env(folder),
        check=True,
        stdout=subprocess.DEVNULL,
    )
    return (folder / f"{name}.obj").stat().st_size


def compile_groups(tool, folder, n):
    def one(i):
        return compile_unit(tool, folder, f"g{i}", unit(i))

    t = time.monotonic()
    with ThreadPoolExecutor(JOBS) as pool:
        for i, length in enumerate(pool.map(one, range(n)), 1):
            if i % 50 == 0:
                print(
                    f"Built {i} groups, {time.monotonic() - t:.1f} s, last {length} bytes",
                    flush=True,
                )


def link(tool, folder, groups):
    hubs = range((groups + GROUP - 1) // GROUP)
    source = HEADER + "".join(f"U group_{i}(ARGS);\n" for i in range(groups))
    for hub in hubs:
        indices = range(hub * GROUP, min((hub + 1) * GROUP, groups))
        source += dispatch(f"hub_{hub}", "group", indices)
    source += dispatch("start", "hub", hubs)
    compile_unit(tool, folder, "main", source)
    response = folder / "objects.rsp"
    response.write_text(
        "main.obj\n" + "".join(f"g{i}.obj\n" for i in range(groups)), encoding="ascii"
    )
    subprocess.run(
        [
            tool / "link.exe",
            *LD,
            "/map:build.map",
            "/out:build.exe.bin",
            "@objects.rsp",
        ],
        cwd=folder,
        env=build_env(folder),
        check=True,
    )
    return (folder / "build.exe.bin").stat().st_size


def choose_groups(tool, folder, mib):
    groups = round(mib * 11.8)
    for _ in range(6):
        size = link(tool, folder, groups)
        target = mib * 1024**2
        if target <= size < target + 110000:
            return groups
        groups += (target - size) // 92000 + 1
    raise ValueError("could not size fixture")


def truth(folder, groups, prefix):
    raw_map = (folder / "build.map").read_bytes()
    rows = re.findall(rb"^ +0001:\w+ +(\S+) +([0-9a-fA-F]+) f ", raw_map, flags=re.M)
    names = {name.decode() for name, address in rows}
    expected = {"start"}
    expected.update(f"hub_{i}" for i in range((groups + GROUP - 1) // GROUP))
    expected.update(f"group_{i}" for i in range(groups))
    expected.update(f"process_{i}" for i in range(groups * GROUP))
    addresses = sorted({int(address, 16) for name, address in rows})
    if (
        names != expected
        or len(rows) != len(expected)
        or len(addresses) != len(expected)
    ):
        raise ValueError(
            f"unexpected elimination, folding or helper (delta {list(names ^ expected)[:8]})"
        )
    prefix.with_suffix(".map").write_bytes(raw_map)
    prefix.with_suffix(".truth.json").write_text(
        json.dumps(addresses), encoding="ascii"
    )
    return addresses


def strip_build(raw, addresses):
    # Operate ONLY on our freshly linked freestanding PE32+ test build. No COFF
    # symbols, PDB, resources or exports were requested. Also remove the linker's
    # implicit COFF-group and reproducibility debug entries after retaining MAP.
    image = bytearray(raw)
    pe = struct.unpack_from("<I", image, 60)[0]
    machine, count, _, symbols, nsyms, optional, flags = struct.unpack_from(
        "<HHIIIHH", image, pe + 4
    )
    if machine != 0x8664 or symbols or nsyms or optional != 240:
        raise ValueError("unexpected COFF layout")
    base = struct.unpack_from("<Q", image, pe + 48)[0]
    dirs = pe + 24 + 112
    if any(image[dirs : dirs + 24]):
        raise ValueError("unexpected exports, imports or resources")
    sections = {}
    for i in range(count):
        pos = pe + 24 + optional + i * 40
        name, size, rva, length, ptr = struct.unpack_from("<8sIIII", image, pos)
        sections[name.rstrip(b"\0").decode()] = dict(
            virtual_bytes=size, rva=rva, file_bytes=length, offset=ptr
        )
    text = sections[".text"]
    va = base + text["rva"]
    if not va <= addresses[0] <= addresses[-1] < va + text["virtual_bytes"]:
        raise ValueError("map outside .text")
    rdata = sections[".rdata"]
    debug = dirs + 6 * 8
    debug_rva, size = struct.unpack_from("<II", image, debug)
    position = rdata["offset"] + debug_rva - rdata["rva"]

    def blank(offset, length):
        if not (
            rdata["offset"]
            <= offset
            <= offset + length
            <= rdata["offset"] + rdata["file_bytes"]
        ):
            raise ValueError("unexpected debug placement")
        image[offset : offset + length] = bytes(length)

    for pos in range(position, position + size, 28):
        length, _, offset = struct.unpack_from("<III", image, pos + 16)
        blank(offset, length)
    blank(position, size)
    image[debug : debug + 8] = bytes(8)
    struct.pack_into("<H", image, pe + 22, flags | 0x20C)
    start = text["offset"]
    stop = start + text["file_bytes"]
    if image[start:stop] != raw[start:stop]:
        raise ValueError("stripping changed code")
    return image, sections


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def emit(tool, folder, prefix, groups):
    addresses = truth(folder, groups, prefix)
    raw = (folder / "build.exe.bin").read_bytes()
    image, sections = strip_build(raw, addresses)
    path = prefix.with_suffix(".exe.bin")
    path.write_bytes(image)
    meta = dict(
        file=path.name,
        sha256=digest(path),
        size=len(image),
        sections=sections,
        executable_bytes=sections[".text"]["virtual_bytes"],
        before_strip_sha256=sha256(raw).hexdigest(),
        map_sha256=digest(prefix.with_suffix(".map")),
        truth_sha256=digest(prefix.with_suffix(".truth.json")),
        functions=len(addresses),
        groups=groups,
        compiler="MSVC 19.50.35730 x64",
        compiler_sha256=digest(tool / "cl.exe"),
        linker_sha256=digest(tool / "link.exe"),
        compile_flags=CC,
        link_flags=LD,
        benchmark="Optimized synthetic telemetry schemas. Function ground truth is the unique set of VAs from LINK /MAP before stripping.",
    )
    prefix.with_suffix(".meta.json").write_text(
        json.dumps(meta, indent=2), encoding="ascii"
    )
    print(path.name, meta["size"], meta["functions"], meta["sha256"], flush=True)


if __name__ == "__main__":
    tool = Path(sys.argv[1]).resolve(strict=True)
    out = Path(sys.argv[2]).resolve()
    obj = out / "obj"
    obj.mkdir(parents=True, exist_ok=False)
    compiler = subprocess.run(
        [tool / "cl.exe"], cwd=obj, env=build_env(obj), capture_output=True
    )
    if b"19.50.35730" not in compiler.stderr or b"x64" not in compiler.stderr:
        raise SystemExit("Expected MSVC 19.50.35730 targeting x64.")
    compile_groups(tool, obj, 1210)
    for mib in (10, 50, 100):
        groups = choose_groups(tool, obj, mib)
        emit(tool, obj, out / str(mib), groups)
