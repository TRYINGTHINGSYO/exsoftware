"""Worker-only discovery over mapped executable bytes. No emulation or dynamic loading of input."""

from __future__ import annotations

from collections import deque
from io import BytesIO
from time import perf_counter

from ..analyzers.base import Analyzer

from .budgets import BUDGET


def label(raw):
    return (raw.decode("utf8", "replace") if isinstance(raw, bytes) else str(raw))[:200]


def pe_image(data):
    import pefile

    pe = pefile.PE(data=data, fast_load=True)
    machine = {0x14C: "x86", 0x8664: "x86-64", 0xAA64: "ARM64"}[pe.FILE_HEADER.Machine]
    pe.parse_data_directories(directories=[0, 1, 3])
    base = pe.OPTIONAL_HEADER.ImageBase
    entry = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    regions = [
        (
            base + s.VirtualAddress,
            s.PointerToRawData,
            min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData),
        )
        for s in pe.sections
        if s.Characteristics & 0x20000000
    ]
    seeds, imports, exports = {}, [], []
    for mod in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for sym in mod.imports:
            if len(imports) >= BUDGET.symbols:
                break
            imports.append(label(mod.dll) + "!" + label(sym.name or f"#{sym.ordinal}"))
    directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    for sym in directory.symbols[: BUDGET.symbols] if directory else []:
        name = label(sym.name or f"ordinal_{sym.ordinal}")
        exports.append(name)
        if not sym.forwarder:
            seeds.setdefault(base + sym.address, (name, 0, "export"))
    for row in getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", [])[: BUDGET.symbols]:
        lo, hi = (
            getattr(row.struct, "BeginAddress", 0),
            getattr(row.struct, "EndAddress", 0),
        )
        if machine == "x86-64" and 0 < lo < hi:
            addr = base + lo
            name, _, why = seeds.get(addr, (f"sub_{addr:x}", 0, "unwind"))
            seeds[addr] = (name, hi - lo, why)
    return machine, entry, regions, seeds, imports, exports


def elf_image(data):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    elf = ELFFile(BytesIO(data))
    if not elf.little_endian or elf["e_type"] not in ("ET_EXEC", "ET_DYN"):
        raise ValueError("Expected a little-endian ELF program or shared object")
    machine = {"EM_386": "x86", "EM_X86_64": "x86-64", "EM_AARCH64": "ARM64"}[
        elf["e_machine"]
    ]
    regions = [
        (s["p_vaddr"], s["p_offset"], s["p_filesz"])
        for s in elf.iter_segments()
        if s["p_type"] == "PT_LOAD" and s["p_flags"] & 1
    ]
    seeds, imports, exports = {}, [], []
    for sec in elf.iter_sections():
        if not isinstance(sec, SymbolTableSection):
            continue
        for sym in sec.iter_symbols():
            if len(seeds) + len(imports) + len(exports) >= BUDGET.symbols:
                break
            if sym["st_info"]["type"] != "STT_FUNC" or not sym.name:
                continue
            name = label(sym.name)
            if sym["st_shndx"] == "SHN_UNDEF":
                imports.append(name)
            else:
                seeds[sym["st_value"]] = (name, sym["st_size"], "symbol")
                if sec["sh_type"] == "SHT_DYNSYM" and sym["st_info"]["bind"] in (
                    "STB_GLOBAL",
                    "STB_WEAK",
                ):
                    exports.append(name)
    return machine, elf["e_entry"], regions, seeds, imports, exports


def recover(data):
    start = perf_counter()
    import capstone as cs

    startup = perf_counter() - start
    fmt = "PE" if data.startswith(b"MZ") else "ELF"
    try:
        arch, entry, regions, names, imports, exports = (
            pe_image if fmt == "PE" else elf_image
        )(data)
    except KeyError as exc:
        raise ValueError("Unknown or unsupported executable architecture") from exc

    decoder = cs.Cs(
        *{
            "x86": (cs.CS_ARCH_X86, cs.CS_MODE_32),
            "x86-64": (cs.CS_ARCH_X86, cs.CS_MODE_64),
            "ARM64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM),
        }[arch]
    )
    decoder.detail = True
    mapped = sorted(
        (va, off, size) for va, off, size in regions if size and off + size <= len(data)
    )
    if (
        not mapped
        or len(mapped) > 128
        or any(a[0] + a[2] > b[0] for a, b in zip(mapped, mapped[1:]))
    ):
        raise ValueError("Missing, excessive or overlapping executable regions")

    def region(addr):
        if arch == "ARM64" and addr % 4:
            return None
        return next((r for r in mapped if r[0] <= addr < r[0] + r[2]), None)

    gaps = set()
    if len(names) + len(imports) + len(exports) >= BUDGET.symbols:
        gaps.add("Symbol budget reached")
    if entry and region(entry):
        names.setdefault(entry, ("entry", 0, "entry"))
    queue = deque(
        sorted((a for a in names if region(a)), key=lambda a: (a != entry, a))
    )
    functions = []
    total = 0
    while (
        queue
        and total < BUDGET.instructions
        and len(functions) < BUDGET.decoded_functions
    ):
        origin = queue.popleft()
        name, size, basis = names[origin]
        va, offset, span = region(origin)
        ceiling = min(va + span, origin + size if size else va + span)
        todo = deque([origin])
        seen = {}
        partial = False
        while todo and len(seen) < BUDGET.per_function and total < BUDGET.instructions:
            addr = todo.popleft()
            if addr in seen:
                continue
            if addr != origin and addr in names:
                continue
            if not origin <= addr < ceiling or (arch == "ARM64" and addr % 4):
                partial = True
                continue
            pos = offset + addr - va
            ins = next(
                decoder.disasm(data[pos : pos + min(16, ceiling - addr)], addr, 1), None
            )
            if not ins:
                partial = True
                continue
            total += 1
            op = ins.mnemonic
            call = ins.group(cs.CS_GRP_CALL)
            jump = ins.group(cs.CS_GRP_JUMP) and not call
            stop = ins.group(cs.CS_GRP_RET) or op in (
                "ud2",
                "int3",
                "hlt",
                "brk",
                "ret",
            )
            target = None
            if (
                (call or jump)
                and ins.operands
                and ins.operands[-1].type == cs.CS_OP_IMM
            ):
                target = ins.operands[-1].imm & (
                    (1 << (32 if arch == "x86" else 64)) - 1
                )
            if call and target is not None and target not in names and region(target):
                names[target] = (f"sub_{target:x}", 0, "direct call")
                queue.append(target)
            if jump:
                if target is None:
                    partial = True
                elif origin <= target < ceiling:
                    todo.append(target)
                elif target not in names:
                    partial = True
            falls = not stop and op not in ("jmp", "ljmp", "b", "br")
            if falls:
                if addr + ins.size < ceiling:
                    todo.append(addr + ins.size)
                elif not size:
                    partial = True
            seen[addr] = dict(
                va=hex(addr),
                offset=pos,
                raw=bytes(ins.bytes).hex(),
                op=op,
                args=ins.op_str[:256],
                kind="call"
                if call
                else "branch"
                if jump
                else "return"
                if stop
                else "next",
                target=hex(target) if target is not None else None,
                falls=falls,
            )
        if not seen:
            gaps.add("Undecodable seed")
            continue
        rows = [seen[a] for a in sorted(seen)]
        functions.append(
            dict(
                name=name,
                start=hex(origin),
                source=basis,
                declared=size,
                partial=bool(todo) or partial,
                instructions=rows,
            )
        )
    if queue:
        gaps.add("Function or instruction budget reached")
    if not functions:
        gaps.add("No decodable function seeds")
    return dict(
        format=fmt,
        arch=arch,
        entry=hex(entry),
        functions=functions,
        imports=sorted(set(imports)),
        exports=sorted(set(exports)),
        gaps=sorted(gaps),
        binding=cs.__version__,
        api=list(cs.cs_version()[:2]),
        load_ms=round(startup * 1000, 3),
    )


class Decode(Analyzer):
    name = "review.capstone"
    title = "Function review"
    version = "1.1.0"

    def analyze(self, ctx):
        return self.result(details={"review": recover(ctx.data)})
