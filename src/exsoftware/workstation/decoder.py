"""Worker-only discovery over mapped executable bytes. No emulation or dynamic loading of input."""

from __future__ import annotations

from base64 import b64encode
from collections import deque
from io import BytesIO
import json
from time import perf_counter

from ..analyzers.base import Analyzer

from .budgets import BUDGET
from .unwind import runtime_functions


def label(raw, gaps):
    value = raw.decode("utf8", "replace") if isinstance(raw, bytes) else str(raw)
    # Bound the escaped wire representation, including control characters.
    clipped = value[:200]
    while len(json.dumps(clipped)) > 202:
        clipped = clipped[: len(clipped) * 3 // 4]
    if clipped != value:
        gaps.add("Long symbol labels clipped")
    return clipped


def fit_response(report):
    # Reserve space for the worker envelope. Preserve the entire compact index
    # and at least one instruction per decoded function if text is excessive.
    limit = BUDGET.response_bytes - 64 * 1024
    for field in ("imports", "exports", "functions"):
        if len(json.dumps(report)) <= limit:
            return report
        if field != "functions":
            if report[field]:
                report[field] = []
                report["gaps"].append(
                    f"Response limit reached. List of {field} omitted"
                )
            continue
        report["gaps"].append("Response limit reached. Instruction listings clipped")
        while len(json.dumps(report)) > limit:
            cut = False
            for fn in report[field]:
                rows = fn["instructions"]
                if len(rows) > 1:
                    del rows[len(rows) // 2 :]
                    fn["partial"] = cut = True
            if not cut:
                raise ValueError("Review exceeds worker response budget")
    return report


def pe_image(data, gaps):
    import pefile

    pe = pefile.PE(data=data, fast_load=True)
    machine = {0x14C: "x86", 0x8664: "x86-64", 0xAA64: "ARM64"}[pe.FILE_HEADER.Machine]
    pe.parse_data_directories(directories=[0, 1])
    base = pe.OPTIONAL_HEADER.ImageBase
    entry = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    sections = [
        (
            s.VirtualAddress,
            s.PointerToRawData,
            min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData),
            bool(s.Characteristics & 0x20000000),
        )
        for s in pe.sections
    ]
    regions = [(base + va, off, size) for va, off, size, execute in sections if execute]
    seeds, imports, exports = {}, [], []
    for mod in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for sym in mod.imports:
            if len(imports) >= BUDGET.symbols:
                gaps.add("Import budget reached")
                break
            imports.append(
                label(mod.dll, gaps) + "!" + label(sym.name or f"#{sym.ordinal}", gaps)
            )
    directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if directory and len(directory.symbols) > BUDGET.symbols:
        gaps.add("Export budget reached")
    for sym in directory.symbols[: BUDGET.symbols] if directory else []:
        name = label(sym.name or f"ordinal_{sym.ordinal}", gaps)
        exports.append(name)
        if not sym.forwarder:
            seeds.setdefault(base + sym.address, (name, 0, "export"))
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if machine == "x86-64" and len(directories) > 3:
        exception = directories[3]
        table = (exception.VirtualAddress, exception.Size)
        for lo, size in runtime_functions(data, sections, table, gaps):
            addr = base + lo
            # Keep one slot for an entry point without its own unwind record.
            if len(seeds) >= BUDGET.candidates - 1 and addr not in seeds:
                gaps.add("Function candidate budget reached")
                break
            name, _, why = seeds.get(addr, (None, 0, "unwind"))
            seeds[addr] = (name, size, why)
    return machine, entry, regions, seeds, imports, exports


def elf_image(data, gaps):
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
                gaps.add("Symbol budget reached")
                return machine, elf["e_entry"], regions, seeds, imports, exports
            if sym["st_info"]["type"] != "STT_FUNC" or not sym.name:
                continue
            name = label(sym.name, gaps)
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


def recover(data, focus=None):
    start = perf_counter()
    import capstone as cs

    startup = perf_counter() - start
    fmt = "PE" if data.startswith(b"MZ") else "ELF"
    gaps = set()
    try:
        arch, entry, regions, names, imports, exports = (
            pe_image if fmt == "PE" else elf_image
        )(data, gaps)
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
    if len(mapped) != len(regions):
        gaps.add("Unbacked or empty executable regions omitted")
    if (
        not mapped
        or len(mapped) > 128
        or any(va + size > 2**64 for va, _, size in mapped)
        or not 0 <= entry < 2**64
        or any(a[0] + a[2] > b[0] for a, b in zip(mapped, mapped[1:]))
    ):
        raise ValueError("Missing, excessive or overlapping executable regions")

    def region(addr):
        if arch == "ARM64" and addr % 4:
            return None
        return next((r for r in mapped if r[0] <= addr < r[0] + r[2]), None)

    for addr in list(names):
        name, size, source = names[addr]
        area = region(addr)
        if not area:
            gaps.add("Unmapped or unaligned candidates omitted")
            del names[addr]
        elif size > area[0] + area[2] - addr:
            gaps.add("Out-of-range declared function extents omitted")
            names[addr] = (name, 0, source)
    if entry and region(entry):
        names.setdefault(entry, ("entry", 0, "entry"))
    elif entry:
        gaps.add("Entry point outside mapped executable bytes")
    # Sparse stripped images rely on direct calls. Keep the eager traversal
    # budget for them even if the file is large.
    preview = focus is None and len(names) > BUDGET.eager_candidates
    if focus is not None:
        if type(focus) is not int or not region(focus):
            raise ValueError("Requested function is outside mapped executable bytes")
        # A previously discovered call target may not be in the static seed set.
        # The parent also checks membership in this binary's validated index.
        names.setdefault(focus, (None, 0, "direct call"))
        queue = deque([focus])
    else:
        queue = deque(sorted(names))
        if entry in names:
            queue.remove(entry)
            queue.appendleft(entry)
    max_total = (
        min(BUDGET.instructions, BUDGET.preview_instructions)
        if preview
        else BUDGET.instructions
    )
    max_functions = (
        min(BUDGET.decoded_functions, BUDGET.preview_functions)
        if preview
        else BUDGET.decoded_functions
    )
    functions = []
    total = 0
    attempts = 0
    while queue and total < max_total and attempts < max_functions:
        attempts += 1
        origin = queue.popleft()
        name, size, basis = names[origin]
        va, offset, span = region(origin)
        ceiling = min(va + span, origin + size if size else va + span)
        todo = deque([origin])
        seen = {}
        occupied = set()
        partial = False
        while todo and len(seen) < BUDGET.per_function and total < max_total:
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
            footprint = range(addr, addr + ins.size)
            if not occupied.isdisjoint(footprint):
                gaps.add("Conflicting instruction boundaries omitted")
                partial = True
                continue
            occupied.update(footprint)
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
                if len(names) >= BUDGET.candidates:
                    gaps.add("Function candidate budget reached")
                else:
                    names[target] = (None, 0, "direct call")
                    if focus is None:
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
                name=name or f"sub_{origin:x}",
                start=hex(origin),
                source=basis,
                declared=size,
                partial=bool(todo) or partial,
                instructions=rows,
            )
        )
    if queue and not preview:
        gaps.add("Function or instruction budget reached")
    if not functions:
        gaps.add("No decodable function seeds")
    if any(f["partial"] for f in functions):
        gaps.add(
            "Partial decoding due to unresolved flow, bad bytes or instruction limits"
        )
    gaps.add(
        "Function boundaries are inferred. Indirect calls and unreferenced code may be missing"
    )
    extra = {}
    if focus is None and (
        preview or len(names) > BUDGET.eager_candidates or len(names) > len(functions)
    ):
        from .catalog import RECORD, SOURCES

        gaps.add("Only initial traversal contributes direct call targets")
        packed = bytearray(len(names) * RECORD.size)
        labels = {}
        for i, addr in enumerate(sorted(names)):
            name, size, source = names[addr]
            RECORD.pack_into(packed, i * RECORD.size, addr, size, SOURCES.index(source))
            if source in ("symbol", "export"):
                labels[hex(addr)] = name
        extra = dict(index=b64encode(packed).decode("ascii"), names=labels)
    return fit_response(
        dict(
            format=fmt,
            arch=arch,
            entry=hex(entry),
            regions=[list(area) for area in mapped],
            functions=functions,
            imports=sorted(set(imports)),
            exports=sorted(set(exports)),
            gaps=sorted(gaps),
            binding=cs.__version__,
            api=list(cs.cs_version()[:2]),
            load_ms=round(startup * 1000, 3),
            **extra,
        )
    )


class Decode(Analyzer):
    name = "review.capstone"
    title = "Function review"
    version = "1.1.0"

    def analyze(self, ctx):
        return self.result(
            details={"review": recover(ctx.data, ctx.extra.get("review_focus"))}
        )
