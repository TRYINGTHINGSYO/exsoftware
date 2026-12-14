"""Bounded Windows x64 RUNTIME_FUNCTION discovery over the file snapshot."""

from bisect import bisect_right
from struct import Struct

from .budgets import BUDGET

ROW = Struct("<III")


def runtime_functions(data, sections, directory, gaps):
    """Yield RVA and contiguous byte length, without instantiating pefile rows.

    Each section is (RVA, file offset, backed length, executable). Reject ambiguous
    maps and never follow pointers recursively. Chained records can describe
    additional ranges within a single function, including split prologues.
    """
    rva, length = directory
    if not (rva or length):
        return
    if not rva or not length or len(sections) > 128:
        gaps.add("Invalid or excessive x64 unwind directory mapping")
        return
    sections = sorted(s for s in sections if s[2])
    if any(a[0] + a[2] > b[0] for a, b in zip(sections, sections[1:])):
        gaps.add("Overlapping sections prevent x64 unwind discovery")
        return
    starts = [s[0] for s in sections]

    def locate(addr):
        i = bisect_right(starts, addr) - 1
        if i < 0:
            return None
        base, off, span, executable = sections[i]
        pos = off + addr - base
        available = min(base + span - addr, len(data) - pos)
        if available > 0:
            return pos, available, executable

    table = locate(rva)
    if not table:
        gaps.add("Unmapped x64 unwind directory")
        return
    offset, available, _ = table
    n = min(length, available) // ROW.size
    if n * ROW.size != length:
        gaps.add("Truncated or misaligned x64 unwind directory")
    if n > BUDGET.unwind_records:
        n = BUDGET.unwind_records
        gaps.add("Unwind record budget reached")

    owner = previous = None
    for pos in range(offset, offset + n * ROW.size, ROW.size):
        row = ROW.unpack_from(data, pos)
        lo, hi, info = row
        code = locate(lo)
        meta = locate(info)
        if (
            not 0 < lo < hi
            or not code
            or not code[2]
            or hi - lo > code[1]
            or not info
            or info % 4
            or not meta
            or meta[1] < 4
            or (previous and lo < previous[1])
        ):
            gaps.add("Invalid, unmapped or overlapping x64 unwind records skipped")
            continue
        ptr, room, _ = meta
        header = data[ptr]
        chained = bool(header & 0x20)
        handler = bool(header & 0x18)
        # The array of two-byte unwind codes is padded to a four-byte boundary.
        tail = 4 + ((data[ptr + 2] + 1) // 2) * 4
        if (
            (header & 7) not in (1, 2)
            or header & 0xC0
            or (chained and handler)
            or tail + (ROW.size if chained else 4 if handler else 0) > room
        ):
            gaps.add("Unsupported or truncated x64 unwind information skipped")
            continue
        if chained:
            parent = ROW.unpack_from(data, ptr + tail)
            if not owner or lo != previous[1] or parent not in (owner, previous):
                gaps.add("Unresolved or discontiguous chained ranges omitted")
                continue
        else:
            if owner:
                yield owner[0], previous[1] - owner[0]
            owner = row
        previous = row
    if owner:
        yield owner[0], previous[1] - owner[0]
