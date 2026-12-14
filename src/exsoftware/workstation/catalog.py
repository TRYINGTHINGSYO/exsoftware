"""Compact, bounded index exchanged with a disposable decoder.

Only the child reads executable metadata. Validate every candidate before
publishing any page, including entries beyond the first display window.
"""

from base64 import b64decode
from bisect import bisect_left
from struct import Struct

from .budgets import BUDGET
from .documents import address, require, text

RECORD = Struct("<QIB")
SOURCES = ("unwind", "entry", "symbol", "export", "direct call")


def regions(raw, length):
    spans = raw["regions"]
    require(isinstance(spans, list) and 0 < len(spans) <= 128)
    end = 0
    for item in spans:
        require(isinstance(item, list) and len(item) == 3)
        require(all(type(v) is int for v in item))
        va, off, size = item
        require(va >= end and size > 0 and off >= 0 and off + size <= length)
        end = va + size
        require(end <= 2**64)
    return spans


class Catalog:
    def __init__(self, report):
        spans = regions(report, report["bytes"])
        names = report["names"]
        require(isinstance(names, dict) and len(names) <= BUDGET.symbols)
        self.names = {int(address(k), 16): text(v) for k, v in names.items()}
        self.records = b64decode(
            text(report["index"], 4 * ((BUDGET.candidates * RECORD.size + 2) // 3)),
            validate=True,
        )
        require(
            len(self.records) % RECORD.size == 0
            and len(self.records) <= BUDGET.candidates * RECORD.size
        )
        self.starts = []
        self.labels = []
        self.sha = report["sha256"]
        self.preview = {f["start"]: f for f in report["functions"]}
        last = -1
        arm = report["arch"] == "ARM64"
        segment = named = 0
        for va, size, kind in RECORD.iter_unpack(self.records):
            while segment < len(spans) and va >= spans[segment][0] + spans[segment][2]:
                segment += 1
            require(segment < len(spans))
            start, _, length = spans[segment]
            require(last < va and start <= va and va + size <= start + length)
            require(kind < len(SOURCES) and not (arm and va % 4))
            if SOURCES[kind] in ("symbol", "export"):
                require(va in self.names)
                named += 1
            else:
                require(va not in self.names)
            self.starts.append(va)
            self.labels.append(f"{self.name(va, kind).casefold()} {va:#x}")
            last = va
        require(named == len(names))
        for fn in self.preview.values():
            self.verify(fn)

    def name(self, va, kind):
        if SOURCES[kind] == "entry":
            return "entry"
        return self.names.get(va, f"sub_{va:x}")

    def locate(self, va):
        pos = bisect_left(self.starts, va)
        if pos == len(self.starts) or self.starts[pos] != va:
            raise ValueError("Address is not in this review")
        return pos

    def row(self, pos):
        from .store import digest

        va, size, kind = RECORD.unpack_from(self.records, pos * RECORD.size)
        key = hex(va)
        return dict(
            start=key,
            name=self.name(va, kind),
            declared=size,
            source=SOURCES[kind],
            id=digest("function", self.sha, key),
        )

    def verify(self, fn):
        expected = self.row(self.locate(int(fn["start"], 16)))
        require(all(fn[k] == v for k, v in expected.items()))

    def page(self, offset=0, q=""):
        require(type(offset) is int and 0 <= offset <= BUDGET.candidates)
        needle = text(q, 128).strip().casefold()
        total = len(self.starts)
        limit = BUDGET.page_size
        if needle:
            positions = []
            count = 0
            for pos, label in enumerate(self.labels):
                if needle in label:
                    if offset <= count < offset + limit:
                        positions.append(pos)
                    count += 1
        else:
            count = total
            positions = range(offset, min(offset + limit, total))
        items = []
        for pos in positions:
            key = hex(self.starts[pos])
            items.append(self.preview.get(key) or self.row(pos))
        return dict(
            total=total, matches=count, offset=offset, page_size=limit, functions=items
        )
