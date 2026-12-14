"""Synthetic in-memory x64 exception rows. No executables or native engines."""

from dataclasses import replace
import json
import pytest

from exsoftware.workstation import decoder, unwind


def table():
    # The final two rows describe adjacent ranges within the first function.
    data = bytearray(512)
    head = (0x1000, 0x1010, 0x3000)
    for off, record in enumerate(
        [head, (0x1010, 0x1020, 0x3010), (0x1020, 0x1030, 0x3030)]
    ):
        unwind.ROW.pack_into(data, 128 + off * 12, *record)
    data[256] = 1
    data[272] = data[304] = 0x21
    data[274] = 1  # One two-byte code, followed by alignment padding.
    unwind.ROW.pack_into(data, 280, *head)
    unwind.ROW.pack_into(data, 308, *head)
    return data


def read(data, size=36):
    sections = [
        (0x1000, 0, 128, True),
        (0x2000, 128, 128, False),
        (0x3000, 256, 256, False),
    ]
    gaps = set()
    rows = list(unwind.runtime_functions(data, sections, (0x2000, size), gaps))
    return rows, gaps


def test_merge_only_adjacent_chained_ranges():
    data = table()
    assert read(data) == ([(0x1000, 48)], set())
    data[304] = 1  # Adjacent independent function
    assert read(data) == ([(0x1000, 32), (0x1020, 16)], set())


@pytest.mark.parametrize(
    "offset, value",
    [
        (308, 4),  # Wrong parent RVA
        (152, 0x21),  # Discontiguous chain
        (156, 0xFF),  # Out-of-bounds code
        (160, 0xFC),  # Truncated unwind info
        (304, 0x29),  # A chain cannot also have an exception handler
    ],
)
def test_invalid_ranges_never_become_seeds(offset, value):
    data = table()
    data[offset] = value
    rows, gaps = read(data)
    assert rows == [(0x1000, 32)]
    assert gaps


def test_clip_unwind_directory_and_budget(monkeypatch):
    data = table()
    rows, gaps = read(data, 35)
    assert rows == [(0x1000, 32)]
    assert gaps
    monkeypatch.setattr(unwind, "BUDGET", replace(unwind.BUDGET, unwind_records=1))
    rows, gaps = read(data)
    assert rows == [(0x1000, 16)]
    assert "Unwind record budget reached" in gaps


def test_wire_limit_preserves_candidates_and_marks_partial(monkeypatch):
    monkeypatch.setattr(
        decoder, "BUDGET", replace(decoder.BUDGET, response_bytes=65536 + 512)
    )
    report = decoder.fit_response(
        dict(
            imports=["i" * 600],
            exports=[],
            index="unchanged",
            gaps=[],
            functions=[dict(instructions=["x" * 100] * 20, partial=False)],
        )
    )
    assert len(json.dumps(report)) <= 512
    assert report["index"] == "unchanged"
    assert report["functions"][0]["partial"]
    assert report["functions"][0]["instructions"]
    assert report["gaps"]
