"""Validate the worker index and pagination without starting a parser."""

from base64 import b64encode

import pytest

from exsoftware.isolate.snapshot import parent_context_extra
from exsoftware.context import load_from_bytes
from exsoftware.workstation import catalog, service
from exsoftware.workstation.budgets import BUDGET


def packed(rows):
    return b64encode(b"".join(catalog.RECORD.pack(*r) for r in rows)).decode("ascii")


def report(n=135):
    rows = [(4096 + i * 4, 4, 0) for i in range(n)]
    rows[-1] = (*rows[-1][:2], 2)
    return dict(
        index=packed(rows),
        names={hex(rows[-1][0]): "Unit_Price"},
        functions=[],
        sha256="a" * 64,
        id="x",
        session=None,
        arch="x86-64",
        config={},
        regions=[[4096, 0, 4 * n]],
        bytes=4 * n,
    )


def test_full_index_search_and_page_boundaries():
    original = report()
    first = service.publish(original)
    assert first["total"] == first["matches"] == 135
    assert len(first["functions"]) == BUDGET.page_size
    assert not {"index", "names", "regions"} & first.keys()
    token = first["view"]
    rows = [
        row
        for start in range(0, 135, 64)
        for row in service.page(token, start)["functions"]
    ]
    assert [int(row["start"], 16) for row in rows] == list(
        range(4096, 4096 + 135 * 4, 4)
    )
    assert service.page(token, q="pRiCe")["functions"] == [rows[-1]]
    assert service.page(token, q=rows[-1]["start"])["functions"] == [rows[-1]]
    assert not service.page(token, 135)["functions"]
    with pytest.raises(ValueError):
        service.page(token, q="x" * 129)
    with pytest.raises(ValueError, match="not in this review"):
        service.detail(token, "0x1001")
    with pytest.raises(ValueError, match="matching binary"):
        service.detail(token, rows[-1]["start"])
    for _ in range(BUDGET.active_reviews):
        service.publish(original)
    with pytest.raises(ValueError, match="expired"):
        service.page(token)


@pytest.mark.parametrize(
    "index",
    [
        "???",
        "YQ==",
        packed([(4096, 4, 0)] * 2),
        packed([(4096, 9999, 0)]),
        packed([(4096, 4, 5)]),
        packed([(4096, 4, 2)]),
        packed([(4095, 1, 0)]),
        packed([(4100, 1, 0), (4096, 1, 0)]),
    ],
)
def test_reject_damaged_indexes(index):
    with pytest.raises(ValueError):
        catalog.Catalog(dict(report(), names={}, index=index))


def test_index_rejects_mismatched_detail():
    idx = catalog.Catalog(report())
    with pytest.raises(ValueError):
        idx.verify(dict(idx.row(0), name="wrong"))
    with pytest.raises(ValueError):
        catalog.Catalog(dict(report(), regions=[[4096, 0, 999999]]))


def test_focus_only_reaches_review_decoder():
    ctx = load_from_bytes(b"MZ", name="sample", extra={"review_focus": 42, "secret": 3})
    assert parent_context_extra(ctx, analyzer_id="pe") == {}
    assert parent_context_extra(ctx, analyzer_id="review.capstone") == {
        "review_focus": 42
    }
    ctx.extra["review_focus"] = True
    with pytest.raises(ValueError):
        parent_context_extra(ctx, analyzer_id="review.capstone")


def test_modest_symbol_sets_keep_eager_review(monkeypatch):
    from exsoftware.workstation import decoder

    # Synthetic, single-byte returns. No executable is loaded or executed.
    n = 96

    def image(data, gaps):
        symbols = {4096 + i: (f"named_{i}", 1, "symbol") for i in range(n)}
        return "x86-64", 4096, [(4096, 2, n)], symbols, [], []

    monkeypatch.setattr(decoder, "pe_image", image)
    result = decoder.recover(b"MZ" + b"\xc3" * n)
    assert "index" not in result and len(result["functions"]) == n
    assert all(not f["partial"] for f in result["functions"])
