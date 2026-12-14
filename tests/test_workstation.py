"""Core compatibility, import, storage and opt-in interpretation regressions."""

import json
from hashlib import sha256
import pytest

from exsoftware.analyzers.registry import all_specs
from exsoftware.workstation import service, store, explain
from exsoftware.workstation.documents import check


def test_core_registry_unchanged():
    assert len(all_specs()) == 16
    assert not any(s.name.startswith("review.") for s in all_specs())


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"hello",
        type("Oversized", (), {"__len__": lambda self: service.MAX_INPUT + 1})(),
    ],
    ids=["empty", "text", "oversize"],
)
def test_reject_out_of_scope(data):
    with pytest.raises(ValueError):
        service.analyze(data, "program")


def test_refuse_unverified_worker(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(
        service.IsolatedAnalyzerRunner,
        "run",
        lambda *a, **k: SimpleNamespace(
            status="completed",
            errors=[],
            details={"isolation": {"capabilities": {}, "workdir_removed": True}},
        ),
    )
    with pytest.raises(ValueError, match="controls"):
        service.run(service.CAP, b"MZ")


def test_reject_duplicate_or_unmatched(monkeypatch):
    row = dict(name="example", address="0x1000", code="sample")
    doc = dict(
        schema="exsoftware.ghidra",
        version=1,
        sha256="a" * 64,
        language="x86",
        engine="12.2",
        functions=[row],
        truncated=False,
    )
    monkeypatch.setattr(service, "run", lambda *a: (doc, {}))
    with pytest.raises(ValueError, match="SHA-256"):
        service.document(b"x", "b" * 64)
    doc["functions"].append(row)
    with pytest.raises(ValueError):
        check(doc)


def test_historical_coordinates():
    fields = ["repo", "a" * 40, 0, "x.c", "added", [3], "abc"]
    src = dict(
        id=sha256(json.dumps(fields).encode()).hexdigest(),
        commit="a" * 40,
        parent_index=0,
        path="x.c",
        snapshot_commit="a" * 40,
        evidence_kind="added",
        lines=[3, 3],
    )
    doc = dict(
        schema="haxy.citation",
        version=1,
        source=src,
        repository="repo",
        generation="d" * 64,
        excerpt="abc",
        excerpt_sha256=sha256(b"abc").hexdigest(),
        archived=True,
    )
    assert check(doc)["archived"]
    for key, value in [
        ("parent_index", 99),
        ("lines", [4, 4]),
        ("snapshot_commit", "c" * 40),
    ]:
        with pytest.raises(ValueError):
            check(dict(doc, source=dict(src, **{key: value})))


def simple():
    i = dict(
        va="0x1000",
        offset=0,
        raw="90",
        op="nop",
        args="",
        kind="next",
        target=None,
        falls=True,
    )
    f = dict(
        start="0x1000",
        name="demo",
        source="symbol",
        partial=False,
        declared=1,
        instructions=[i],
    )
    return dict(
        format="ELF",
        arch="x86-64",
        entry="0x1000",
        binding="5",
        api=[5, 0],
        load_ms=1,
        functions=[f],
        imports=[],
        exports=[],
        gaps=[],
    )


def test_address_and_byte_evidence():
    raw = simple()
    with pytest.raises(ValueError):
        service.normalize(raw, b"X", "k", "s")
    raw["functions"][0]["instructions"][0]["offset"] = -1
    with pytest.raises(ValueError):
        service.normalize(raw, b"X", "k", "s")


def test_stable_ids_reopen_and_corruption(tmp_path, monkeypatch):
    monkeypatch.setenv("EXSOFTWARE_REVIEW_DIR", str(tmp_path))
    first, second = [
        dict(service.normalize(simple(), bytes([144]), key, "s"), config={})
        for key in ("a", "b")
    ]
    assert first["functions"] == second["functions"]
    session = store.save(first, "one", False)
    store.save(second, "two", False)
    assert store.reopen(session)["functions"] == first["functions"]
    assert store.cached("a") == first and store.cached("missing") is None
    with store.connect() as db:
        db.execute("UPDATE analyses SET body='{}' WHERE id='a'")
    with pytest.raises(ValueError):
        store.reopen(session)


def test_reject_invented_model_references(monkeypatch):
    sample = service.normalize(simple(), bytes([144]), "k", "s")
    monkeypatch.setattr(explain, "reopen", lambda key: sample)
    responses = {
        "tags": {"models": [dict(name=explain.MODEL, size=100, digest="test")]},
        "ps": {"models": []},
        "show": {"details": {"format": "gguf"}},
        "generate": {
            "response": json.dumps(
                dict(rows=[8], inference="claim", uncertainty="unknown")
            )
        },
    }
    monkeypatch.setattr(explain, "request", lambda key, *a: responses[key])
    with pytest.raises(ValueError, match="citations"):
        explain.explain("k", sample["functions"][0]["id"])


def test_independent_budgets():
    from exsoftware.context import DEFAULT_MAX_BYTES
    from exsoftware.workstation.budgets import BUDGET
    from exsoftware.workstation.decoder import Decode

    assert 100 * 2**20 <= service.MAX_INPUT == BUDGET.input_bytes
    assert DEFAULT_MAX_BYTES == 64 * 2**20
    assert service.LIMITS.max_result_bytes == 8 * 2**20
    assert service.LIMITS.max_child_memory_bytes == 2**30
    assert service.LIMITS.analyzer_timeout_seconds == 30
    assert service.LIMITS.max_child_processes == 1
    assert Decode.version == service.CAP.version
    assert BUDGET.page_size < BUDGET.decoded_functions < BUDGET.candidates
    raw = simple()
    raw["functions"] *= BUDGET.decoded_functions + 1
    with pytest.raises(ValueError):
        service.normalize(raw, b"X", "k", "s")
