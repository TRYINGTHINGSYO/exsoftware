"""Exercise persistent index and detail reuse with a deterministic worker double."""

from base64 import b64encode
from collections import OrderedDict
from dataclasses import replace

import pytest

from exsoftware.workstation import catalog, service, store

DATA = b"MZ\xc3\xc3\x00"
START = "0x1000"


@pytest.fixture
def calls(monkeypatch, tmp_path):
    monkeypatch.setenv("EXSOFTWARE_REVIEW_DIR", str(tmp_path / "reviews"))
    monkeypatch.setattr(service, "_views", OrderedDict())
    calls = []

    def decode(data, sha, key, root, config, focus=None):
        calls.append(focus)
        raw = dict(
            arch="x86-64",
            format="PE",
            entry=START,
            binding="test",
            api=[5, 0],
            load_ms=1,
            imports=[],
            exports=[],
            gaps=[],
            functions=[],
            regions=[[4096, 2, 2]],
        )
        if focus is None:
            records = b"".join(catalog.RECORD.pack(va, 1, 0) for va in (4096, 4097))
            raw.update(index=b64encode(records).decode("ascii"), names={})
        else:
            ins = dict(
                va=hex(focus),
                offset=2 + focus - 4096,
                raw="c3",
                op="ret",
                args="",
                kind="return",
                falls=False,
                target=None,
            )
            raw["functions"].append(
                dict(
                    start=hex(focus),
                    name=f"sub_{focus:x}",
                    source="unwind",
                    declared=1,
                    partial=False,
                    instructions=[ins],
                )
            )
        result = service.normalize(raw, data, key, sha)
        return dict(result, config=config, isolation={"mechanism": "test"})

    monkeypatch.setattr(service, "decode", decode)
    return calls


def test_unsaved_views_do_not_read_or_write_cache(calls, tmp_path):
    def private():
        review = service.analyze(DATA, "private.bin")
        assert not review["cached"] and review["session"] is None
        service.detail(review["view"], START)

    private()
    assert not (tmp_path / "reviews").exists()
    saved = service.analyze(DATA, "saved.bin", persist=True)
    service.detail(saved["view"], START)
    private()
    assert calls == [None, 4096] * 3
    assert [row["name"] for row in store.recent()] == ["saved.bin"]


def test_content_hit_and_reopen_without_binary(calls):
    first = service.analyze(DATA, "first.bin", persist=True)
    assert not first["cached"]
    fn = service.detail(first["view"], START)
    assert fn["instructions"][0]["raw"] == "c3"
    assert fn["saved_detail"] and not fn.get("reused")
    service._views.clear()
    hit = service.analyze(DATA, "renamed.bin", persist=True)
    assert hit["cached"] and hit["id"] == first["id"]
    assert hit["session"] != first["session"]
    assert hit["functions"][0]["saved_detail"]
    assert service.detail(hit["view"], START) == dict(fn, reused=True)
    service._views.clear()
    original = service.reopen(first["session"])
    assert original["name"] == "first.bin"
    assert service.detail(original["view"], START) == dict(fn, reused=True)
    with pytest.raises(ValueError, match="matching binary"):
        service.detail(original["view"], "0x1001")
    assert calls == [None, 4096]


@pytest.mark.parametrize(
    "change", ["bytes", "adapter", "parser", "decoder", "budget", "schema"]
)
def test_invalidation_preserves_historical_evidence(change, calls, monkeypatch):
    first = service.analyze(DATA, "test.bin", persist=True)
    original = service.detail(first["view"], START)
    data = DATA
    if change == "bytes":
        data = DATA[:-1] + b"\x01"
    elif change == "adapter":
        monkeypatch.setattr(service, "CAP", replace(service.CAP, version="test"))
    elif change == "parser":
        version = service.metadata.version
        monkeypatch.setattr(
            service.metadata,
            "version",
            lambda name: "test" if name == "pyelftools" else version(name),
        )
    elif change == "decoder":
        fingerprint = service.application_package_fingerprint
        monkeypatch.setattr(
            service,
            "application_package_fingerprint",
            lambda *args: "b" * 64 if args else fingerprint(),
        )
    elif change == "budget":
        budget = service.BUDGET
        monkeypatch.setattr(
            service, "BUDGET", replace(budget, per_function=budget.per_function - 1)
        )
    else:
        monkeypatch.setattr(service, "CACHE_SCHEMA", service.CACHE_SCHEMA + 1)
    changed = service.analyze(data, "test.bin", persist=True)
    assert not changed["cached"] and changed["id"] != first["id"]
    service.detail(changed["view"], START)
    old = service.reopen(first["session"])
    assert old["id"] == first["id"] and old["config"] == first["config"]
    assert service.detail(old["view"], START) == dict(original, reused=True)
    assert calls == [None, 4096, None, 4096]


def test_document_session_inherits_saved_detail(calls, monkeypatch):
    review = service.analyze(DATA, "test.bin", persist=True)
    original = service.detail(review["view"], START)
    doc = dict(
        schema="exsoftware.ghidra",
        version=1,
        sha256=review["sha256"],
        engine="test",
        language="x86",
        functions=[dict(address=START, name="sample", code="return;")],
        truncated=False,
    )
    monkeypatch.setattr(service, "run", lambda *args: (doc, {}))
    attached = service.document(b"test", review["sha256"], review["session"])
    assert attached["session"] != review["session"]
    assert not store.reopen(review["session"])["documents"]
    reopened = service.reopen(attached["session"])
    assert reopened["documents"] == [attached["document"]]
    assert service.detail(reopened["view"], START) == dict(original, reused=True)
    assert calls == [None, 4096]


def test_reject_corrupt_saved_detail(calls):
    review = service.analyze(DATA, "test.bin", persist=True)
    service.detail(review["view"], START)
    with store.connect() as db:
        assert db.execute("UPDATE decoded SET body='{}'").rowcount == 1
    with pytest.raises(ValueError, match="Damaged saved function evidence"):
        service.detail(service.reopen(review["session"])["view"], START)
    assert calls == [None, 4096]


def test_detail_quota_discloses_gap_and_keeps_first_observation(calls, monkeypatch):
    monkeypatch.setattr(store, "BUDGET", replace(store.BUDGET, saved_details=1))
    review = service.analyze(DATA, "test.bin", persist=True)
    first = service.detail(review["view"], START)
    second = service.detail(review["view"], "0x1001")
    assert not second.get("saved_detail")
    assert any("quota" in gap for gap in second["gaps"])
    reopened = service.reopen(review["session"])
    assert service.detail(reopened["view"], START) == dict(first, reused=True)
    with pytest.raises(ValueError, match="matching binary"):
        service.detail(reopened["view"], "0x1001")
    assert calls == [None, 4096, 4097]


def test_staged_runtime_tracks_both_parser_versions(tmp_path):
    from exsoftware.isolate import winruntime

    def location(pe, elf):
        with winruntime.decoder_runtime(tmp_path, "identical", pe=pe, elf=elf):
            return winruntime._staged_root(tmp_path, "app", "sid")

    root = location("one", "two")
    assert root == location("one", "two")
    assert root != location("new", "two")
    assert root != location("one", "new")
    assert root != winruntime._staged_root(tmp_path, "app", "sid")
