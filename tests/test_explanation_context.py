"""Verify the actual evidence sent to the local explanation model, without running one."""
import json

from exsoftware.workstation import explain


def review(prefix, count=100):
    rows = [dict(id=f"{prefix}-{n}", va=hex(0x1000 + n), op="nop", args="",
                 kind="next", target=None) for n in range(count)]
    rows[70].update(op="call", kind="call", target="0x2000", args="0x2000")
    rows[-1].update(op="ret", kind="return")
    f = dict(id=prefix, start="0x1000", name="main", source="symbol",
             partial=True, instructions=rows)
    return dict(arch="x86-64", functions=[f, dict(id="callee", start="0x2000",
                name="known_callee", source="symbol", partial=False, instructions=[])])


def mock_model(monkeypatch, callback):
    def request(key, body=None):
        if key == "show":
            return {"details": {"format": "gguf"}}
        if key == "tags":
            return {"models": [dict(name=explain.MODEL, size=100, digest="fixture")]}
        if key == "ps":
            return {"models": []}
        assert key == "generate"
        return {"response": json.dumps(dict(inference="mock", uncertainty="mock", rows=callback(body)))}
    monkeypatch.setattr(explain, "request", request)


def test_single_function_context_and_citations(monkeypatch):
    sample = review("main")
    monkeypatch.setattr(explain, "reopen", lambda _: sample)

    def check(body):
        prompt = body["prompt"]
        assert "Only one input exists" not in prompt
        assert "Do not assume a parameter" in prompt
        assert "omitted rows" in prompt
        rows = json.loads(prompt.rsplit(" Evidence ", 1)[1])
        assert len(rows) == 24
        assert rows[0][2] == "0x1000" and rows[-1][2] == hex(0x1000 + 99)
        call = next(row for row in rows if row[4] == "0x2000")
        assert call[7] == "known_callee"
        assert body["options"]["num_ctx"] == 4096
        return [call[0]]

    mock_model(monkeypatch, check)
    result = explain.explain("session", "main")
    assert result["coverage"] == [dict(side=0, provided=24, decoded=100, partial=True)]
    assert result["sources"] == [dict(side=0, id="main-70")]


def test_comparison_keeps_original_input_contract(monkeypatch):
    reports = {"a": review("a"), "b": review("b")}
    monkeypatch.setattr(explain, "reopen", reports.__getitem__)

    def check(body):
        rows = json.loads(body["prompt"].rsplit(" Evidence ", 1)[1])
        assert len(rows) == 48 and all(len(row) == 4 for row in rows)
        assert rows[23][:2] == [23, 0] and rows[24][:2] == [24, 1]
        return [0, 24]

    mock_model(monkeypatch, check)
    result = explain.explain("a", "a", "b")
    assert result["sources"] == [dict(side=0, id="a-0"), dict(side=1, id="b-0")]
