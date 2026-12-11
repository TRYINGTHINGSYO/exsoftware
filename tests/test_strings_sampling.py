from exsoftware.context import load_from_bytes
from exsoftware.analyzers.strings import StringsAnalyzer


def test_malformed_url_keeps_other_evidence_and_ipv6_host():
    data = b"https://[broken \nhttps://[::1] \nhttps://example.test/list(item)\n"
    result = StringsAnalyzer().analyze(load_from_bytes(data, name="urls.txt"))
    urls = result.details["urls"]
    assert [(item["url"], item["host"]) for item in urls] == [
        ("https://[broken", None), ("https://[::1]", "::1"),
        ("https://example.test/list(item)", "example.test"),
    ]


def test_strings_keep_counts_and_bounded_early_samples(monkeypatch):
    from exsoftware.analyzers import strings

    monkeypatch.setattr(strings, "MAX_STORED_STRINGS", 3)
    monkeypatch.setattr(strings, "MAX_INDICATORS", 2)
    data = b"plain text\n" * 15 + b"".join(
        f"https://example.test/item-{n}\n".encode() for n in range(15)
    )
    result = strings.StringsAnalyzer().analyze(load_from_bytes(data, name="batch.txt"))
    assert result.details["ascii_count"] == 30
    assert result.details["stored_count"] == 3
    assert result.details["strings"][0]["value"].endswith("item-0")
    assert result.details["strings"][2]["value"].endswith("item-2")
    assert len(result.details["urls"]) == 2
    assert result.details["indicator_limits"]["urls"] is True
    assert result.details["pattern_hit_counts"]["http-url"] == 15
