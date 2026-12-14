"""Strict, versioned import contracts for isolated worker and parent checks."""

from hashlib import sha256
import json
import re

from ..analyzers.base import Analyzer
from ..isolate.wire import decode


def require(ok):
    if not ok:
        raise ValueError("Invalid or unsupported evidence document")


def text(value, maximum=256):
    require(isinstance(value, str) and len(value) <= maximum)
    return value


def address(value):
    require(re.fullmatch("0x[0-9a-f]{1,16}", text(value, 18)))
    return hex(int(value, 16))


def check(doc):
    require(
        isinstance(doc, dict)
        and type(doc.get("version")) is int
        and doc["version"] == 1
    )
    if doc.get("schema") == "exsoftware.ghidra":
        require(isinstance(doc["functions"], list) and len(doc["functions"]) <= 512)
        require(re.fullmatch("[a-fA-F0-9]{64}", text(doc["sha256"])))
        require(type(doc["truncated"]) is bool)
        seen, rows = set(), []
        for f in doc["functions"]:
            va = address(f["address"])
            require(va not in seen)
            seen.add(va)
            rows.append(
                dict(address=va, name=text(f["name"]), code=text(f["code"], 32768))
            )
        return dict(
            schema=doc["schema"],
            version=1,
            sha256=doc["sha256"].lower(),
            engine=text(doc["engine"]),
            language=text(doc["language"]),
            functions=rows,
            truncated=doc["truncated"],
        )
    require(doc.get("schema") == "haxy.citation")
    s, excerpt, repo = (
        doc["source"],
        text(doc["excerpt"], 262144),
        text(doc["repository"], 80),
    )
    require(sha256(excerpt.encode()).hexdigest() == doc["excerpt_sha256"])
    require(re.fullmatch("[A-Za-z0-9_.-]+", repo))
    for key in ("commit", "snapshot_commit"):
        require(re.fullmatch("(?:[a-f0-9]{40}|[a-f0-9]{64})", text(s[key])))
    require(type(s["parent_index"]) is int and s["parent_index"] >= 0)
    require(s["evidence_kind"] in ("added", "deleted", "snapshot", "context"))
    require(s["evidence_kind"] == "deleted" or s["snapshot_commit"] == s["commit"])
    require(isinstance(s["lines"], list) and len(s["lines"]) == 2)
    a, b = s["lines"]
    require(
        type(a) is int
        and type(b) is int
        and 0 < a <= b < 2**32
        and b - a == excerpt.count("\n")
    )
    generation = doc.get("generation")
    require(generation is None or re.fullmatch("[a-f0-9]{64}", text(generation)))
    fields = [
        repo,
        s["commit"],
        s["parent_index"],
        text(s["path"], 4096),
        s["evidence_kind"],
        list(range(a, b + 1)),
        excerpt,
    ]
    require(
        sha256(json.dumps(fields, ensure_ascii=False).encode()).hexdigest() == s["id"]
    )
    return dict(
        schema=doc["schema"],
        version=1,
        repository=repo,
        generation=generation,
        source={
            k: s[k]
            for k in (
                "id",
                "commit",
                "snapshot_commit",
                "parent_index",
                "path",
                "lines",
                "evidence_kind",
            )
        },
        excerpt=excerpt,
        excerpt_sha256=doc["excerpt_sha256"],
        archived=doc.get("archived") is True,
    )


class Document(Analyzer):
    name = "review.document"
    version = "1.0.0"
    title = "Review import"

    def analyze(self, ctx):
        return self.result(details={"review": check(decode(ctx.data))})
