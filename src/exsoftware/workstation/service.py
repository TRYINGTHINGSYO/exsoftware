"""Opt-in coordinator. Only the existing contained workers parse executable bytes."""

from collections import OrderedDict
from threading import Lock
from secrets import token_hex
from contextlib import nullcontext
from dataclasses import asdict
from hashlib import sha256
from importlib import metadata
import os
from pathlib import Path
import sys
from time import perf_counter

from ..analyzers.registry import AnalyzerSpec
from ..context import load_from_bytes
from ..isolate.control import checkpoint, current
from ..isolate.runner import IsolatedAnalyzerRunner
from ..isolate.winruntime import application_package_fingerprint, decoder_runtime
from ..limits import RecursionLimits
from . import store, catalog
from .budgets import BUDGET
from .documents import address, check, require, text

CACHE_SCHEMA = 2
CAP = AnalyzerSpec(
    "review.capstone",
    "1.1.0",
    "Function review",
    "exsoftware.workstation.decoder",
    "Decode",
)
DOC = AnalyzerSpec(
    "review.document",
    "1.0.0",
    "Review document",
    "exsoftware.workstation.documents",
    "Document",
)
LIMITS = RecursionLimits(
    max_result_bytes=BUDGET.response_bytes, analyzer_timeout_seconds=30
)
MAX_INPUT = BUDGET.input_bytes
MAX_DOCUMENT = 4 * 1024 * 1024


def run(spec, data, *, focus=None, sha=None):
    ctx = load_from_bytes(data, name="input.bin", max_bytes=MAX_INPUT)
    checksum = sha or sha256(data).hexdigest()
    ctx.artifact_id = "sha256:" + checksum
    ctx.analyzed_hashes = {"sha256": checksum}
    if focus is not None:
        ctx.extra["review_focus"] = focus
    checkpoint()
    result = IsolatedAnalyzerRunner(LIMITS).run(
        spec, ctx, timeout=LIMITS.analyzer_timeout_seconds
    )
    iso = result.details["isolation"]
    if current.get() and current.get().stop.is_set():
        if not iso.get("workdir_removed") or iso.get("still_alive"):
            raise ValueError("Cancellation cleanup could not be confirmed")
        checkpoint()
    states = iso["capabilities"]
    if result.status != "completed" or result.errors:
        error = result.errors[0].message if result.errors else result.status
        raise ValueError(f"{spec.title} {result.status} · {error[:200]}")
    required = (
        "process_boundary",
        "filesystem_restriction",
        "memory_limit",
        "wall_clock",
        "output_limit",
        "temporary_storage",
    )
    if not iso.get("workdir_removed") or any(
        states.get(k) != "enforced" for k in required
    ):
        raise ValueError("Worker controls or cleanup incomplete")
    return result.details["review"], dict(
        mechanism=iso["mechanism"],
        capabilities=states,
        duration_ms=round(result.duration_ms, 2),
        child_ms=result.details.get("child_duration_ms"),
    )


def normalize(raw, data, key, sha):
    require(raw["arch"] in ("x86", "x86-64", "ARM64"))
    require(raw["format"] == ("PE" if data.startswith(b"MZ") else "ELF"))
    require(
        isinstance(raw["functions"], list)
        and len(raw["functions"]) <= BUDGET.decoded_functions
    )
    out = dict(
        arch=raw["arch"],
        format=raw["format"],
        entry=address(raw["entry"]),
        binding=text(raw["binding"]),
        api=raw["api"],
        load_ms=float(raw["load_ms"]),
    )
    for field in ("imports", "exports", "gaps"):
        require(isinstance(raw[field], list) and len(raw[field]) <= 4096)
        out[field] = [text(v, 410) for v in raw[field]]
    if "regions" in raw:
        out["regions"] = catalog.regions(raw, len(data))
    if "index" in raw:
        out.update(index=raw["index"], names=raw["names"])
    total = 0
    starts = set()
    functions = []
    for f in raw["functions"]:
        require(f["source"] in ("entry", "direct call", "unwind", "symbol", "export"))
        va = address(f["start"])
        require(va not in starts and type(f["partial"]) is bool)
        require(type(f["declared"]) is int and 0 <= f["declared"] < 2**64)
        starts.add(va)
        symbol = store.digest("function", sha, va)
        rows = []
        end = int(va, 16)
        for i in f["instructions"]:
            total += 1
            require(total <= BUDGET.instructions and len(rows) < BUDGET.per_function)
            a = address(i["va"])
            pos = i["offset"]
            rawhex = text(i["raw"], 32)
            length = len(rawhex) // 2
            require(
                type(pos) is int
                and pos >= 0
                and length
                and data[pos : pos + length].hex() == rawhex
            )
            if "regions" in out:
                require(
                    any(
                        lo <= int(a, 16)
                        and int(a, 16) + length <= lo + span
                        and pos == off + int(a, 16) - lo
                        for lo, off, span in out["regions"]
                    )
                )
            require(int(a, 16) >= end and (rows or a == va))
            end = int(a, 16) + length
            require(
                i["kind"] in ("call", "branch", "return", "next")
                and type(i["falls"]) is bool
            )
            target = address(i["target"]) if i["target"] is not None else None
            rows.append(
                dict(
                    id=store.digest("instruction", sha, a, pos, rawhex),
                    va=a,
                    offset=pos,
                    raw=rawhex,
                    op=text(i["op"], 64),
                    args=text(i["args"]),
                    kind=i["kind"],
                    target=target,
                    falls=i["falls"],
                )
            )
        require(rows)
        functions.append(
            dict(
                id=symbol,
                start=va,
                name=text(f["name"]),
                source=text(f["source"]),
                declared=f["declared"],
                size=sum(len(i["raw"]) // 2 for i in rows),
                partial=f["partial"],
                instructions=rows,
                signature=store.digest(
                    [(int(r["va"], 16) - int(va, 16), r["raw"]) for r in rows]
                ),
            )
        )
    return dict(
        out,
        schema="exsoftware.review",
        version=1,
        id=key,
        sha256=sha,
        functions=functions,
        bytes=len(data),
    )


def configuration():
    try:
        package = metadata.distribution("capstone")
        if package.version != "5.0.9":
            raise ValueError("This prototype requires Capstone 5.0.9")
        root = Path(package.locate_file("capstone"))
        checksum = application_package_fingerprint(root)
        config = dict(
            cache_schema=CACHE_SCHEMA,
            review_schema=1,
            index_schema=1,
            budgets=asdict(BUDGET),
            adapter=CAP.version,
            package=package.version,
            decoder_sha256=checksum,
            elf=metadata.version("pyelftools"),
            pe=metadata.version("pefile"),
            platform=sys.platform,
            python=sys.version,
            limits=LIMITS.to_dict(),
            application=application_package_fingerprint(),
        )
    except metadata.PackageNotFoundError as exc:
        raise ValueError("Install the workstation extra to enable decoding") from exc
    return root, config


def decode(data, sha, key, root, config, focus=None):
    runtime = (
        decoder_runtime(
            root, config["decoder_sha256"], pe=config["pe"], elf=config["elf"]
        )
        if os.name == "nt"
        else nullcontext()
    )
    checkpoint(
        "Decoding selected function"
        if focus is not None
        else "Indexing functions and decoding preview"
    )
    with runtime:
        raw, isolation = run(CAP, data, focus=focus, sha=sha)
    checkpoint("Validating instruction bytes")
    try:
        report = normalize(raw, data, key, sha)
        require("regions" in report)
    except (KeyError, ValueError, TypeError, OverflowError) as exc:
        raise ValueError("Rejected inconsistent decoder evidence") from exc
    return dict(report, config=config, isolation=isolation)


# Two active views at most, independent of the number of saved sessions.
# Only an explicit file selection supplies the immutable bytes for new work.
_views = OrderedDict()
_lock = Lock()


def publish(report, data=None, index=None):
    if "index" not in report:
        return report
    index = index or catalog.Catalog(report)
    token = token_hex(16)
    result = {
        k: v
        for k, v in report.items()
        if k not in ("index", "names", "regions", "functions")
    }
    result.update(index.page(), view=token)
    if report["session"]:
        store.mark_saved(report["id"], result)
    with _lock:
        _views[token] = (index, data, report["id"], report["config"], report["session"])
        if len(_views) > BUDGET.active_reviews:
            _views.popitem(last=False)
    return result


def active(token):
    with _lock:
        if token not in _views:
            raise ValueError("Review expired. Reopen the file or saved review.")
        _views.move_to_end(token)
        return _views[token]


def page(token, offset=0, q=""):
    index, _, key, _, session = active(token)
    result = index.page(offset, q)
    if session:
        store.mark_saved(key, result)
    return result


def detail(token, start):
    checkpoint("Checking saved instruction evidence")
    index, data, key, settings, session = active(token)
    va = int(address(start), 16)
    index.locate(va)
    if session:
        saved = store.detail(key, hex(va))
        if saved is not None:
            require(saved["start"] == hex(va))
            index.verify(saved)
            checkpoint("Preparing saved detail", commit=True)
            return dict(saved, saved_detail=True, reused=True)
    preview = index.preview.get(hex(va))
    if preview and not preview["partial"]:
        return preview
    if data is None:
        if preview:
            return preview
        raise ValueError("Open the matching binary to decode this unsaved candidate.")
    root, config = configuration()
    if config != settings:
        raise ValueError("Decoder or settings changed. Reopen the binary.")
    report = decode(data, index.sha, key, root, config, va)
    if len(report["functions"]) != 1:
        raise ValueError(
            "Unable to decode this candidate. Its boundary may be uncertain."
        )
    fn = report["functions"][0]
    require(fn["start"] == hex(va))
    index.verify(fn)
    checkpoint("Preparing function evidence", commit=True)
    observation = dict(fn, isolation=report["isolation"], gaps=report["gaps"])
    if session:
        if store.save_detail(key, observation):
            observation["saved_detail"] = True
        else:
            observation["gaps"].append(
                "Evidence quota reached. This selection was not saved."
            )
    return observation


def reopen(session):
    return publish(store.reopen(session))


def analyze(data, name, persist=False):
    start = perf_counter()
    if not 0 < len(data) <= MAX_INPUT or not data.startswith((b"MZ", b"\x7fELF")):
        raise ValueError(f"Select a PE or ELF file up to {MAX_INPUT // 2**20} MiB")
    checkpoint("Hashing binary and checking decoder")
    sha = sha256(data).hexdigest()
    root, config = configuration()
    key = store.digest(sha, config)
    checkpoint("Checking saved analysis" if persist else "Preparing isolated worker")
    report = store.cached(key) if persist else None
    hit = report is not None
    if hit and (
        report["sha256"] != sha
        or report["config"] != config
        or report["bytes"] != len(data)
    ):
        raise ValueError("Cached analysis does not match the input and settings")
    if not hit:
        report = decode(data, sha, key, root, config)
    checkpoint("Validating candidate index")
    index = catalog.Catalog(report) if "index" in report else None
    name = Path(name).name[:200]
    checkpoint("Saving evidence" if persist else "Preparing first page", commit=True)
    session = store.save(report, name, hit) if persist else None
    return publish(
        dict(
            report,
            name=name,
            cached=hit,
            session=session,
            documents=[],
            elapsed_ms=round((perf_counter() - start) * 1000, 2),
        ),
        data,
        index,
    )


def document(data, sha, session=None):
    if not 0 < len(data) <= MAX_DOCUMENT:
        raise ValueError("Document size exceeds the 4 MiB limit")
    raw, isolation = run(DOC, data)
    try:
        doc = check(raw)
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        raise ValueError("Invalid evidence document") from exc
    if doc.get("sha256", sha) != sha:
        raise ValueError("Ghidra SHA-256 does not match this binary")
    doc.update(import_isolation=isolation, document_sha256=sha256(data).hexdigest())
    if session:
        original = store.reopen(session)
        if original["sha256"] != sha:
            raise ValueError("Mismatched saved session")
        docs = [d for d in original["documents"] if d["schema"] != doc["schema"]]
        session = store.save(original, original["name"], True, docs + [doc])
    return dict(document=doc, session=session)
