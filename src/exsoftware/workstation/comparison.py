"""Read result summaries only. Never open a database named by the document."""

from hashlib import sha256
import json
import math
import re
import unicodedata

from ..analyzers.registry import AnalyzerSpec
from ..isolate.control import checkpoint
from .documents import address, require

SPEC = AnalyzerSpec(
    "review.comparison",
    "1.0.0",
    "Comparison report",
    "exsoftware.workstation.comparison_reader",
    "Comparison",
)
MAX_ROWS = 8192
MAX_ENCODED = 3 * 1024**2
KINDS = ("best", "partial", "unreliable", "multimatch", "primary", "secondary")


def _label(value, limit=180):
    if value is None:
        return ""
    require(type(value) is str and len(value) <= 4096)
    clean = "".join(
        " " if unicodedata.category(c)[0] == "C" else c for c in value[:limit]
    )
    return clean if len(value) <= limit else clean[:-1] + "â€¦"


def _number(value):
    if value is None:
        return None
    require(type(value) in (int, float, str))
    score = float(value)
    require(math.isfinite(score) and 0 <= score <= 1)
    return score


def _side(va, name, nodes=None):
    if isinstance(va, str):
        require(re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,16}", va))
        va = int(va, 16)
    require(type(va) is int and 0 <= va < 2**64)
    if nodes is not None:
        require(
            type(nodes) is int
            or (type(nodes) is str and re.fullmatch(r"[0-9]{1,10}", nodes))
        )
        nodes = int(nodes)
        require(0 <= nodes < 2**32)
    return [hex(va), _label(name), nodes]


def validate(report):
    """Rebuild the trusted UI shape and flag repeated endpoints globally."""
    require(type(report) is dict)
    provider = report["provider"]
    require(provider in ("BinDiff", "Diaphora") and type(report["truncated"]) is bool)
    source = report["rows"]
    require(type(source) is list and len(source) <= MAX_ROWS)
    rows = []
    seen = [{}, {}]
    budget = MAX_ENCODED
    for index, row in enumerate(source):
        if index % 64 == 0:
            checkpoint()
        require(type(row) is list and len(row) == 6)
        kind, a, b, sim, conf, description = row
        require(kind in (("pair",) if provider == "BinDiff" else KINDS))
        require(
            (a is None) == (kind == "secondary") and (b is None) == (kind == "primary")
        )
        require(provider == "BinDiff" or conf is None)
        require(a is not None and b is not None or sim is None)
        sides = []
        ambiguous = kind == "multimatch"
        for i, item in enumerate((a, b)):
            if item is None:
                sides.append(None)
                continue
            require(type(item) is list and len(item) == 3)
            va = address(item[0])
            sides.append(_side(va, item[1], item[2]))
            previous = seen[i].setdefault(va, index)
            if previous != index:
                ambiguous = True
                rows[previous][-1] = True
        checked = [kind, *sides, _number(sim), _number(conf), _label(description)]
        budget -= len(json.dumps(checked)) + 2
        require(budget >= 0)
        rows.append([*checked, ambiguous])
    return dict(provider=provider, rows=rows, truncated=report["truncated"])


def review(data):
    from .service import MAX_DOCUMENT, run

    if not 0 < len(data) <= MAX_DOCUMENT:
        raise ValueError("Select a comparison report up to 4 MiB")
    checkpoint("Reading comparison evidence in isolation")
    raw, isolation = run(SPEC, data)
    checkpoint("Checking reported pairs")
    try:
        result = validate(raw)
    except (KeyError, TypeError, OverflowError) as exc:
        raise ValueError("Invalid comparison evidence") from exc
    checkpoint("Preparing comparison review", commit=True)
    return dict(result, sha256=sha256(data).hexdigest(), isolation=isolation)
