"""Join the real Function Lab index to the frozen MSVC fixture maps.

Run from the checkout root with the fixtures directory and a new destination.
Use only the self-built fixture set identified in the baseline manifest.
This diagnostic is separate from the timed browser trials.
"""

import base64
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile

from exsoftware.workstation import service, store


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def verify(meta, folder, dest):
    stem = meta["file"].split(".")[0]
    data = (folder / meta["file"]).read_bytes()
    truth = (folder / f"{stem}.truth.json").read_bytes()
    symbols = (folder / f"{stem}.map").read_bytes()
    assert digest(data) == meta["sha256"]
    assert digest(truth) == meta["truth_sha256"]
    assert digest(symbols) == meta["map_sha256"]

    rows = re.findall(rb"^ +0001:\w+ +(\S+) +([0-9a-fA-F]+) f +(\S+)", symbols, re.M)
    names = {int(va, 16): (name.decode(), obj.decode()) for name, va, obj in rows}
    assert len(names) == len(rows) == meta["functions"]
    assert sorted(names) == json.loads(truth)

    view = service.analyze(data, meta["file"], persist=True)
    assert not view["cached"] and view["sha256"] == meta["sha256"]
    saved = store.reopen(view["session"])
    packed = base64.b64decode(saved["index"], validate=True)
    records = list(struct.iter_unpack("<QIB", packed))
    actual = {va for va, _, _ in records}
    assert len(actual) == len(records) == view["total"]
    (dest / f"{stem}.actual.json").write_text(
        json.dumps(sorted(actual)), encoding="ascii"
    )
    pages = []
    for start in range(0, view["total"], view["page_size"]):
        page = service.page(view["view"], start)
        pages.extend(int(f["start"], 16) for f in page["functions"])
    assert pages == sorted(actual)

    # Cross-check only the builder's frozen section layout. No PE parser in
    # this script. The map is ground truth, independent of the unwind table.
    image_base = int(
        re.search(rb"Preferred load address is (\w+)", symbols).group(1), 16
    )
    table = meta["sections"][".pdata"]
    offset = table["offset"]
    pdata = data[offset : offset + table["virtual_bytes"]]
    starts = {image_base + lo for lo, _, _ in struct.iter_unpack("<III", pdata)}
    missed = set(names) - actual
    extra = actual - set(names)
    entry = next(f for f in saved["functions"] if f["start"] == saved["entry"])
    assert names[int(saved["entry"], 16)][0] == "start"
    branches = {
        int(i["target"], 16)
        for i in entry["instructions"]
        if i["kind"] == "branch" and i["target"]
    }
    calls = {
        int(i["target"], 16)
        for f in saved["functions"]
        for i in f["instructions"]
        if i["kind"] == "call" and i["target"]
    }

    with (dest / f"{stem}.missed.csv").open("w", newline="", encoding="ascii") as out:
        writer = csv.writer(out)
        writer.writerow(
            [
                "virtual_address",
                "function",
                "object",
                "pdata_start",
                "entry_branch_target",
                "preview_call_target",
            ]
        )
        for va in sorted(missed):
            writer.writerow(
                [hex(va), *names[va], va in starts, va in branches, va in calls]
            )

    def families(addresses):
        return dict(Counter(names[a][0].split("_")[0] for a in sorted(addresses)))

    return dict(
        file=meta["file"],
        sha256=view["sha256"],
        engine_key=view["id"],
        actual_sha256=digest((dest / f"{stem}.actual.json").read_bytes()),
        truth=families(names),
        matched=families(actual & names.keys()),
        missed=families(missed),
        extra=sorted(map(hex, extra)),
        missing_with_pdata=len(missed & starts),
        missing_targeted_by_entry_branch=families(missed & branches),
        missing_targeted_by_preview_call=families(missed & calls),
        count=len(actual),
        ordered_pages=(len(actual) + view["page_size"] - 1) // view["page_size"],
        sources=dict(Counter(service.catalog.SOURCES[k] for _, _, k in records)),
        preview=[names[int(f["start"], 16)][0] for f in saved["functions"]],
        gaps=view["gaps"],
    )


if __name__ == "__main__":
    folder, dest = map(Path, sys.argv[1:])
    dest.mkdir(parents=True, exist_ok=False)
    manifest = json.loads(
        Path("docs/benchmarks/phase-3a-before.json").read_text(encoding="utf8")
    )
    with tempfile.TemporaryDirectory() as db:
        os.environ["EXSOFTWARE_REVIEW_DIR"] = db
        result = [verify(m, folder, dest) for m in manifest["fixtures"]]
    (dest / "differences.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf8"
    )
    print(json.dumps(result, indent=2))
