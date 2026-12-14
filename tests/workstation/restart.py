"""Check paged persistence across a real Python restart and missing source.

Run with the checkout's src on PYTHONPATH. The second process receives
only the database directory, a session ID and the expected observation.
"""

from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile

from exsoftware.workstation import service, store


def produce(path):
    data = path.read_bytes()
    review = service.analyze(data, path.name, persist=True)
    token = review["view"]
    assert not review["cached"] and review["total"] > 128
    rows = service.page(token, review["total"] // 2)["functions"]
    addr = rows[0]["start"]
    detail = service.detail(token, addr)
    assert detail["saved_detail"]
    for ins in detail["instructions"]:
        raw = bytes.fromhex(ins["raw"])
        assert data[ins["offset"] : ins["offset"] + len(raw)] == raw
    assert len(store.recent()) == 1
    return dict(
        session=review["session"],
        count=review["total"],
        address=addr,
        other=rows[1]["start"],
        detail=detail,
    )


def verify(expected):
    review = service.reopen(expected["session"])
    assert review["total"] == expected["count"]
    addr = expected["address"]
    found = service.page(review["view"], q=addr)["functions"]
    assert found[0]["saved_detail"] and found[0]["start"] == addr
    result = service.detail(review["view"], addr)
    assert result == dict(expected["detail"], reused=True)
    try:
        service.detail(review["view"], expected["other"])
    except ValueError as exc:
        assert "matching binary" in str(exc)
    else:
        raise AssertionError("Unexpected evidence without a matching binary")
    print(
        json.dumps(
            dict(
                passed=True,
                count=review["total"],
                va=addr,
                sha256=review["sha256"],
                instruction_count=len(result["instructions"]),
                function_id=result["id"],
                signature=result["signature"],
            )
        )
    )


if __name__ == "__main__":
    if sys.argv[1] == "--verify":
        verify(json.load(sys.stdin))
    else:
        with tempfile.TemporaryDirectory() as db:
            os.environ["EXSOFTWARE_REVIEW_DIR"] = db
            expected = produce(Path(sys.argv[1]))
            subprocess.run(
                [sys.executable, __file__, "--verify"],
                check=True,
                input=json.dumps(expected),
                text=True,
                timeout=30,
            )
