import hashlib
import json
from pathlib import Path
import runpy
import zipfile

import pytest

verify = runpy.run_path(str(Path(__file__).resolve().parents[1] / "packaging/verify_bundle.py"))["verify"]


def test_bundle_integrity(tmp_path):
    package = tmp_path / "release.zip"
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("ExSoftware/runtime/windows.lock", b"test\r\n")
    sha = hashlib.sha256(package.read_bytes()).hexdigest()
    rev = "a" * 40
    meta = dict(artifact=package.name, sha256=sha, source_revision=rev,
                windows_lock_sha256=hashlib.sha256(b"test\n").hexdigest())
    sidecar = package.with_suffix(".build.json")
    sidecar.write_text(json.dumps(meta))
    assert "remain unverified" in verify(package, rev, sha)
    for key in meta:
        sidecar.write_text(json.dumps({**meta, key: "wrong"}))
        with pytest.raises(ValueError):
            verify(package, rev, sha)
    sidecar.write_text(json.dumps(meta))
    package.write_bytes(package.read_bytes()+b"changed")
    with pytest.raises(ValueError):
        verify(package, rev, sha)
