"""Offline integrity check. Obtain the expected digest and revision independently."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile


def verify(package, revision, digest):
    package = Path(package)
    if not re.fullmatch("[a-f0-9]{40}", revision) or not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("Use the complete lowercase revision and SHA-256.")
    metadata = json.loads(package.with_suffix(".build.json").read_text(encoding="utf-8"))
    if metadata["artifact"] != package.name or metadata["source_revision"] != revision:
        raise ValueError("Unexpected artifact or revision")
    with package.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest or metadata["sha256"] != digest:
            raise ValueError("ZIP hash mismatch")
        with zipfile.ZipFile(stream) as archive:
            names = archive.namelist()
            if len(set(names)) != len(names):
                raise ValueError("Duplicate ZIP entries")
            lock = archive.read("ExSoftware/runtime/windows.lock").replace(b"\r\n", b"\n")
            if hashlib.sha256(lock).hexdigest() != metadata["windows_lock_sha256"]:
                raise ValueError("Bundled lock mismatch")
            if archive.testzip() is not None:
                raise ValueError("Corrupt member")
    return "ZIP and lock match. Signature and network isolation remain unverified."


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("revision")
    parser.add_argument("sha256")
    args = parser.parse_args()
    print(verify(args.package, args.revision, args.sha256))
