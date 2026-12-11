"""Build the unsigned x64 Windows portable directory as a deterministic ZIP."""
import argparse
import csv
import hashlib
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
URL = "https://api.nuget.org/v3-flatcontainer/python/3.14.11/python.3.14.11.nupkg"
SHA = "8a4fa1ea5416120d30b6488ac4757cd0ccca3f132e3b7da22d696ccad30090ae"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def omitted_script(path, site):
    return any(path.is_relative_to(site / folder) for folder in ("Scripts", "bin"))


def prune_script_records(site):
    """Describe only shipped files, excluding pip wrappers with temporary paths."""
    for record in sorted(site.glob("*.dist-info/RECORD")):
        rows = []
        with record.open(encoding="utf8", newline="") as source:
            for row in csv.reader(source):
                target = site.joinpath(row[0]).resolve()
                # pip --target can record a path from its temporary install
                # scheme for a wrapper now under site/bin instead.
                if target.is_relative_to(site) and target.is_file() and not omitted_script(target, site):
                    rows.append(row)
        with record.open("w", encoding="utf8", newline="") as destination:
            csv.writer(destination, lineterminator="\n").writerows(rows)


def build(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        root = Path(tmp)
        runtime = root / "runtime"
        archive = args.runtime or root / "python.zip"
        if not args.runtime:
            urllib.request.urlretrieve(URL, archive)
        if digest(archive) != SHA:
            raise ValueError("Unexpected CPython package digest")
        with zipfile.ZipFile(archive) as z:
            for member in z.namelist():
                if not member.startswith(("tools/Lib/", "tools/DLLs/")) and member not in (
                    "tools/python.exe", "tools/LICENSE.txt",
                ) and not (member.startswith("tools/") and member.count("/") == 1 and member.endswith(".dll")):
                    continue
                if member.startswith("tools/Lib/site-packages/") or member.endswith(("/", ".pyc")):
                    continue
                target = runtime / member.removeprefix("tools/")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(z.read(member))
        site = runtime / "Lib/site-packages"
        lock = ROOT / "packaging/windows.lock"
        subprocess.run([sys.executable, "-m", "pip", "install", "--require-hashes",
                        "--only-binary=:all:", "--no-compile", "--target", str(site),
                        "-r", str(lock)], check=True)
        prune_script_records(site)
        shutil.copy2(lock, runtime / lock.name)
        for path in (ROOT / "src/exsoftware").rglob("*"):
            if path.suffix not in (".py", ".html", ".css", ".js"):
                continue
            dest = site / path.relative_to(ROOT / "src")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(path.read_bytes().replace(b"\r\n", b"\n"))
        launcher = b'@echo off\r\n"%~dp0runtime\\python.exe" -I -B -m exsoftware serve --port 0\r\nif errorlevel 1 pause\r\n'
        (root / "ExSoftware.cmd").write_bytes(launcher)
        (root / "START.txt").write_text(
            "Extract the entire ZIP. Open ExSoftware.cmd. Keep the console and private link local. "
            "Close the console to stop. Use runtime\\python.exe -I -m exsoftware --help for CLI access. "
            "Static inspection cannot establish safety. Check containment before relying on results.",
            encoding="utf8")
        # Keep project and vendored Construct notices with the portable bundle.
        notice_dir = root / "licenses"
        notice_dir.mkdir()
        construct_notice = ROOT / "packaging/licenses/pyelftools-0.33-construct.LICENSE"
        notices = [
            (ROOT / "LICENSE", root / "LICENSE"),
            (ROOT / "NOTICE", root / "NOTICE"),
            (construct_notice, notice_dir / construct_notice.name),
        ]
        for source, destination in notices:
            destination.write_bytes(source.read_bytes().replace(b"\r\n", b"\n"))

        package = output / "ExSoftware-win-x64.zip"
        with zipfile.ZipFile(package, "x") as z:
            paths = [
                root / "ExSoftware.cmd", root / "START.txt",
                *(destination for _, destination in notices), *runtime.rglob("*"),
            ]
            for path in sorted(paths):
                if not path.is_file() or omitted_script(path, site):
                    continue
                info = zipfile.ZipInfo("ExSoftware/" + path.relative_to(root).as_posix())
                info.create_system = 0
                z.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        checksum = digest(package)
        package.with_suffix(".zip.sha256").write_text(checksum + "  " + package.name + "\n", encoding="ascii")
        print(checksum)


if __name__ == "__main__":
    if sys.platform != "win32" or sys.version_info[:2] != (3, 14) or sys.maxsize < 2**32:
        raise SystemExit("Build with Windows x64 Python 3.14")
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--runtime", type=Path, help="Cached official NuGet package")
    build(parser.parse_args())
