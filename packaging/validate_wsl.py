"""Run regression tests for a committed Git snapshot on WSL's Linux filesystem."""

import argparse
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LINUX_RUNNER = """\
set -eu
work=$(mktemp -d)
cleanup() {
    status=$?
    if [ "$status" -eq 0 ]; then
        rm -rf -- "$work"
    else
        printf 'Validation files retained at %s\\n' "$work" >&2
    fi
}
trap cleanup EXIT
cd "$work"
tar -xf -
"$1" -m venv .venv
.venv/bin/python --version
.venv/bin/python -m pip install -e '.[dev]'
shift
.venv/bin/python -m pytest "$@"
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distribution", default="Ubuntu-24.04")
    parser.add_argument("--revision", default="HEAD", help="Committed Git revision to validate")
    parser.add_argument("--python", default="python3", help="Python interpreter inside WSL")
    parser.add_argument("pytest_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("run this wrapper from Windows")
    pytest_args = args.pytest_args
    if pytest_args[:1] == ["--"]:
        pytest_args = pytest_args[1:]
    pytest_args = pytest_args or ["-q", "-ra", "--tb=short"]
    revision = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{args.revision}^{{commit}}"],
        cwd=ROOT, text=True,
    ).strip()
    print(f"Validating {revision} in WSL distribution {args.distribution}", flush=True)

    # Keep the Windows checkout on the Git side of the pipe. WSL never has
    # to interpret its drive letter, separators, spaces or mount location.
    archive = subprocess.check_output(["git", "archive", "--format=tar", revision], cwd=ROOT)
    # WSL passes native Windows stdin to the Linux process. Bash reads the
    # script from an argument, leaving stdin exclusively for the tar stream.
    command = ["wsl.exe", "--distribution", args.distribution, "--cd", "/", "--exec",
               "bash", "-c", LINUX_RUNNER, "exsoftware-wsl-validation", args.python, *pytest_args]
    return subprocess.run(command, input=archive).returncode


if __name__ == "__main__":
    raise SystemExit(main())
