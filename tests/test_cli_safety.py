import os
import sys

import pytest

from exsoftware import cli
from exsoftware.limits import RecursionLimits
from exsoftware.pipeline import analyze_bytes


@pytest.mark.parametrize("command", ["analyze", "compare"])
@pytest.mark.parametrize("alias", ["same", "dotdot", "hard", "symlink"])
def test_cli_output_never_changes_input(tmp_path, monkeypatch, capsys, command, alias):
    source = tmp_path / "source.txt"
    source.write_bytes(b"original evidence")
    output = tmp_path / "alias"
    if alias == "same":
        output = source
    elif alias == "dotdot":
        (tmp_path / "sub").mkdir()
        output = tmp_path / "sub" / ".." / source.name
    elif alias == "hard":
        os.link(source, output)
    else:
        try:
            output.symlink_to(source)
        except OSError:
            pytest.skip("Windows link creation privilege unavailable")
    monkeypatch.setattr(cli, "analyze_path", lambda *args, **kw: pytest.fail("existing output should be rejected early"))
    paths = [str(source)] * (2 if command == "compare" else 1)
    assert cli.main([command, *paths, "-o", str(output)]) == 1
    assert "already exists" in capsys.readouterr().err
    assert source.read_bytes() == b"original evidence"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows alternate data stream")
def test_cli_rejects_output_stream(tmp_path, capsys):
    source = tmp_path / "source.txt"
    source.write_bytes(b"original evidence")
    assert cli.main(["analyze", str(source), "-o", str(source) + ":report"]) == 1
    assert "regular file" in capsys.readouterr().err
    assert source.read_bytes() == b"original evidence"


def test_cli_exclusive_create_still_protects_late_hardlink(tmp_path, monkeypatch, capsys):
    source = tmp_path / "source.txt"
    source.write_bytes(b"original evidence")
    output = tmp_path / "report.json"
    report = analyze_bytes(b"benign fixture", limits=RecursionLimits(isolate_analyzers=False))

    def link_output(*args, **kwargs):
        os.link(source, output)
        return report

    monkeypatch.setattr(cli, "analyze_path", link_output)
    assert cli.main(["analyze", str(source), "--json", "-o", str(output)]) == 1
    assert "already exists" in capsys.readouterr().err
    assert source.read_bytes() == b"original evidence"


@pytest.mark.parametrize("command", ["analyze", "compare"])
@pytest.mark.parametrize("failure", ["worker", "reported-parser-error", None])
def test_cli_returns_failure_with_machine_readable_report(tmp_path, monkeypatch, capsys, command, failure):
    source = tmp_path / "source.txt"
    source.touch()
    report = analyze_bytes(b"benign fixture", limits=RecursionLimits(isolate_analyzers=False))
    if failure == "worker":
        report.analyzer_runs[0].status = "timeout"
    elif failure == "reported-parser-error":
        report.analyzer_runs[0].details["error"] = "invalid synthetic input"
    monkeypatch.setattr(cli, "analyze_path", lambda *args, **kwargs: report)
    inputs = [str(source)] * (2 if command == "compare" else 1)
    assert cli.main([command, *inputs, "--json"]) == int(bool(failure))
    observed = capsys.readouterr()
    assert observed.out.lstrip().startswith("{")
    assert ("Analysis incomplete" in observed.err) is bool(failure)
