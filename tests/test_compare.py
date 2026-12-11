import io
import zipfile
from pathlib import Path

from exsoftware import analyze_bytes
from exsoftware.compare import compare, render_text


def test_update():
    examples = Path(__file__).parents[1] / "examples"
    def inspect(side):
        return analyze_bytes((examples / (side + ".py")).read_bytes(), name="tool.py").to_dict()
    a, b = inspect("before"), inspect("after")
    assert compare(a, inspect("before"))["changes"] == []
    diff = compare(a, b)
    groups = {row["group"]: row for row in diff["changes"]}
    assert "socket" in str(groups["Dependencies"]["after"])
    assert "example.test/v2" in str(groups["strings / urls"]["after"])
    assert diff["before"]["hashes"] != diff["after"]["hashes"]
    assert "socket" in render_text(diff)


def test_nested():
    def archive(data):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("member", data)
        return out.getvalue()
    def report(data):
        return analyze_bytes(archive(archive(data)), name="outer.zip").to_dict()
    diff = compare(report(b"old"), report(b"new"))
    members = next(x for x in diff["changes"] if x["group"] == "Archive members")
    assert len(members["after"]) == 2
    assert all(x["value"]["sha256"] for x in members["after"])

def test_nested_release_demo():
    from examples.make_demo import bundle

    diff = compare(analyze_bytes(bundle(1), name="northstar-v1.zip").to_dict(),
                   analyze_bytes(bundle(2), name="northstar-v2.zip").to_dict())
    assert diff["summary"]["identity"] == "different_sha256"
    entries = {tuple(entry["path"]): entry for entry in diff["archive_changes"]}
    plugin = entries["plugins/healthcheck.zip", "check.py"]
    assert plugin["state"] == "content_changed"
    assert plugin["before"][0]["value"]["sha256"] != plugin["after"][0]["value"]["sha256"]
    assert entries["quickstart.txt",]["state"] == "before_only"
    assert entries["release-notes.txt",]["state"] == "after_only"
    assert ("app.py",) not in entries
    deps = next(group for group in diff["changes"] if group["group"] == "Dependencies")
    socket = next(row["value"] for row in deps["after"] if row["value"]["name"] == "socket")
    assert "plugins/healthcheck.zip" in socket["source"] and "check.py" in socket["source"]


def test_recorded_literals_ignore_moved_offsets_and_prefix_identity_is_unverified():
    from copy import deepcopy
    report = {
        "root_artifact_id": "root", "artifacts": [], "relationships": [],
        "identity": {"name": "sample.txt", "detected_type": "text", "size": 25},
        "hashes": {"sha256": "same"},
        "limits": {"isolation": {}, "truncated": False},
        "analyzer_runs": [{
            "id": "run", "artifact_id": "root", "analyzer_id": "strings", "status": "completed", "errors": [],
            "details": {
                "ascii_count": 1, "stored_count": 1,
                "strings": [{"value": "https://example.test/demo", "offset": 0}],
                "urls": [{"url": "https://example.test/demo", "offset": 0}],
            },
        }],
    }
    after = deepcopy(report)
    section = after["analyzer_runs"][0]
    for row in section["details"]["strings"] + section["details"]["urls"]:
        row["offset"] += 128
    after["limits"]["truncated"] = True
    diff = compare(report, after)
    assert not diff["changes"]
    assert diff["summary"]["identity"] == "unverified"


def test_duplicate_or_unextracted_archive_paths_remain_unpaired():
    from exsoftware.compare import changed_archive_paths

    def record(digest, extracted=True):
        return {"value": {"sha256": digest, "extracted": extracted}, "ref": "member"}

    before = {("same",): [record("aaa"), record("bbb")], ("blind",): [record(None, False)]}
    after = {("same",): [record("ccc")], ("blind",): [record("ccc")]}
    assert {x["state"] for x in changed_archive_paths(before, after)} == {"records_changed"}


def test_archive_path_expansion_is_bounded(monkeypatch):
    import exsoftware.compare as compare_module
    monkeypatch.setattr(compare_module, "MAX_ARCHIVE_PATHS", 2)
    edges = [{"type": "CONTAINS", "source_id": "root", "target_id": str(n),
              "extra": {"member_name": str(n)}} for n in range(3)]
    _, entries, limited = compare_module.archive_locations("root", edges)
    assert limited
    assert len(entries) == 2



def test_comparison_reuses_validated_workers_without_changing_evidence(monkeypatch):
    from exsoftware.analyzers.loader import load_analyzer_class
    from exsoftware.content import digest_bytes
    from exsoftware.isolate.container_runner import ContainerResult, ExtractedBlob, ListedMember
    from exsoftware.pipeline import ComparisonAnalysis, IsolatedAnalyzerRunner, IsolatedContainerRunner
    from exsoftware.compare import comparison_input

    isolation = {"mode": "subprocess", "mechanism": "appcontainer", "pid": 123,
                 "workdir_removed": True, "capabilities": {"process_boundary": "enforced"}}
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("tool.py", "import socket\n")
    data = archive.getvalue()
    content = b"import socket\n"
    name = "tool.py"
    runner_calls = []
    broker_calls = []

    def extract(self, sample, **kwargs):
        assert kwargs["input_sha256"] == digest_bytes(sample)["sha256"]
        broker_calls.append(sample)
        blob = ExtractedBlob("000001", name, name, 1, len(content), digest_bytes(content),
                             len(content), 0, None, False, len(content), "extracted", content)
        member = ListedMember(1, name, name, False, False, len(content), len(content), 0,
                              None, None, len(content), "extracted", None, "000001", blob)
        return ContainerResult("completed", None, "zip", 1, False, [member], isolation=dict(isolation))

    def run(self, spec, ctx, **kwargs):
        runner_calls.append((spec.name, ctx.source))
        result = load_analyzer_class(spec)().analyze(ctx)
        result.details["isolation"] = dict(isolation)
        return result

    monkeypatch.setattr(IsolatedContainerRunner, "extract", extract)
    monkeypatch.setattr(IsolatedAnalyzerRunner, "run", run)
    cache = ComparisonAnalysis()
    before = analyze_bytes(data, name="before.zip", comparison=cache)
    first_count = len(runner_calls)
    after = analyze_bytes(data, name="after.zip", comparison=cache)
    assert broker_calls == [data]
    assert all(source == "bytes" for _, source in runner_calls[first_count:])
    summary = after.limits["isolation"]
    assert summary["reused_worker_count"] == 8
    assert summary["worker_count"] == summary["launched_worker_count"] + summary["reused_worker_count"]
    assert summary["mechanism"] == before.limits["isolation"]["mechanism"]
    diff = compare(comparison_input(before), comparison_input(after))
    assert not diff["changes"] and not diff["archive_changes"]
    assert diff == compare(before.to_dict(), after.to_dict())
    assert diff["after"]["name"] == "after.zip"
    analyze_bytes(data, name="new-comparison.zip", comparison=ComparisonAnalysis())
    assert broker_calls == [data, data]
