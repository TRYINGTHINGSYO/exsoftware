"""Compare static evidence while preserving uncertainty and provenance."""
import json
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
from itertools import chain

NOTICE = ("Only recorded values are compared. Missing values may reflect parser failures, "
          "sampling or limits. Inferences do not establish behavior or safety.")
MAX_ARCHIVE_PATHS = 512
MAX_ARCHIVE_DEPTH = 32
EXECUTABLE_ANALYZERS = {"pe", "elf", "macho", "signature"}
DETAIL_ANALYZERS = EXECUTABLE_ANALYZERS | {"strings", "entropy", "embedded"}


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False)


def archive_locations(root, relationships):
    """Expand content-addressed member edges into bounded occurrence paths."""
    children = defaultdict(list)
    for edge in relationships:
        if edge["type"] == "CONTAINS":
            children[edge["source_id"]].append(edge)
    pending = [(root, (), (root,))]
    locations = defaultdict(set, {root: {()}})
    entries = []
    limited = False
    while pending:
        parent, path, ancestors = pending.pop()
        for edge in children[parent]:
            if len(entries) >= MAX_ARCHIVE_PATHS:
                return locations, entries, True
            name = edge["extra"].get("member_name")
            if not isinstance(name, str):
                limited = True
                continue
            member = (*path, name)
            target = edge["target_id"]
            entries.append((member, edge))
            locations[target].add(member)
            if children[target]:
                if target in ancestors or len(member) >= MAX_ARCHIVE_DEPTH:
                    limited = True
                else:
                    pending.append((target, member, (*ancestors, target)))
    return locations, entries, limited


def comparison_input(report):
    """Project an in-memory report without serializing unrelated evidence."""
    return {
        "root_artifact_id": report.root_artifact_id,
        "identity": report.identity.to_dict(),
        "hashes": report.hashes,
        "limits": report.limits,
        "composition": report.composition,
        "artifacts": [item.to_dict() for item in report.artifacts],
        "relationships": [item.to_dict() for item in report.relationships if item.type in
                          {"CONTAINS", "IMPORTS", "DEPENDS_ON"}],
        "analyzer_runs": [item.to_dict() for item in report.analyzer_runs],
    }


def project(report):
    rows = defaultdict(lambda: defaultdict(list))
    composition = report.get("composition") or {}
    root = report["root_artifact_id"]
    artifacts = {a["id"]: a for a in report["artifacts"]}
    relationships = report["relationships"]
    locations, entries, location_limit = archive_locations(root, relationships)
    archive = defaultdict(list)

    def add(group, value, ref):
        rows[group][canonical(value)].append(ref)

    @lru_cache(maxsize=None)
    def scope(key):
        if key == root:
            return "root"
        paths = sorted(locations[key]) if key in locations else sorted(artifacts.get(key, {}).get("names", []))
        if len(paths) == 1:
            label = " › ".join(paths[0]) if isinstance(paths[0], tuple) else paths[0]
            if len(label) <= 160:
                return label
        if not paths:
            return "unknown entry"
        # Shared content may occur at many paths. Keep each evidence row compact.
        first = " › ".join(paths[0]) if isinstance(paths[0], tuple) else paths[0]
        return {"path": first[:160], "occurrences": len(paths),
                "path_set_sha256": sha256(canonical(paths).encode("ascii")).hexdigest()}

    for path, edge in entries:
        child = artifacts.get(edge["target_id"], {})
        value = dict(path=path, parent=path[:-1] or "root", member=path[-1],
                     size=child.get("size"), sha256=child.get("hashes", {}).get("sha256"),
                     extracted=edge["extra"].get("extracted"), reason=edge["extra"].get("reason"))
        archive[path].append({"value": value, "ref": edge["id"]})
        add("Archive members", value, edge["id"])

    for edge in relationships:
        if edge["type"] not in ("IMPORTS", "DEPENDS_ON"):
            continue
        target = artifacts.get(edge["target_id"], {})
        names = target.get("names", [])
        name = names[0] if names else edge["target_id"]
        add("Dependencies", dict(name=name, relationship=edge["type"], source=scope(edge["source_id"])),
            edge["id"])
    for cap in composition.get("capabilities", []):
        value = {k: cap.get(k) for k in ("id", "statement", "confidence")}
        value["source"] = scope(cap.get("artifact_id"))
        add("Inferred capabilities", value, cap["refs"])

    issues = {g["statement"] for g in composition.get("gaps", [])}
    if location_limit:
        issues.add("Archive path expansion reached its comparison limit.")
    if any(item["value"]["extracted"] is False for items in archive.values() for item in items):
        issues.add("Some listed archive entries were not extracted. Payloads remain unverified.")
    for run in report["analyzer_runs"]:
        name, details = run["analyzer_id"], run["details"]
        redundant = (details.get("isolation") or {}).get("reason") == "redundant-container-listing"
        failed = run["status"] not in ("completed", "unsupported") and not redundant
        if failed or run["errors"] or details.get("error"):
            issues.add(f"{name} / {run['status']} / {run.get('skip_reason') or details.get('error') or 'check report'}")
        if name not in DETAIL_ANALYZERS or run["status"] != "completed":
            continue
        location = scope(run["artifact_id"])
        if name == "strings":
            if (details.get("ascii_count", 0) + details.get("utf16le_count", 0) > details.get("stored_count", 0)
                    or any(details.get("indicator_limits", {}).values())):
                issues.add("String and indicator differences may be limited to recorded samples.")
        for key, value in details.items():
            if key in ("isolation", "child_duration_ms", "capabilities", "windows", "error", "indicator_limits"):
                continue
            group = f"{name} / {key}"
            for item in value if isinstance(value, list) else [value]:
                if name == "strings" and key in ("strings", "urls") and isinstance(item, dict):
                    # Offsets and heuristic flags remain in the full inspection report.
                    item = {k: v for k, v in item.items() if k not in ("offset", "interesting")}
                add(group, [location, item], run["id"])

    limits = report["limits"]
    isolation = limits["isolation"]
    identity = report["identity"]
    coverage = (composition.get("completeness") or {}).get("state", "unknown")
    summary = dict(name=identity["name"], type=identity["detected_type"], size=identity["size"],
                   hashes=report["hashes"], truncated=limits["truncated"], coverage=coverage,
                   isolation={k: isolation.get(k) for k in
                              ("mechanism", "capabilities", "worker_count", "launched_worker_count",
                               "reused_worker_count", "failed_worker_count", "fallback_used")},
                   gaps=sorted(issues), capabilities=composition.get("capabilities", []))
    return summary, rows, archive


def changed_archive_paths(before, after):
    changes = []
    for path in sorted(before.keys() | after.keys()):
        left, right = before.get(path, []), after.get(path, [])
        if Counter(canonical(e["value"]) for e in left) == Counter(canonical(e["value"]) for e in right):
            continue
        if not left or not right:
            state = "before_only" if left else "after_only"
        elif len(left) == len(right) == 1 and all(e["value"]["extracted"] and e["value"]["sha256"]
                                                 for e in chain(left, right)):
            state = "content_changed" if left[0]["value"]["sha256"] != right[0]["value"]["sha256"] else "records_changed"
        else:
            state = "records_changed"
        changes.append(dict(path=path, state=state, before=left, after=right))
    return changes


def compare(before, after):
    left, a, left_archive = project(before)
    right, b, right_archive = project(after)
    changes = []
    for group in sorted(a.keys() | b.keys()):
        old, new = [], []
        for key in sorted(a[group].keys() | b[group].keys()):
            x, y = a[group].get(key, []), b[group].get(key, [])
            if len(x) == len(y):
                continue
            value = json.loads(key)
            for refs, side in ((x, old), (y, new)):
                if refs:
                    side.append(dict(value=value, count=len(refs), refs=refs))
        if old or new:
            changes.append(dict(group=group, kind="inferred" if group == "Inferred capabilities"
                                else "reported", before=old, after=new))
    archive_changes = changed_archive_paths(left_archive, right_archive)
    sha_before = left["hashes"].get("sha256")
    sha_after = right["hashes"].get("sha256")
    identity = "unverified"
    if sha_before and sha_after and not (left["truncated"] or right["truncated"]):
        identity = "same_sha256" if sha_before == sha_after else "different_sha256"
    return dict(schema="exsoftware.comparison", version=1, notice=NOTICE, before=left, after=right,
                summary=dict(identity=identity, size_delta=right["size"] - left["size"],
                             reported_groups=sum(c["kind"] == "reported" for c in changes),
                             inferred_groups=sum(c["kind"] == "inferred" for c in changes),
                             archive_paths=len(archive_changes)),
                archive_changes=archive_changes, changes=changes)


IDENTITY_LABEL = {"same_sha256": "Matching full-file SHA-256",
                  "different_sha256": "Different full-file SHA-256",
                  "unverified": "Full-file hash comparison unavailable"}
PATH_LABEL = {"content_changed": "Different recorded content", "before_only": "Listed before only",
              "after_only": "Listed after only", "records_changed": "Different records or coverage"}


def render_text(diff):
    summary = diff["summary"]
    lines = [
        "ExSoftware / Version comparison",
        f'{IDENTITY_LABEL[summary["identity"]]} ({summary["size_delta"]:+,} bytes)',
        diff["notice"],
    ]
    for side in ("before", "after"):
        version = diff[side]
        iso = version["isolation"]
        controls = iso.get("capabilities") or {}
        containment = ", ".join(
            f"{name.replace('_', ' ')} {state}" for name, state in sorted(controls.items())
        ) or "unavailable"
        lines.extend([
            f'{side.title()}  {_display(version["name"])} '
            f'({version["type"]}, {version["size"]:,} bytes, coverage {version["coverage"]})',
            f"  Containment  {containment}",
        ])
        if version["gaps"]:
            lines.append(f'  {len(version["gaps"])} coverage note(s)')
            lines.extend("    " + _display(gap) for gap in version["gaps"][:2])

    for group in ("Inferred capabilities", "Dependencies"):
        change = next((item for item in diff["changes"] if item["group"] == group), None)
        if change:
            lines.extend(["", group])
            for side in ("after", "before"):
                items = change[side]
                for row in items[:5]:
                    value = row["value"]
                    scope = value["source"]
                    if isinstance(scope, dict):
                        scope = scope["path"]
                    label = value.get("statement") or value["name"]
                    lines.append(f"  {side.title()}  {_display(label)} ({_display(scope)})")
                if len(items) > 5:
                    lines.append(f"  {side.title()}  {len(items) - 5} more")

    paths = diff["archive_changes"]
    if paths:
        lines.extend(["", f"Archive paths ({len(paths)} changed)"])
        for entry in paths[:8]:
            lines.append(f'  {PATH_LABEL[entry["state"]]} / {_display(" > ".join(entry["path"]))}')
        if len(paths) > 8:
            lines.append(f"  {len(paths) - 8} more paths")

    other = [change for change in diff["changes"]
             if change["group"] not in {"Inferred capabilities", "Dependencies", "Archive members"}]
    if other:
        lines.extend(["", f"Other evidence changes ({len(other)} groups)"])
        for change in other[:5]:
            lines.append(f'  {change["group"]} ({len(change["before"])} before, {len(change["after"])} after)')
    if not diff["changes"]:
        lines.append("No differences in the selected evidence. Check file identity and coverage above.")
    lines.append("Use --json for hashes, full differences, and evidence references.")
    return "\n".join(lines)


def _display(value: str) -> str:
    """Keep untrusted names and evidence on a single terminal line."""
    prefix = value[:160]
    cleaned = "".join(char if char.isprintable() else ascii(char)[1:-1] for char in prefix)
    return cleaned + ("..." if len(value) > len(prefix) else "")
