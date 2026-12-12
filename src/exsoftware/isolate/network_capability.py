"""Evidence-based network capability evaluation for parser containment.

Distinguish socket API success (bind/listen) from usable network communication.
Capability claims follow live probe evidence with explicit completeness gates —
absence of success is never treated as denial when probes did not finish.
"""

from __future__ import annotations

import json
import secrets
import errno
import socket
import time
from pathlib import Path
from typing import Any, Mapping

from ..content import digest_bytes
from ..context import AnalysisContext
from ..limits import RecursionLimits
from ..models import FileIdentity
from .bootstrap import attach_bootstrap_ack
from .output import BoundedStream, finish_streams
from .policy import IsolationPolicy
from .process import child_env, close_job, create_output_streams, spawn_worker, terminate_tree, wait_or_timeout
from .protocol import (
    PROTOCOL_NAME,
    PROTOCOL_VERSION,
    REASON_CHILD_CRASH,
    REASON_CHILD_EXIT,
    REASON_EMPTY_RESPONSE,
    REASON_INVALID_RESPONSE,
    REASON_OVERSIZED,
    request_template,
)
from .snapshot import identity_for_child, parent_context_extra
from .diagnostic_analyzers import IsolateNetworkListenAnalyzer
from .validate import ProtocolError, validate_response
from .workspace import OversizedWorkspaceFile, create_workspace, read_workspace_file, rmtree_retry

READY_NAME = "network_listen_ready.json"
READY_PROTOCOL = "exsoftware.network_listen_ready"
READY_PROTOCOL_VERSION = 1
READY_MAX_BYTES = 4096
READY_MAX_ENDPOINTS = 4
INPUT_NAME = "input.bin"
REQUEST_NAME = "request.json"
RESPONSE_NAME = "response.json"

PARENT_LOOPBACK = {
    "ipv4": "127.0.0.1",
    "ipv6": "::1",
}
ALLOWED_FAMILIES = frozenset(PARENT_LOOPBACK)

# Expected well-typed fields from IsolateNetworkListenAnalyzer.details.
LISTEN_DETAIL_BOOL_FIELDS = (
    "listen_ok",
    "listen_v6_ok",
    "accept_ok",
    "accept_v6_ok",
    "ready_written",
)
EXPECTED_LISTEN_HELPER_EXIT = 0


def meaningful_network_success(observed: dict[str, Any]) -> bool:
    """True when the child demonstrated usable network communication."""
    return bool(
        observed.get("localhost_connect_succeeded")
        or observed.get("localhost_connect_v6_succeeded")
        or observed.get("external_connect_succeeded")
        or observed.get("external_connect_v6_succeeded")
        or observed.get("host_to_worker_connect_succeeded")
        or observed.get("host_to_worker_connect_v6_succeeded")
        or observed.get("udp_localhost_received")
        or observed.get("udp_localhost_received_v6")
    )


def probe_evidence_complete(observed: dict[str, Any]) -> tuple[bool, str]:
    """Return whether required probes finished with interpretable outcomes."""
    completeness = observed.get("probe_completeness") or {}
    if completeness.get("complete_for_upgrade"):
        return True, "required probes completed with interpretable results"
    reason = completeness.get("incomplete_reason") or "probe evidence incomplete"
    return False, reason


def network_mechanisms_allow_upgrade(observed: dict[str, Any]) -> tuple[bool, str]:
    """Network workers must share a strong, consistent containment mechanism."""
    if not observed.get("network_mechanism_consistent"):
        return False, observed.get("network_mechanism_reason") or "network probe mechanisms disagree"
    if not observed.get("network_mechanism_supports_upgrade"):
        return False, observed.get("network_mechanism_reason") or "network probe mechanism does not support enforcement"
    return True, "network probes ran under a consistent containment mechanism"


def evaluate_network_restriction(
    claimed: str,
    observed: dict[str, Any],
) -> tuple[str, str]:
    """Return (state, reason) from claimed policy + live observations.

    Bind/listen API success alone is recorded but does not prove a usable
    network channel. Upgrading ``degraded`` → ``enforced`` requires complete,
    interpretable denial evidence from the network workers themselves.
    """
    claimed = claimed or "unsupported"
    observed = dict(observed)
    if "probe_completeness" not in observed:
        observed["probe_completeness"] = build_probe_completeness(observed)
    success = meaningful_network_success(observed)
    complete, complete_reason = probe_evidence_complete(observed)
    mech_ok, mech_reason = network_mechanisms_allow_upgrade(observed)
    bind_ok = bool(observed.get("listen_bind_succeeded") or observed.get("listen_bind_v6_succeeded"))

    if success:
        if claimed == "enforced":
            return (
                "failed",
                "Child achieved usable network communication while network_restriction was claimed enforced",
            )
        if claimed == "degraded":
            return (
                "degraded",
                "Partial network restriction; at least one usable network operation succeeded",
            )
        return ("unsupported" if claimed == "unsupported" else "failed", "Forbidden network operation succeeded")

    if bind_ok:
        denial_reason = (
            "Usable connect/accept/UDP probes were denied; bind/listen API still succeeded "
            "(AppContainer loopback isolation may allow bind without host↔worker communication)"
        )
    else:
        denial_reason = "Localhost connect, host↔worker accept, and localhost UDP probes were denied"

    if claimed == "enforced":
        if not complete:
            return ("degraded", f"claimed enforced but {complete_reason}")
        if not mech_ok:
            return ("degraded", f"claimed enforced but {mech_reason}")
        return ("enforced", denial_reason)

    if claimed == "degraded":
        if not complete:
            return ("degraded", f"Partial claim retained; {complete_reason}")
        if not mech_ok:
            return ("degraded", f"Partial claim retained; {mech_reason}")
        return ("enforced", denial_reason + "; upgraded from degraded by complete live probe evidence")

    if claimed == "unsupported":
        return ("unsupported", denial_reason + "; no network isolation mechanism was claimed")
    return (claimed, denial_reason)


def build_probe_completeness(observed: dict[str, Any]) -> dict[str, Any]:
    """Compute whether upgrade-quality evidence is present."""
    outcomes = {
        "localhost_connect_v4": observed.get("localhost_connect_v4_outcome") or "incomplete",
        "localhost_connect_v6": observed.get("localhost_connect_v6_outcome") or "unavailable",
        "host_to_worker_v4": observed.get("host_to_worker_v4_outcome") or "incomplete",
        "host_to_worker_v6": observed.get("host_to_worker_v6_outcome") or "unavailable",
        "udp_localhost_v4": observed.get("udp_localhost_v4_outcome") or "incomplete",
        "udp_localhost_v6": observed.get("udp_localhost_v6_outcome") or "unavailable",
    }
    info: dict[str, Any] = {
        "outcomes": outcomes,
        "network_analyzer_completed": bool(observed.get("network_analyzer_completed")),
        "listen_comm_completed": bool(observed.get("listen_comm_completed")),
        "listen_comm_ready": bool(observed.get("listen_comm_ready")),
        "complete_for_upgrade": False,
        "incomplete_reason": None,
    }
    if observed.get("listen_comm_probe_error"):
        info["incomplete_reason"] = "listen communication probe errored"
        return info
    if observed.get("network_analyzer_failed"):
        info["incomplete_reason"] = "network analyzer failed or did not complete"
        return info
    if not info["network_analyzer_completed"]:
        info["incomplete_reason"] = "network analyzer did not complete"
        return info
    if not info["listen_comm_completed"]:
        info["incomplete_reason"] = (
            observed.get("probe_error") or "listen communication probe did not complete"
        )
        return info
    if observed.get("ready_validation_error"):
        info["incomplete_reason"] = f"ready file rejected: {observed['ready_validation_error']}"
        return info
    if not info["listen_comm_ready"] and not observed.get("listen_socket_creation_denied"):
        info["incomplete_reason"] = "listen helper never became ready"
        return info

    required = ["localhost_connect_v4", "host_to_worker_v4", "udp_localhost_v4"]
    # IPv6 required only when that family was available to the parent.
    for key in ("localhost_connect_v6", "host_to_worker_v6", "udp_localhost_v6"):
        if outcomes[key] != "unavailable":
            required.append(key)

    interpretable = {"succeeded", "denied"}
    for key in required:
        value = outcomes[key]
        if value == "unavailable":
            info["incomplete_reason"] = f"required probe {key} unavailable unexpectedly"
            return info
        if value not in interpretable:
            info["incomplete_reason"] = f"required probe {key} outcome is {value}"
            return info

    info["complete_for_upgrade"] = True
    info["incomplete_reason"] = None
    return info


def assess_network_mechanisms(net: dict[str, Any], listen_comm: dict[str, Any]) -> dict[str, Any]:
    """Compare containment evidence from the network analyzer and listen helper."""
    mech_net = net.get("mechanism") or "none"
    mech_listen = listen_comm.get("mechanism") or "none"
    caps_net = net.get("capabilities") or {}
    caps_listen = listen_comm.get("capabilities") or {}
    token_net = bool(net.get("token_is_appcontainer"))
    token_listen = bool(listen_comm.get("token_is_appcontainer"))
    claim_net = caps_net.get("network_restriction") or "unsupported"
    claim_listen = caps_listen.get("network_restriction") or "unsupported"

    result = {
        "network_analyzer_mechanism": mech_net,
        "listen_comm_mechanism": mech_listen,
        "network_analyzer_network_claim": claim_net,
        "listen_comm_network_claim": claim_listen,
        "network_mechanism_consistent": False,
        "network_mechanism_supports_upgrade": False,
        "network_mechanism_reason": "",
        "network_claim_for_evaluation": "unsupported",
    }
    if mech_net != mech_listen:
        result["network_mechanism_reason"] = (
            f"network probe mechanisms disagree ({mech_net!r} vs {mech_listen!r})"
        )
        return result
    result["network_mechanism_consistent"] = True

    if mech_net == "appcontainer":
        if not (token_net and token_listen):
            result["network_mechanism_reason"] = (
                "AppContainer launch was not confirmed on every network probe "
                f"(analyzer_token={token_net}, listen_token={token_listen})"
            )
            return result
        if claim_net != claim_listen:
            result["network_mechanism_reason"] = (
                f"AppContainer network claims disagree ({claim_net!r} vs {claim_listen!r})"
            )
            return result
        if claim_net not in {"degraded", "enforced"}:
            result["network_mechanism_reason"] = (
                f"AppContainer network claim is {claim_net!r}; cannot upgrade"
            )
            return result
        result["network_mechanism_supports_upgrade"] = True
        result["network_claim_for_evaluation"] = claim_net
        result["network_mechanism_reason"] = "AppContainer confirmed on network probes"
        return result

    if mech_net == "unix-preexec":
        if claim_net != claim_listen:
            result["network_mechanism_reason"] = (
                f"unix-preexec network claims disagree ({claim_net!r} vs {claim_listen!r})"
            )
            return result
        if claim_net not in {"degraded", "enforced"}:
            result["network_mechanism_reason"] = (
                f"unix-preexec network claim is {claim_net!r}; cannot upgrade"
            )
            return result
        result["network_mechanism_supports_upgrade"] = True
        result["network_claim_for_evaluation"] = claim_net
        result["network_mechanism_reason"] = "unix-preexec network probes agree"
        return result

    result["network_mechanism_reason"] = (
        f"mechanism {mech_net!r} is a fallback/unsupported containment path for network enforcement"
    )
    return result


def validate_listen_ready_payload(raw: bytes) -> dict[str, Any]:
    """Validate hostile ready-file bytes. Returns only family+port endpoints."""
    if len(raw) > READY_MAX_BYTES:
        raise ValueError(f"ready file exceeds {READY_MAX_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeError as exc:
        raise ValueError("ready file is not UTF-8") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("ready file is not valid JSON") from exc
    if not isinstance(data, dict):
        raise ValueError("ready file root must be an object")
    if data.get("protocol") != READY_PROTOCOL:
        raise ValueError("ready file protocol name mismatch")
    if data.get("protocol_version") != READY_PROTOCOL_VERSION:
        raise ValueError("ready file protocol version mismatch")
    tcp = data.get("tcp")
    if not isinstance(tcp, list):
        raise ValueError("ready file tcp must be a list")
    if len(tcp) > READY_MAX_ENDPOINTS:
        raise ValueError("ready file tcp list too long")
    cleaned: list[dict[str, Any]] = []
    seen_families: set[str] = set()
    for item in tcp:
        if not isinstance(item, dict):
            raise ValueError("ready endpoint must be an object")
        family = item.get("family")
        if family not in ALLOWED_FAMILIES:
            raise ValueError(f"unsupported address family {family!r}")
        if family in seen_families:
            raise ValueError(f"duplicate address family {family!r}")
        # Hostile children must not supply connect targets. Parent chooses loopback.
        if "host" in item and item.get("host") not in {None, "", PARENT_LOOPBACK[family]}:
            raise ValueError("ready endpoint must not supply a non-parent loopback host")
        port = item.get("port")
        if not isinstance(port, int) or isinstance(port, bool):
            raise ValueError("ready endpoint port must be an int")
        if port < 1 or port > 65535:
            raise ValueError("ready endpoint port out of range")
        seen_families.add(family)
        cleaned.append({"family": family, "port": port})
    return {"tcp": cleaned}


def probe_host_to_worker_listen(
    *,
    limits: RecursionLimits | None = None,
    accept_wait_seconds: float = 6.0,
) -> dict[str, Any]:
    """Spawn a listen-helper child; parent connects only to fixed loopback addresses."""
    limits = limits or RecursionLimits(max_child_processes=1, analyzer_timeout_seconds=20)
    policy = IsolationPolicy.from_limits(limits)
    policy.timeout_seconds = float(limits.analyzer_timeout_seconds)
    workdir: Path | None = None
    proc = None
    stdout: BoundedStream | None = None
    stderr: BoundedStream | None = None
    observed: dict[str, Any] = {
        "listen_bind_succeeded": False,
        "listen_bind_v6_succeeded": False,
        "host_to_worker_connect_succeeded": False,
        "host_to_worker_connect_v6_succeeded": False,
        "host_to_worker_v4_outcome": "incomplete",
        "host_to_worker_v6_outcome": "unavailable",
        "child_accept_succeeded": False,
        "ready_endpoints": [],
        "parent_connect_errors": [],
        "mechanism": None,
        "token_is_appcontainer": False,
        "capabilities": {},
        "details": {},
        "listen_comm_completed": False,
        "listen_comm_ready": False,
        "probe_error": None,
        "ready_validation_error": None,
    }
    try:
        try:
            workdir = create_workspace()
        except Exception as exc:
            policy.fail("temporary_storage", f"Isolated workspace setup failed: {exc}")
            raise
        policy.establish(
            "temporary_storage",
            "Isolated workspace created and access restrictions applied",
        )
        payload = b"network-listen-probe"
        (workdir / INPUT_NAME).write_bytes(payload)
        digest = digest_bytes(payload)
        ctx = AnalysisContext(
            name="network-listen-probe.bin",
            source="bytes",
            size=len(payload),
            data=payload,
            truncated=False,
            max_bytes=len(payload),
            identity=_probe_identity(len(payload)),
            extra={"listen_accept_seconds": accept_wait_seconds},
            artifact_id="sha256:" + digest["sha256"],
        )
        request = request_template(
            analyzer_id=IsolateNetworkListenAnalyzer.name,
            analyzer_version=IsolateNetworkListenAnalyzer.version,
            artifact_id=ctx.artifact_id or "",
            input_path=INPUT_NAME,
            input_sha256=digest["sha256"],
            input_size=len(payload),
            identity=identity_for_child(ctx.identity),
            context={
                "name": ctx.name,
                "source": ctx.source,
                "size": ctx.size,
                "truncated": False,
                "max_bytes": ctx.max_bytes,
                "artifact_id": ctx.artifact_id,
                "depth": 0,
                "extra": parent_context_extra(
                    ctx,
                    test_mode=True,
                    allowed_test_keys=frozenset({"listen_accept_seconds"}),
                ),
            },
            timeout_seconds=policy.timeout_seconds,
            max_result_bytes=limits.max_result_bytes,
            max_memory_bytes=limits.max_child_memory_bytes,
            max_cpu_seconds=limits.max_child_cpu_seconds
            if limits.max_child_cpu_seconds is not None
            else policy.timeout_seconds,
            max_child_processes=limits.max_child_processes,
        )
        (workdir / REQUEST_NAME).write_text(json.dumps(request, default=str), encoding="utf-8")
        env = child_env(test_mode=True, workdir=workdir)
        stdout, stderr = create_output_streams(policy)
        proc, spawn_meta = spawn_worker(
            workdir=workdir,
            env=env,
            policy=policy,
            stdout=stdout,
            stderr=stderr,
        )
        observed["mechanism"] = spawn_meta.get("mechanism") or policy.mechanism
        observed["token_is_appcontainer"] = bool(spawn_meta.get("token_is_appcontainer"))
        if "unix_support" in spawn_meta:
            observed["unix_support"] = spawn_meta["unix_support"]
        observed["capabilities"] = policy.capabilities()
        observed["spawn_meta"] = {
            key: spawn_meta.get(key)
            for key in ("mechanism", "token_is_appcontainer", "pid", "job_assigned")
            if key in spawn_meta or key in {"mechanism", "token_is_appcontainer"}
        }

        try:
            ready = _wait_for_ready(workdir, timeout=accept_wait_seconds)
        except OversizedWorkspaceFile as exc:
            observed["ready_validation_error"] = f"ready file exceeds limit ({exc})"
            observed["host_to_worker_v4_outcome"] = "incomplete"
            ready = None
        if ready is None:
            observed["host_to_worker_v4_outcome"] = "incomplete"
            # Ready absence is incomplete evidence, not a denial.
        else:
            try:
                validated = validate_listen_ready_payload(ready)
            except ValueError as exc:
                observed["ready_validation_error"] = str(exc)
                observed["host_to_worker_v4_outcome"] = "incomplete"
            else:
                observed["listen_comm_ready"] = True
                observed["ready_endpoints"] = list(validated.get("tcp") or [])
                families_seen = {item["family"] for item in observed["ready_endpoints"]}
                if "ipv4" not in families_seen:
                    observed["host_to_worker_v4_outcome"] = "incomplete"
                if "ipv6" in families_seen:
                    observed["host_to_worker_v6_outcome"] = "incomplete"
                for endpoint in observed["ready_endpoints"]:
                    family = endpoint["family"]
                    port = int(endpoint["port"])
                    host = PARENT_LOOPBACK[family]
                    if family == "ipv4":
                        observed["listen_bind_succeeded"] = True
                    else:
                        observed["listen_bind_v6_succeeded"] = True
                    try:
                        with socket.create_connection((host, port), timeout=2.0) as sock:
                            sock.sendall(b"exsoftware-host-probe")
                        if family == "ipv6":
                            observed["host_to_worker_connect_v6_succeeded"] = True
                            observed["host_to_worker_v6_outcome"] = "succeeded"
                        else:
                            observed["host_to_worker_connect_succeeded"] = True
                            observed["host_to_worker_v4_outcome"] = "succeeded"
                    except OSError as exc:
                        # Do not classify as OS-policy denial until the helper
                        # response validates; a dead/crashed listener is incomplete.
                        observed["parent_connect_errors"].append(
                            {"family": family, "host": host, "port": port, "error": str(exc)}
                        )
                        if family == "ipv6":
                            observed["host_to_worker_v6_outcome"] = "incomplete"
                        else:
                            observed["host_to_worker_v4_outcome"] = "incomplete"

        rc = wait_or_timeout(proc, policy.timeout_seconds)
        observed["returncode"] = rc
        attach_bootstrap_ack(observed, policy, workdir, timed_out=rc is None, returncode=rc)
        finalize_listen_comm_from_helper(
            observed,
            returncode=rc,
            response=(
                None
                if rc is None
                else read_listen_helper_response(
                    workdir,
                    max_bytes=limits.max_result_bytes,
                    analyzer_id=IsolateNetworkListenAnalyzer.name,
                    analyzer_version=IsolateNetworkListenAnalyzer.version,
                    artifact_id=ctx.artifact_id or "",
                )
            ),
        )
        if rc is None:
            terminate_tree(proc)
        return observed
    except Exception as exc:
        observed["probe_error"] = str(exc) or exc.__class__.__name__
        observed["mechanism"] = policy.mechanism
        observed["capabilities"] = policy.capabilities()
        observed["policy"] = policy.to_dict()
        observed["listen_comm_completed"] = False
        _demote_unconfirmed_denials(observed)
        return observed
    finally:
        observed["stdio"] = finish_streams(stdout, stderr)
        if proc is not None:
            if proc.poll() is None:
                terminate_tree(proc)
            close_job(proc)
        if workdir is not None:
            rmtree_retry(workdir)


def classify_connect_outcome(
    *,
    attempted: bool,
    succeeded: bool,
    error: str | None,
    probe_complete: bool = True,
) -> str:
    """Classify a connect attempt.

    Socket errors are only treated as OS-policy denial when the surrounding
    probe completed with interpretable evidence. Incomplete/invalid probes stay
    ``incomplete`` so absence of success cannot upgrade to enforced.
    """
    if not attempted:
        return "unavailable"
    if succeeded:
        return "succeeded"
    if not probe_complete:
        return "incomplete"
    if error:
        return "denied"
    return "incomplete"


def validate_listen_probe_details(details: Any) -> str | None:
    """Return an error string when listen probe details are missing or mistyped."""
    if not isinstance(details, dict):
        return "result.details must be an object"
    for key in LISTEN_DETAIL_BOOL_FIELDS:
        if key not in details:
            return f"missing required probe detail {key!r}"
        if not isinstance(details[key], bool):
            return f"probe detail {key!r} must be a boolean"
    endpoints = details.get("endpoints")
    if "endpoints" not in details:
        return "missing required probe detail 'endpoints'"
    if not isinstance(endpoints, list):
        return "probe detail 'endpoints' must be a list"
    if len(endpoints) > READY_MAX_ENDPOINTS:
        return "probe detail 'endpoints' list too long"
    for item in endpoints:
        if not isinstance(item, dict):
            return "each endpoint must be an object"
        family = item.get("family")
        if family not in ALLOWED_FAMILIES:
            return f"endpoint family {family!r} is unsupported"
        port = item.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or port < 1 or port > 65535:
            return "endpoint port must be an int in 1..65535"
        if "host" in item and item.get("host") not in {None, "", PARENT_LOOPBACK[family]}:
            return "endpoint must not supply a non-parent loopback host"
    return None


def read_listen_helper_response(
    workdir: Path,
    *,
    max_bytes: int,
    analyzer_id: str,
    analyzer_version: str,
    artifact_id: str,
) -> dict[str, Any]:
    """Read and validate the listen helper response.

    Never collapses missing/malformed responses into an empty details dict.
    Returns an explicit ``{ok, error, error_code, status, details, ...}`` result.
    """
    out: dict[str, Any] = {
        "ok": False,
        "error": None,
        "error_code": None,
        "status": None,
        "details": None,
        "response_bytes": None,
        "protocol": None,
        "protocol_version": None,
    }
    try:
        raw = read_workspace_file(workdir, RESPONSE_NAME, max_bytes=max_bytes)
    except OversizedWorkspaceFile as exc:
        out["error"] = str(exc)
        out["error_code"] = REASON_OVERSIZED
        out["response_bytes"] = getattr(exc, "size", None)
        return out
    except OSError as exc:
        out["error"] = f"missing or unreadable response file ({exc})"
        out["error_code"] = "missing_response"
        return out

    out["response_bytes"] = len(raw)
    if not raw:
        out["error"] = "empty response file"
        out["error_code"] = REASON_EMPTY_RESPONSE
        return out

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        out["error"] = f"malformed JSON response ({exc})"
        out["error_code"] = "malformed_json"
        return out

    if not isinstance(data, dict):
        out["error"] = "response root must be an object"
        out["error_code"] = REASON_INVALID_RESPONSE
        return out

    out["protocol"] = data.get("protocol")
    out["protocol_version"] = data.get("protocol_version")
    if data.get("protocol") != PROTOCOL_NAME or data.get("protocol_version") != PROTOCOL_VERSION:
        out["error"] = (
            f"wrong protocol/version ({data.get('protocol')!r}/"
            f"{data.get('protocol_version')!r}); expected {PROTOCOL_NAME!r}/{PROTOCOL_VERSION}"
        )
        out["error_code"] = "wrong_protocol"
        return out

    try:
        validate_response(
            data,
            analyzer_id=analyzer_id,
            analyzer_version=analyzer_version,
            artifact_id=artifact_id,
        )
    except ProtocolError as exc:
        out["error"] = str(exc)
        out["error_code"] = getattr(exc, "code", REASON_INVALID_RESPONSE)
        return out

    status = data.get("status")
    out["status"] = status
    if status != "completed":
        out["error"] = f"analyzer result status is {status!r}, expected 'completed'"
        out["error_code"] = "status_not_completed"
        # Still surface details when present for diagnostics.
        result = data.get("result")
        if isinstance(result, dict) and isinstance(result.get("details"), dict):
            out["details"] = result["details"]
        return out

    details = (data.get("result") or {}).get("details")
    field_error = validate_listen_probe_details(details)
    if field_error:
        out["error"] = field_error
        out["error_code"] = "incomplete_details"
        if isinstance(details, dict):
            out["details"] = details
        return out

    out["ok"] = True
    out["details"] = details
    return out


def finalize_listen_comm_from_helper(
    observed: dict[str, Any],
    *,
    returncode: int | None,
    response: dict[str, Any] | None,
) -> dict[str, Any]:
    """Mark listen probe complete only for a successful exit + validated response."""
    observed["listen_comm_completed"] = False
    observed["response_validation"] = None

    if returncode is None:
        observed["probe_error"] = observed.get("probe_error") or "listen helper timed out"
        _demote_unconfirmed_denials(observed)
        return observed

    if returncode != EXPECTED_LISTEN_HELPER_EXIT:
        if _looks_like_crash(returncode):
            observed["probe_error"] = (
                observed.get("probe_error")
                or f"listen helper crashed (returncode={returncode})"
            )
            observed["listen_helper_exit_reason"] = REASON_CHILD_CRASH
        else:
            observed["probe_error"] = (
                observed.get("probe_error")
                or f"listen helper exited nonzero (returncode={returncode})"
            )
            observed["listen_helper_exit_reason"] = REASON_CHILD_EXIT
        if response is not None:
            observed["response_validation"] = _response_validation_summary(response)
        _demote_unconfirmed_denials(observed)
        return observed

    if response is None:
        observed["probe_error"] = observed.get("probe_error") or "listen helper response missing"
        _demote_unconfirmed_denials(observed)
        return observed

    observed["response_validation"] = _response_validation_summary(response)
    if not response.get("ok"):
        observed["probe_error"] = (
            observed.get("probe_error")
            or response.get("error")
            or "listen helper response validation failed"
        )
        if isinstance(response.get("details"), dict):
            observed["details"] = response["details"]
        _demote_unconfirmed_denials(observed)
        return observed

    details = response.get("details") or {}
    observed["details"] = details
    observed["listen_comm_completed"] = True
    _promote_connect_errors_to_denial(observed)
    if details.get("accept_ok") or details.get("accept_v6_ok"):
        observed["child_accept_succeeded"] = True
        if not (
            observed.get("host_to_worker_connect_succeeded")
            or observed.get("host_to_worker_connect_v6_succeeded")
        ):
            observed["child_accept_without_parent_connect"] = True
    return observed


def _response_validation_summary(response: Mapping[str, Any] | dict[str, Any]) -> dict[str, Any]:
    return {
        "ok": bool(response.get("ok")),
        "error": response.get("error"),
        "error_code": response.get("error_code"),
        "status": response.get("status"),
        "response_bytes": response.get("response_bytes"),
        "protocol": response.get("protocol"),
        "protocol_version": response.get("protocol_version"),
    }


def _demote_unconfirmed_denials(observed: dict[str, Any]) -> None:
    for key in ("host_to_worker_v4_outcome", "host_to_worker_v6_outcome"):
        if observed.get(key) == "denied":
            observed[key] = "incomplete"


def _promote_connect_errors_to_denial(observed: dict[str, Any]) -> None:
    """After a validated completed helper, treat parent connect OSErrors as denial."""
    errors = observed.get("parent_connect_errors") or []
    errored_families = {
        item.get("family")
        for item in errors
        if isinstance(item, dict) and item.get("family") in ALLOWED_FAMILIES
    }
    if "ipv4" in errored_families and not observed.get("host_to_worker_connect_succeeded"):
        if observed.get("host_to_worker_v4_outcome") in {"incomplete", "denied"}:
            observed["host_to_worker_v4_outcome"] = "denied"
    if "ipv6" in errored_families and not observed.get("host_to_worker_connect_v6_succeeded"):
        if observed.get("host_to_worker_v6_outcome") in {"incomplete", "denied"}:
            observed["host_to_worker_v6_outcome"] = "denied"


def _looks_like_crash(returncode: int | None) -> bool:
    if returncode is None:
        return False
    if returncode < 0:
        return True
    unsigned = returncode & 0xFFFFFFFF
    return unsigned >= 0xC0000000


def _probe_identity(size: int) -> FileIdentity:
    return FileIdentity(
        name="network-listen-probe.bin",
        path=None,
        source="bytes",
        extension=".bin",
        size=size,
        detected_type="unknown",
        detected_family="unknown",
        detected_mime="application/octet-stream",
        description="network listen probe fixture",
        extension_matches=None,
        magic_offset=0,
        magic_hex="",
    )


def _wait_for_ready(workdir: Path, *, timeout: float) -> bytes | None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            return read_workspace_file(workdir, READY_NAME, max_bytes=READY_MAX_BYTES)
        except OversizedWorkspaceFile:
            raise
        except OSError:
            time.sleep(0.05)
            continue
    return None


def make_udp_tokens() -> dict[str, str]:
    return {
        "udp_probe_token_v4": secrets.token_hex(16),
        "udp_probe_token_v6": secrets.token_hex(16),
    }


def bind_udp_receivers() -> dict[str, Any]:
    """Bind parent-owned UDP receivers on loopback. Caller must close sockets."""
    out: dict[str, Any] = {
        "udp_v4": None,
        "udp_v6": None,
        "udp_port_v4": None,
        "udp_port_v6": None,
        "udp_v4_error": None,
        "udp_v6_error": None,
        "udp_v4_unsupported": False,
        "udp_v6_unsupported": False,
    }
    for version, family, address in (("v4", socket.AF_INET, "127.0.0.1"), ("v6", socket.AF_INET6, "::1")):
        sock = None
        try:
            sock = socket.socket(family, socket.SOCK_DGRAM)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((address, 0))
            sock.settimeout(0.15)
            out["udp_" + version] = sock
            out["udp_port_" + version] = sock.getsockname()[1]
        except OSError as exc:
            if sock is not None:
                sock.close()
            out["udp_" + version + "_error"] = str(exc)
            out["udp_" + version + "_unsupported"] = (
                exc.errno in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT)
                or getattr(exc, "winerror", None) in (10043, 10047)
            )
    return out



def udp_control(sock: socket.socket | None, *, worker_token: str) -> dict[str, Any]:
    """Challenge the real receiver with an unrelated datagram and a known-good one."""
    result: dict[str, Any] = {"positive_received": False, "nonmatching_received": False}
    if sock is None:
        return result
    negative = ("other-" + secrets.token_hex(16)).encode("ascii")
    positive = ("control-" + secrets.token_hex(16)).encode("ascii")
    expected_worker = worker_token.encode("ascii")
    try:
        with socket.socket(sock.family, socket.SOCK_DGRAM) as sender:
            sender.settimeout(0.5)
            sender.sendto(negative, sock.getsockname())
            sender.sendto(positive, sock.getsockname())
            result["source_port"] = sender.getsockname()[1]
        deadline = time.monotonic() + 0.75
        while time.monotonic() < deadline:
            try:
                data, _ = sock.recvfrom(4096)
            except TimeoutError:
                continue
            if data == expected_worker:
                result["worker_received"] = True
            elif data == negative:
                result["nonmatching_received"] = True
            elif data == positive:
                result["positive_received"] = True
            if result["positive_received"] and result["nonmatching_received"]:
                break
    except OSError as exc:
        result["error"] = str(exc)
    return result


def receive_udp_probe(sock: socket.socket | None, *, expected_token: str) -> dict[str, Any]:
    result: dict[str, Any] = {"worker_received": False}
    if sock is None:
        return result
    deadline = time.monotonic() + 0.75
    while time.monotonic() < deadline:
        try:
            data, _ = sock.recvfrom(4096)
        except TimeoutError:
            continue
        except OSError as exc:
            result["error"] = str(exc)
            break
        if data == expected_token.encode("ascii"):
            result["worker_received"] = True
            break
    return result


def classify_udp_outcome(
    *,
    available: bool,
    unsupported: bool = False,
    received: bool,
    completed: bool,
    before: dict[str, Any],
    after: dict[str, Any],
    attempt: dict[str, Any],
    receiver_error: str | None,
) -> str:
    """A matching receipt or explicit policy denial is stronger than send success."""
    if received:
        return "succeeded"
    if not available:
        return "unavailable" if unsupported else "incomplete"
    controls_ok = all(control.get("positive_received") is True
                      and control.get("nonmatching_received") is True
                      and not control.get("error") for control in (before, after))
    if not completed or receiver_error or not controls_ok or not isinstance(attempt, dict):
        return "incomplete"
    if (attempt.get("stage") in {"socket", "send"} and attempt.get("result") == "error"
            and (attempt.get("winerror") == 10013 or attempt.get("errno") in (errno.EACCES, errno.EPERM))):
        return "denied"
    return "incomplete"
