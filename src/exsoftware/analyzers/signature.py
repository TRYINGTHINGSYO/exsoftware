from __future__ import annotations

from datetime import datetime, timezone

from ..models import Evidence, Finding
from .authenticode import (
    WIN_CERT_TYPE_PKCS_SIGNED_DATA,
    certificate_der,
    pe_certificate_entry,
    verify_authenticode,
)
from .base import Analyzer

try:
    from datetime import UTC
except ImportError:  # pragma: no cover
    UTC = timezone.utc


class SignatureAnalyzer(Analyzer):
    name = "signature"
    title = "Digital signature"
    detected_types = frozenset({"pe", "msi"})

    def analyze(self, ctx):
        if ctx.identity and ctx.identity.detected_type == "pe":
            return self._pe(ctx)
        return self.result(details={"note": "MSI catalog/signature parsing is not implemented in this milestone."})

    def _pe(self, ctx):
        try:
            offset, size, entry = pe_certificate_entry(ctx.data)
        except ValueError as exc:
            error = str(exc)
            truncated = "truncated" in error or "exceeds" in error
            return self.result(
                details={"present": True, "error": error, "verification": _unverified(error)},
                findings=[
                    Finding(
                        id="signature.truncated" if truncated else "signature.parse-error",
                        title="Signature table is truncated" if truncated else "Malformed PE signature structure",
                        summary=error,
                        category="signature",
                        severity="low",
                        confidence="high",
                        analyzer=self.name,
                        tags=["signature", "parse-error"],
                    )
                ],
            )

        if entry is None:
            return self.result(
                details={"present": False, "offset": offset, "size": size},
                findings=[
                    Finding(
                        id="signature.absent",
                        title="No embedded Authenticode signature",
                        summary="The PE security directory is empty. Catalog signatures are not checked in this milestone.",
                        category="signature",
                        severity="info",
                        confidence="medium",
                        analyzer=self.name,
                        tags=["signature"],
                        evidence=[
                            Evidence(kind="field", summary="Security directory", analyzer=self.name, value="empty")
                        ],
                    )
                ],
            )
        position, dw_length, revision, cert_type = entry
        parsed = {}
        verification = _unverified()
        if cert_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA:
            der = ctx.data[position + 8 : position + dw_length]
            parsed = _parse_pkcs7(der)
            verification = verify_authenticode(ctx.data, der)
        parse_error = parsed.get("error") or next(iter(verification["errors"]), None)
        details = {
            "present": True,
            "offset": offset,
            "size": size,
            "dw_length": dw_length,
            "revision": revision,
            "certificate_type": cert_type,
            "certificate_type_name": "PKCS_SIGNED_DATA" if cert_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA else hex(cert_type),
            "certificates": parsed.get("certificates", []),
            "parse_error": parse_error,
            "verification": verification,
        }
        findings = [
            Finding(
                id="signature.embedded",
                title="Embedded Authenticode blob present",
                summary=(
                    f"WIN_CERTIFICATE at file offset {position} ({dw_length} bytes), type "
                    f"{details['certificate_type_name']}."
                ),
                category="signature",
                severity="info",
                confidence="high",
                analyzer=self.name,
                tags=["signature"],
                evidence=[
                    Evidence(
                        kind="structure",
                        summary="WIN_CERTIFICATE header",
                        analyzer=self.name,
                        location=f"offset {position}",
                        value=f"length={dw_length} revision={revision} type={cert_type}",
                    )
                ],
            )
        ]
        certs = parsed.get("certificates") or []
        if certs:
            findings.append(
                Finding(
                    id="signature.certificates",
                    title=f"{len(certs)} certificate(s) extracted from PKCS#7",
                    summary="Subjects and issuers were parsed from the Authenticode PKCS#7 blob. Windows/Microsoft-root trust, catalog signatures, and revocation are not checked.",
                    category="signature",
                    severity="info",
                    confidence="high",
                    analyzer=self.name,
                    tags=["signature", "certificate"],
                    evidence=[
                        Evidence(
                            kind="field",
                            summary=cert.get("subject") or "certificate",
                            analyzer=self.name,
                            value=f"issuer={cert.get('issuer')} valid={cert.get('not_before')} .. {cert.get('not_after')}",
                        )
                        for cert in certs[:8]
                    ],
                )
            )
        if parse_error:
            findings.append(
                Finding(
                    id="signature.parse-error",
                    title="Authenticode blob could not be fully parsed",
                    summary=parse_error,
                    category="signature",
                    severity="low",
                    confidence="medium",
                    analyzer=self.name,
                    tags=["signature", "parse-error"],
                    evidence=[
                        Evidence(kind="error", summary="PKCS#7 parse error", analyzer=self.name, value=parse_error)
                    ],
                )
            )
        findings.extend(_verification_findings(verification))
        return self.result(details=details, findings=findings)


def _unverified(error: str | None = None) -> dict:
    return {
        "trust_verified": False,
        "revocation_checked": False,
        "catalog_checked": False,
        "digest_valid": None,
        "signature_valid": None,
        "errors": [error] if error else [],
    }


def _parse_pkcs7(der: bytes) -> dict:
    try:
        from cryptography.hazmat.primitives.serialization import pkcs7
    except ImportError as exc:
        return {"error": str(exc), "certificates": []}
    try:
        certs = pkcs7.load_der_pkcs7_certificates(certificate_der(der))
    except Exception as exc:
        return {"error": f"{exc.__class__.__name__}: {exc}", "certificates": []}
    out = []
    for cert in certs:
        out.append(
            {
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "serial": hex(cert.serial_number),
                "not_before": _fmt_time(cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before),
                "not_after": _fmt_time(cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after),
            }
        )
    return {"certificates": out}


def _verification_findings(verification: dict) -> list[Finding]:
    findings: list[Finding] = []
    digest_valid = verification.get("digest_valid")
    signature_valid = verification.get("signature_valid")
    if digest_valid is True and signature_valid is True:
        findings.append(
            Finding(
                id="signature.crypto-valid",
                title="Embedded Authenticode digest and CMS signature verify",
                summary=(
                    "The PE Authenticode digest matches the PKCS#7 content and the CMS signature "
                    "verifies with the signing certificate from the blob. This is not Windows trust "
                    "validation; catalog signatures and revocation were not checked."
                ),
                category="signature",
                severity="info",
                confidence="high",
                analyzer="signature",
                tags=["signature", "crypto"],
                evidence=[
                    Evidence(
                        kind="field",
                        summary="Authenticode digest",
                        analyzer="signature",
                        value=str(verification.get("digest_embedded") or ""),
                        extra={
                            "algorithm": verification.get("digest_algorithm"),
                            "computed": verification.get("digest_computed"),
                        },
                    ),
                    Evidence(
                        kind="field",
                        summary="Signing certificate",
                        analyzer="signature",
                        value=(verification.get("signing_certificate") or {}).get("subject") or "unknown",
                    ),
                ],
            )
        )
    elif digest_valid is False or signature_valid is False:
        findings.append(
            Finding(
                id="signature.crypto-invalid",
                title="Embedded Authenticode digest or CMS signature did not verify",
                summary=(
                    "The Authenticode blob is present, but the PE digest and/or CMS signature "
                    "did not verify. This is not a malware verdict."
                ),
                category="signature",
                severity="medium",
                confidence="high",
                analyzer="signature",
                tags=["signature", "crypto"],
                evidence=[
                    Evidence(
                        kind="field",
                        summary="digest_valid",
                        analyzer="signature",
                        value=str(digest_valid),
                    ),
                    Evidence(
                        kind="field",
                        summary="signature_valid",
                        analyzer="signature",
                        value=str(signature_valid),
                    ),
                ],
            )
        )
    chain = verification.get("chain") or []
    if chain:
        complete = verification.get("chain_complete")
        findings.append(
            Finding(
                id="signature.chain-embedded",
                title="Embedded certificate chain reconstructed",
                summary=(
                    "Issuer/subject links were built from certificates inside the PKCS#7 bag only. "
                    + (
                        "The bag ends in a self-signed certificate; that is not a trusted root."
                        if complete
                        else "The embedded bag does not reach a self-signed certificate."
                    )
                ),
                category="signature",
                severity="info",
                confidence="high" if complete else "medium",
                analyzer="signature",
                tags=["signature", "certificate"],
                evidence=[
                    Evidence(
                        kind="field",
                        summary=item.get("role") or "certificate",
                        analyzer="signature",
                        value=item.get("subject") or item.get("serial"),
                    )
                    for item in chain[:8]
                ],
            )
        )
    if verification.get("timestamp_present"):
        findings.append(
            Finding(
                id="signature.timestamp-present",
                title="Timestamp countersignature present",
                summary=(
                    "A timestamp or countersignature attribute is present. "
                    "The TSA is not trusted or verified in this milestone."
                ),
                category="signature",
                severity="info",
                confidence="medium",
                analyzer="signature",
                tags=["signature", "timestamp"],
                evidence=[
                    Evidence(
                        kind="field",
                        summary="signing_time",
                        analyzer="signature",
                        value=str(verification.get("signing_time") or "present"),
                    )
                ],
            )
        )
    return findings


def _fmt_time(value) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.isoformat()
    return str(value)
