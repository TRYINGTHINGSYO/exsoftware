"""Offline Authenticode structural checks. Not Windows trust validation."""

from __future__ import annotations

import hashlib
import struct
from datetime import datetime, timezone
from typing import Any, NamedTuple

try:
    from datetime import UTC
except ImportError:  # pragma: no cover
    UTC = timezone.utc

OID_SHA1 = "1.3.14.3.2.26"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_COUNTER_SIGNATURE = "1.2.840.113549.1.9.6"
OID_TIMESTAMP_TOKEN = "1.2.840.113549.1.9.16.2.14"
OID_MS_COUNTER_SIGN = "1.3.6.1.4.1.311.3.3.1"
OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"

_HASH_OIDS = {
    OID_SHA1: "sha1",
    OID_SHA256: "sha256",
    OID_SHA384: "sha384",
    OID_SHA512: "sha512",
}
_HASH_LEN = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}

_DER_CAP = 2_000_000


WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002


class _PERanges(NamedTuple):
    checksum: int
    security_entry: int | None
    header_end: int
    sections: list[tuple[int, int]]
    certificate_offset: int
    certificate_size: int


def certificate_der(data: bytes) -> bytes:
    tag, _, _, end = _read_tlv(data, 0)
    if tag != 0x30:
        raise ValueError("PKCS#7 is not a SEQUENCE")
    padding = len(data) - end
    if padding and (padding != (-end % 8) or any(data[end:])):
        raise ValueError("invalid PKCS#7 alignment padding")
    return bytes(data[:end])


def _certificate_entries(data: bytes, offset: int, size: int):
    pos = offset
    end = offset + size
    while pos < end:
        if end - pos < 8:
            raise ValueError("truncated WIN_CERTIFICATE header")
        length, revision, kind = struct.unpack_from("<IHH", data, pos)
        if length <= 8:
            raise ValueError("invalid WIN_CERTIFICATE length")
        entry_end = pos + length
        next_pos = (entry_end + 7) & ~7
        if next_pos > end:
            raise ValueError("WIN_CERTIFICATE exceeds the certificate table")
        if any(data[entry_end:next_pos]):
            raise ValueError("nonzero WIN_CERTIFICATE alignment padding")
        if kind == WIN_CERT_TYPE_PKCS_SIGNED_DATA and revision not in {0x0100, 0x0200}:
            raise ValueError("unsupported Authenticode WIN_CERTIFICATE revision")
        yield pos, length, revision, kind
        pos = next_pos


def pe_certificate_entry(data: bytes) -> tuple[int, int, tuple[int, int, int, int] | None]:
    layout = _pe_ranges(data)
    offset, size = layout.certificate_offset, layout.certificate_size
    first = selected = None
    for entry in _certificate_entries(data, offset, size):
        if first is None:
            first = entry
        if selected is None and entry[3] == WIN_CERT_TYPE_PKCS_SIGNED_DATA:
            selected = entry
    return offset, size, selected or first


def verify_authenticode(pe_bytes: bytes, der: bytes) -> dict[str, Any]:
    """Verify the embedded Authenticode digest and CMS signature.

    Never claims Windows/Microsoft-root trust, catalog signing, or revocation.
    """
    result: dict[str, Any] = {
        "digest_algorithm": None,
        "digest_computed": None,
        "digest_embedded": None,
        "digest_valid": None,
        "signature_valid": None,
        "signing_certificate": None,
        "chain": [],
        "chain_complete": None,
        "chain_signatures_valid": None,
        "timestamp_present": False,
        "signing_time": None,
        "trust_verified": False,
        "revocation_checked": False,
        "catalog_checked": False,
        "errors": [],
    }
    try:
        signed = _parse_signed_data(der)
    except Exception as exc:
        result["errors"].append(f"{exc.__class__.__name__}: {exc}")
        return result

    result["timestamp_present"] = bool(signed.get("timestamp_present"))
    result["signing_time"] = signed.get("signing_time")
    algorithm = signed.get("digest_algorithm")
    result["digest_algorithm"] = algorithm
    embedded = signed.get("content_digest")
    if embedded:
        result["digest_embedded"] = embedded.hex()
    if embedded is not None and algorithm is not None:
        try:
            computed = pe_authenticode_digest(pe_bytes, algorithm)
            result["digest_computed"] = computed.hex()
            result["digest_valid"] = computed == embedded
        except ValueError as exc:
            result["errors"].append(f"digest:{exc.__class__.__name__}: {exc}")

    certs = signed.get("certificates") or []
    signer = signed.get("signer_cert")
    if signer is not None:
        result["signing_certificate"] = _cert_dict(signer, role="leaf")
        chain, complete = _embedded_chain(certs, signer)
        result["chain"] = [_cert_dict(item, role=role) for item, role in chain]
        result["chain_complete"] = complete
        result["chain_signatures_valid"] = _chain_signatures_valid([item for item, role in chain if role != "bag"])
        try:
            result["signature_valid"] = _verify_signer(signer, signed)
        except Exception as exc:
            result["signature_valid"] = False
            result["errors"].append(f"signature:{exc.__class__.__name__}: {exc}")
    elif certs:
        result["chain"] = [_cert_dict(item, role="bag") for item in certs]
        result["errors"].append("CMS signer certificate is absent from the embedded bag")
    return result


def _pe_ranges(data: bytes) -> _PERanges:
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("missing or truncated DOS header")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe < 64 or pe + 24 > len(data) or data[pe : pe + 4] != b"PE\x00\x00":
        raise ValueError("invalid PE header")
    section_count = struct.unpack_from("<H", data, pe + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    section_table = optional + optional_size
    if optional_size < 2 or section_table > len(data):
        raise ValueError("truncated optional header")
    magic = struct.unpack_from("<H", data, optional)[0]
    directory_start = {0x10B: 96, 0x20B: 112}.get(magic)
    if directory_start is None:
        raise ValueError("unsupported PE optional header")
    directories = optional + directory_start
    if directories > section_table:
        raise ValueError("truncated PE data directory count")
    directory_count = struct.unpack_from("<I", data, directories - 4)[0]
    if directory_count > (section_table - directories) // 8:
        raise ValueError("PE data directories exceed the optional header")
    header_end = struct.unpack_from("<I", data, optional + 60)[0]
    section_table_end = section_table + 40 * section_count
    if not section_table_end <= header_end <= len(data):
        raise ValueError("PE section table exceeds the headers")

    sections = []
    for section in range(section_table, section_table_end, 40):
        size, offset = struct.unpack_from("<II", data, section + 16)
        if size:
            sections.append((offset, offset + size))
    sections.sort()
    last_end = header_end
    for start, end in sections:
        if start < last_end or end > len(data):
            raise ValueError("PE section data overlaps or exceeds file bounds")
        last_end = end

    security_entry = None
    certificate_offset = certificate_size = 0
    if directory_count >= 5:
        security_entry = directories + 32
        certificate_offset, certificate_size = struct.unpack_from("<II", data, security_entry)
        if certificate_offset or certificate_size:
            if certificate_offset < last_end or certificate_size < 8:
                raise ValueError("invalid PE certificate table bounds")
            if certificate_offset + certificate_size > len(data):
                raise ValueError("truncated PE certificate table")
            if (certificate_offset | certificate_size) & 7:
                raise ValueError("misaligned PE certificate table")

    return _PERanges(optional + 64, security_entry, header_end, sections, certificate_offset, certificate_size)


def pe_authenticode_digest(data: bytes, algorithm: str = "sha256") -> bytes:
    """Authenticode image digest with the checksum and certificate table excluded."""
    checksum, security, header_end, sections, certificate_offset, certificate_size = _pe_ranges(data)
    hasher = hashlib.new(algorithm)
    hasher.update(data[:checksum])
    if security is None:
        hasher.update(data[checksum + 4 : header_end])
    else:
        hasher.update(data[checksum + 4 : security])
        hasher.update(data[security + 8 : header_end])

    overlay_start = header_end
    for start, end in sections:
        hasher.update(data[start:end])
        overlay_start = end
    if certificate_size:
        hasher.update(data[overlay_start:certificate_offset])
        hasher.update(data[certificate_offset + certificate_size :])
    else:
        hasher.update(data[overlay_start:])
    return hasher.digest()


def _parse_signed_data(der: bytes) -> dict[str, Any]:
    blob = certificate_der(der)
    root = _read_tlv(blob, 0)
    seq = root[2]
    first = _read_tlv(seq, 0)
    if first[0] == 0x06 and _oid(first[2]) == OID_SIGNED_DATA:
        inner = _read_tlv(seq, first[3])
        if inner[0] != 0xA0 or inner[3] != len(seq):
            raise ValueError("invalid SignedData content wrapper")
        signed_seq = _read_tlv(inner[2], 0)
        if signed_seq[0] != 0x30 or signed_seq[3] != len(inner[2]):
            raise ValueError("invalid SignedData sequence")
        body = signed_seq[2]
    elif first[0] == 0x02:
        body = seq  # Bare SignedData.
    else:
        raise ValueError("PKCS#7 content is not SignedData")

    pos = 0
    version, pos = _next(body, pos)
    digests, pos = _next(body, pos)
    encap, pos = _next(body, pos)
    if (version[0], digests[0], encap[0]) != (0x02, 0x31, 0x30):
        raise ValueError("invalid SignedData fields")
    certificates = []
    timestamp_present = False
    if pos < len(body):
        tag, _ln, value, nxt = _read_tlv(body, pos)
        if tag == 0xA0:
            certificates = _load_certs(value)
            pos = nxt
    if pos < len(body):
        tag, _ln, value, nxt = _read_tlv(body, pos)
        if tag == 0xA1:
            pos = nxt
    signers_tlv = _read_tlv(body, pos)
    if signers_tlv[0] != 0x31 or signers_tlv[3] != len(body):
        raise ValueError("invalid SignedData signer set")
    content_type, econtent, signed_content = _parse_encap(encap[2])
    content_digest, digest_algorithm = (None, None)
    if content_type == OID_SPC_INDIRECT_DATA and econtent is not None:
        content_digest, digest_algorithm = _spc_digest(econtent)

    signer_info = None
    pos = 0
    while pos < len(signers_tlv[2]):
        signer, pos = _next(signers_tlv[2], pos)
        if signer[0] != 0x30:
            raise ValueError("invalid CMS SignerInfo sequence")
        if signer_info is None:
            signer_info = _parse_signer_info(signer[2])
            timestamp_present = signer_info["timestamp_present"]

    signer_cert = None
    if signer_info and certificates:
        signer_cert = _match_signer(certificates, signer_info)

    # The PE digest comes from SpcIndirectDataContent. CMS messageDigest
    # authenticates the encapsulated content and cannot replace the PE digest.
    return {
        "content_type": content_type,
        "signed_content": signed_content,
        "content_digest": content_digest,
        "digest_algorithm": digest_algorithm,
        "certificates": certificates,
        "signer_cert": signer_cert,
        "signer_info": signer_info,
        "timestamp_present": timestamp_present,
        "signing_time": (signer_info or {}).get("signing_time"),
    }


def _parse_encap(data: bytes) -> tuple[str | None, bytes | None]:
    pos = 0
    oid_t, pos = _next(data, pos)
    if oid_t[0] != 0x06:
        raise ValueError("missing encapsulated content type")
    content_type = _oid(oid_t[2])
    if pos == len(data):
        return content_type, None, None

    tagged, pos = _next(data, pos)
    if tagged[0] != 0xA0 or pos != len(data):
        raise ValueError("invalid encapsulated content wrapper")
    payload = tagged[2]
    value = _read_tlv(payload, 0)
    if value[3] != len(payload) or value[0] not in {0x04, 0x30}:
        raise ValueError("invalid encapsulated content")
    # CMS wraps its content in an OCTET STRING. Legacy PKCS#7 embeds the
    # structure directly, and its digest covers only that structure's value.
    return content_type, value[2] if value[0] == 0x04 else payload, value[2]


def _spc_digest(econtent: bytes) -> tuple[bytes | None, str | None]:
    seq = _read_tlv(econtent, 0)
    if seq[0] != 0x30 or seq[3] != len(econtent):
        raise ValueError("invalid SpcIndirectDataContent")
    body = seq[2]
    attr, pos = _next(body, 0)
    digest_info, pos = _next(body, pos)
    if attr[0] != 0x30 or digest_info[0] != 0x30 or pos != len(body):
        raise ValueError("invalid Authenticode digest information")
    fields = digest_info[2]
    alg, pos = _next(fields, 0)
    digest, pos = _next(fields, pos)
    if digest[0] != 0x04 or pos != len(fields):
        raise ValueError("invalid embedded PE digest")
    algorithm = _alg_name(alg)
    if algorithm not in _HASH_LEN:
        return None, None
    if len(digest[2]) != _HASH_LEN[algorithm]:
        raise ValueError("incorrect embedded PE digest length")
    return digest[2], algorithm


def _parse_signer_info(data: bytes) -> dict[str, Any]:
    pos = 0
    version, pos = _next(data, pos)
    sid, pos = _next(data, pos)
    digest_alg, pos = _next(data, pos)
    signed_attrs = None
    signed_attrs_raw = None
    if pos < len(data) and data[pos] == 0xA0:
        _, _, signed_attrs, nxt = _read_tlv(data, pos)
        # IMPLICIT [0] → SET OF for verification.
        signed_attrs_raw = b"\x31" + data[pos + 1 : nxt]
        pos = nxt
    sig_alg, pos = _next(data, pos)
    signature_t, pos = _next(data, pos)
    if version[0] != 0x02 or sid[0] not in {0x30, 0x80} or signature_t[0] != 0x04 or not signature_t[2]:
        raise ValueError("invalid CMS signer fields")
    unsigned = b""
    if pos < len(data):
        attrs_t, pos = _next(data, pos)
        if attrs_t[0] != 0xA1 or pos != len(data):
            raise ValueError("invalid CMS unsigned attributes")
        unsigned = attrs_t[2]
    attrs = _attr_map(signed_attrs) if signed_attrs is not None else {}
    return {
        "sid": sid,
        "digest_algorithm": _alg_name(digest_alg),
        "signature_algorithm": _alg_name(sig_alg),
        "signature": signature_t[2],
        "signed_attrs": attrs,
        "signed_attrs_raw": signed_attrs_raw,
        "signing_time": _parse_time(attrs.get(OID_SIGNING_TIME)),
        "timestamp_present": _has_timestamp(unsigned),
        "message_digest": attrs.get(OID_MESSAGE_DIGEST),
        "content_type": attrs.get(OID_CONTENT_TYPE),
    }


def _attr_map(data: bytes) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    pos = 0
    while pos < len(data):
        attr, pos = _next(data, pos)
        if attr[0] != 0x30:
            raise ValueError("invalid CMS signed attribute")
        oid_t, inner = _next(attr[2], 0)
        valueset, end = _next(attr[2], inner)
        if oid_t[0] != 0x06 or valueset[0] != 0x31 or end != len(attr[2]):
            raise ValueError("invalid CMS signed attribute fields")
        oid = _oid(oid_t[2])
        payload = valueset[2]
        first = _read_tlv(payload, 0)
        expected_tag = {OID_MESSAGE_DIGEST: 0x04, OID_CONTENT_TYPE: 0x06}.get(oid)
        if expected_tag is not None and (first[0] != expected_tag or first[3] != len(payload) or oid in out):
            raise ValueError("invalid CMS content type or message digest attribute")
        out[oid] = first[2]
    return out


def _has_timestamp(unsigned: bytes) -> bool:
    if not unsigned:
        return False
    blob = unsigned
    return any(
        token in blob
        for token in (
            _oid_der(OID_TIMESTAMP_TOKEN),
            _oid_der(OID_MS_COUNTER_SIGN),
            _oid_der(OID_COUNTER_SIGNATURE),
        )
    )


def _oid_der(oid: str) -> bytes:
    parts = [int(item) for item in oid.split(".")]
    body = bytes([(parts[0] * 40) + parts[1]])
    for item in parts[2:]:
        stack = [item & 0x7F]
        item >>= 7
        while item:
            stack.append(0x80 | (item & 0x7F))
            item >>= 7
        body += bytes(reversed(stack))
    return bytes((0x06, len(body))) + body


def _alg_name(tlv: tuple[int, int, bytes, int]) -> str | None:
    if tlv[0] != 0x30:
        raise ValueError("invalid AlgorithmIdentifier")
    first = _read_tlv(tlv[2], 0)
    if first[0] != 0x06:
        raise ValueError("missing algorithm identifier")
    oid = _oid(first[2])
    return _HASH_OIDS.get(oid, oid)


def _load_certs(data: bytes) -> list[Any]:
    from cryptography import x509

    certs = []
    pos = 0
    while pos < len(data):
        tag, _ln, value, nxt = _read_tlv(data, pos)
        if tag == 0x30:
            try:
                certs.append(x509.load_der_x509_certificate(data[pos:nxt]))
            except Exception:
                pass
        pos = nxt
    return certs


def _match_signer(certs: list[Any], signer_info: dict[str, Any]) -> Any | None:
    tag, _, value, _ = signer_info["sid"]
    if tag == 0x30:
        issuer, pos = _next(value, 0)
        serial, end = _next(value, pos)
        if issuer[0] != 0x30 or serial[0] != 0x02 or not serial[2] or end != len(value):
            raise ValueError("invalid CMS issuer and serial number")
        serial_number = int.from_bytes(serial[2], "big", signed=True)
        return next(
            (cert for cert in certs if cert.serial_number == serial_number and cert.issuer.public_bytes() == value[:pos]),
            None,
        )

    from cryptography.x509.oid import ExtensionOID

    for cert in certs:
        try:
            ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER)
        except Exception:
            continue
        if ext.value.digest == value:
            return cert
    return None


def _verify_signer(cert: Any, signed: dict[str, Any]) -> bool:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, padding, rsa

    info = signed.get("signer_info") or {}
    signature = info.get("signature") or b""
    if not signature:
        return False
    algorithm = info.get("digest_algorithm")
    econtent = signed.get("signed_content")
    if algorithm not in _HASH_LEN or econtent is None:
        return False
    hash_impl = _hash_for(algorithm)
    to_verify = info.get("signed_attrs_raw")
    if to_verify is None:
        to_verify = econtent
    else:
        if _oid(info.get("content_type") or b"") != signed.get("content_type"):
            return False
        if hashlib.new(algorithm, econtent).digest() != info.get("message_digest"):
            return False
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        signature_algorithm = info["signature_algorithm"]
        rsa_hash = {
            "1.2.840.113549.1.1.5": "sha1",
            "1.2.840.113549.1.1.11": "sha256",
            "1.2.840.113549.1.1.12": "sha384",
            "1.2.840.113549.1.1.13": "sha512",
        }.get(signature_algorithm)
        if signature_algorithm == OID_RSA_ENCRYPTION or rsa_hash == algorithm:
            scheme = padding.PKCS1v15()
        elif signature_algorithm == "1.2.840.113549.1.1.10":
            scheme = padding.PSS(mgf=padding.MGF1(hash_impl), salt_length=padding.PSS.MAX_LENGTH)
        else:
            return False
        try:
            pub.verify(signature, to_verify, scheme, hash_impl)
            return True
        except Exception:
            return False
    if isinstance(pub, ec.EllipticCurvePublicKey):
        try:
            pub.verify(signature, to_verify, ec.ECDSA(hash_impl))
            return True
        except Exception:
            return False
    if isinstance(pub, dsa.DSAPublicKey):
        try:
            pub.verify(signature, to_verify, hash_impl)
            return True
        except Exception:
            return False
    if isinstance(pub, ed25519.Ed25519PublicKey):
        try:
            pub.verify(signature, to_verify)
            return True
        except Exception:
            return False
    return False


def _hash_for(name: str):
    from cryptography.hazmat.primitives import hashes

    mapping = {
        "sha1": hashes.SHA1(),
        "sha256": hashes.SHA256(),
        "sha384": hashes.SHA384(),
        "sha512": hashes.SHA512(),
    }
    return mapping[name]


def _embedded_chain(certs: list[Any], leaf: Any) -> tuple[list[tuple[Any, str]], bool]:
    remaining = [item for item in certs if item is not leaf]
    chain: list[tuple[Any, str]] = [(leaf, "leaf")]
    current = leaf
    seen: set[int] = set()
    while current.subject != current.issuer:
        ident = id(current)
        if ident in seen:
            return chain, False
        seen.add(ident)
        issuer = next((item for item in remaining if item.subject == current.issuer), None)
        if issuer is None:
            return chain, False
        remaining = [item for item in remaining if item is not issuer]
        role = "root" if issuer.subject == issuer.issuer else "intermediate"
        chain.append((issuer, role))
        current = issuer
    if chain[-1][0].subject == chain[-1][0].issuer and chain[-1][1] != "root":
        cert, _role = chain[-1]
        chain[-1] = (cert, "root" if len(chain) > 1 else "leaf")
    complete = chain[-1][0].subject == chain[-1][0].issuer
    extras = [(item, "bag") for item in remaining]
    return chain + extras, complete


def _chain_signatures_valid(certs: list[Any]) -> bool | None:
    if len(certs) < 2:
        return None
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, padding, rsa

    ok = True
    for child, issuer in zip(certs, certs[1:]):
        try:
            pub = issuer.public_key()
            hash_alg = child.signature_hash_algorithm
            if hash_alg is None:
                return False
            if isinstance(pub, rsa.RSAPublicKey):
                pub.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), hash_alg)
            elif isinstance(pub, ec.EllipticCurvePublicKey):
                pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(hash_alg))
            elif isinstance(pub, dsa.DSAPublicKey):
                pub.verify(child.signature, child.tbs_certificate_bytes, hash_alg)
            else:
                return False
        except Exception:
            ok = False
            break
    return ok


def _cert_dict(cert: Any, *, role: str) -> dict[str, Any]:
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": hex(cert.serial_number),
        "not_before": _fmt_time(cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before),
        "not_after": _fmt_time(cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after),
        "role": role,
    }


def _fmt_time(value) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.isoformat()
    return str(value)


def _parse_time(raw: bytes | None) -> str | None:
    if not raw:
        return None
    text = raw.decode("ascii", "replace")
    for fmt, count in (("%y%m%d%H%M%SZ", 13), ("%Y%m%d%H%M%SZ", 15)):
        if len(text) >= count - 1:
            try:
                return datetime.strptime(text[: count if text.endswith("Z") else len(text)], fmt).replace(tzinfo=UTC).isoformat()
            except ValueError:
                continue
    return text


def _read_tlv(data: bytes, offset: int) -> tuple[int, int, bytes, int]:
    if offset >= len(data):
        raise ValueError("DER truncated")
    tag = data[offset]
    if tag == 0 or tag & 0x1F == 0x1F:
        raise ValueError("invalid or unsupported DER tag")
    offset += 1
    if offset >= len(data):
        raise ValueError("DER truncated length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("DER reserved or oversized length")
        length = int.from_bytes(data[offset : offset + count], "big")
        if data[offset] == 0 or length < 0x80:
            raise ValueError("nonminimal DER length")
        offset += count
    if offset + length > len(data) or offset + length > _DER_CAP:
        raise ValueError("DER value out of bounds")
    value = data[offset : offset + length]
    return tag, length, value, offset + length


def _next(data: bytes, offset: int) -> tuple[tuple[int, int, bytes, int], int]:
    tlv = _read_tlv(data, offset)
    return tlv, tlv[3]


def _oid(data: bytes) -> str:
    if not data:
        return ""
    first = data[0]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if byte < 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)
