from __future__ import annotations

import re
from collections import Counter
from heapq import merge
from urllib.parse import urlparse

from ..models import Evidence, Finding
from ..rules.indicators import (
    ASCII_RE,
    DOMAIN_RE,
    EMAIL_RE,
    INTERESTING_PATTERNS,
    IPV4_RE,
    POSIX_PATH_RE,
    REGISTRY_RE,
    URL_RE,
    UTF16_RE,
    WIN_PATH_RE,
)
from .base import Analyzer

MAX_STORED_STRINGS = 800
MAX_STRING_CHARS = 240
MAX_INDICATORS = 200

_COMPILED_PATTERNS = [
    (ident, title, re.compile(pattern), summary)
    for ident, title, pattern, summary in INTERESTING_PATTERNS
]


def _clip(text: str) -> str:
    if len(text) <= MAX_STRING_CHARS:
        return text
    return text[: MAX_STRING_CHARS - 1] + "…"


def _iter_strings(data):
    def records(pattern, encoding):
        for match in pattern.finditer(data):
            yield {"encoding": encoding, "offset": match.start(),
                   "value": match.group().decode(encoding, "replace")}

    # Both regex iterators already yield ascending offsets.
    return merge(records(ASCII_RE, "ascii"), records(UTF16_RE, "utf-16le"),
                 key=lambda item: item["offset"])


def extract_strings(data: bytes) -> list[dict]:
    return list(_iter_strings(data))


def _is_boring_ip(ip: str) -> bool:
    parts = [int(p) for p in ip.split(".")]
    if ip in {"0.0.0.0", "127.0.0.1", "255.255.255.255"}:
        return False
    if parts[0] == 0:
        return True
    # Version-like 1.2.3.4 with all tiny numbers is kept but callers can deprioritize.
    return False


def classify_string(value: str) -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {
        "urls": [],
        "domains": [],
        "ips": [],
        "emails": [],
        "paths": [],
        "registry": [],
        "interesting": [],
    }
    for match in URL_RE.finditer(value):
        candidate = match.group(0).rstrip(".,;")
        # A terminal bracket may close an IPv6 host or a balanced path segment.
        for closing, opening in ((")", "("), ("]", "[")):
            excess = max(0, candidate.count(closing) - candidate.count(opening))
            if excess and candidate.endswith(closing):
                suffix = len(candidate) - len(candidate.rstrip(closing))
                candidate = candidate[:-min(excess, suffix)]
        hits["urls"].append(candidate)
    for match in EMAIL_RE.finditer(value):
        hits["emails"].append(match.group(0))
    for match in IPV4_RE.finditer(value):
        ip = match.group(0)
        if not _is_boring_ip(ip):
            hits["ips"].append(ip)
    if not hits["urls"]:
        for match in DOMAIN_RE.finditer(value):
            hits["domains"].append(match.group(0).lower())
    for match in WIN_PATH_RE.finditer(value):
        hits["paths"].append(match.group(0))
    for match in POSIX_PATH_RE.finditer(value):
        hits["paths"].append(match.group(0))
    for match in REGISTRY_RE.finditer(value):
        hits["registry"].append(match.group(0))
    for ident, _title, regex, _summary in _COMPILED_PATTERNS:
        if regex.search(value):
            hits["interesting"].append(ident)
    return hits


class StringsAnalyzer(Analyzer):
    name = "strings"
    title = "Strings and indicators"
    version = "1.1.0"

    def analyze(self, ctx):
        ascii_count = utf16_count = 0
        urls: list[dict] = []
        indicators: dict[str, dict[str, str]] = {
            key: {} for key in ("domains", "ips", "emails", "paths", "registry")
        }
        truncated_indicators: set[str] = set()
        pattern_counts: Counter[str] = Counter()
        pattern_samples: dict[str, list[dict]] = {}
        interesting_records = []
        ordinary_records = []

        def remember(kind, value):
            values = indicators[kind]
            key = value if kind == "paths" else value.lower()
            if key in values:
                return
            if len(values) >= MAX_INDICATORS:
                truncated_indicators.add(kind)
            else:
                values[key] = value

        for item in _iter_strings(ctx.data):
            if item["encoding"] == "ascii":
                ascii_count += 1
            else:
                utf16_count += 1
            value = item["value"]
            classified = classify_string(value)
            interesting = any(classified[key] for key in classified if key != "domains")
            records = interesting_records if interesting else ordinary_records
            if len(records) < MAX_STORED_STRINGS:
                records.append({
                    "offset": item["offset"], "encoding": item["encoding"],
                    "length": len(value), "value": _clip(value), "interesting": interesting,
                })

            for url in classified["urls"]:
                if len(urls) >= MAX_INDICATORS:
                    truncated_indicators.add("urls")
                    break
                try:
                    parsed = urlparse(url)
                    host, scheme = parsed.hostname, parsed.scheme
                except ValueError:
                    # Keep the literal evidence without inventing a parsed host.
                    host, scheme = None, url.split(":", 1)[0].lower()
                urls.append({"url": url[:500], "host": host, "scheme": scheme, "offset": item["offset"]})
                if host:
                    remember("domains", host.lower())
            for kind in indicators:
                for indicator in classified[kind]:
                    remember(kind, indicator)
            for ident in classified["interesting"]:
                pattern_counts[ident] += 1
                samples = pattern_samples.setdefault(ident, [])
                if len(samples) < 8:
                    samples.append({"offset": item["offset"], "value": _clip(value)})

        stored = (interesting_records + ordinary_records)[:MAX_STORED_STRINGS]
        domains, ips, emails, paths, registry = (list(values.values()) for values in indicators.values())

        findings: list[Finding] = []
        if urls:
            findings.append(
                Finding(
                    id="strings.urls",
                    title=f"{len(urls)} URL(s) extracted from strings",
                    summary="The file contains URL-like strings. They were not fetched.",
                    category="network",
                    severity="low",
                    confidence="high",
                    analyzer=self.name,
                    tags=["urls", "network"],
                    evidence=[
                        Evidence(
                            kind="string",
                            summary="Extracted URL",
                            analyzer=self.name,
                            location=f"offset {item['offset']}",
                            value=item["url"],
                        )
                        for item in urls[:12]
                    ],
                )
            )
        if ips:
            findings.append(
                Finding(
                    id="strings.ipv4",
                    title=f"{len(ips)} IPv4 address(es) in strings",
                    summary="Dotted IPv4 literals were found. Some may be versions or other numeric data.",
                    category="network",
                    severity="low",
                    confidence="medium",
                    analyzer=self.name,
                    tags=["ip", "network"],
                    evidence=[
                        Evidence(kind="string", summary="IPv4 literal", analyzer=self.name, value=ip)
                        for ip in ips[:12]
                    ],
                )
            )
        if emails:
            findings.append(
                Finding(
                    id="strings.emails",
                    title=f"{len(emails)} email address(es) in strings",
                    summary="Email-like strings were extracted.",
                    category="metadata",
                    severity="info",
                    confidence="medium",
                    analyzer=self.name,
                    tags=["email"],
                    evidence=[
                        Evidence(kind="string", summary="Email", analyzer=self.name, value=email)
                        for email in emails[:12]
                    ],
                )
            )
        if registry:
            findings.append(
                Finding(
                    id="strings.registry",
                    title="Registry path strings",
                    summary="The file contains Windows registry path strings.",
                    category="system",
                    severity="low",
                    confidence="high",
                    analyzer=self.name,
                    tags=["registry"],
                    evidence=[
                        Evidence(kind="string", summary="Registry path", analyzer=self.name, value=path)
                        for path in registry[:12]
                    ],
                )
            )

        for ident, title, regex, summary in _COMPILED_PATTERNS:
            hits = pattern_samples.get(ident) or []
            if not hits:
                continue
            if ident in {"appdata", "temp-path", "api-key-word"}:
                severity = "info"
            elif ident in {"http-url", "ftp-url", "ip-literal", "email"}:
                continue
            elif ident in {"iex", "encoded-command", "frombase64", "eval", "private-key", "aws-akid"}:
                severity = "medium"
            else:
                severity = "low"
            findings.append(
                Finding(
                    id=f"strings.pattern.{ident}",
                    title=title,
                    summary=summary,
                    category="indicator",
                    severity=severity,
                    confidence="medium",
                    analyzer=self.name,
                    tags=["string-pattern", ident],
                    evidence=[
                        Evidence(
                            kind="string",
                            summary=f"Matched {ident}",
                            analyzer=self.name,
                            location=f"offset {hit['offset']}",
                            value=hit["value"],
                            extra={"pattern": regex.pattern},
                        )
                        for hit in hits[:8]
                    ],
                )
            )

        return self.result(
            details={
                "ascii_count": ascii_count,
                "utf16le_count": utf16_count,
                "stored_count": len(stored),
                "strings": stored,
                "urls": urls,
                "domains": domains,
                "ips": ips,
                "emails": emails,
                "paths": paths[:MAX_INDICATORS],
                "registry": registry,
                "pattern_hit_counts": dict(pattern_counts),
                "indicator_limits": dict.fromkeys(sorted(truncated_indicators), True),
            },
            findings=findings,
        )
