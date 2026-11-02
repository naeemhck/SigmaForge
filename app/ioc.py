"""Module 2 — IOC Extraction (FR-5 to FR-7, BO-2).

Types: IPv4, domains/URLs, SHA-256/MD5, HKLM/HKCU registry keys,
Windows file paths / executable names. Defanging is normalised
(``hxxp``, ``[.]``, ``(.)``, ``[. ]`` variants) before matching, and
the *original* surface form is kept for provenance.

Confidence (FR-6) is deliberately simple and explainable at this
milestone: a base score per type, boosted when the surrounding sentence
contains indicator language (``malicious``, ``C2``, ``payload`` …)
and reduced for well-known benign / example domains. IOCs below the
threshold (default 0.5) are stored but excluded from rule generation.
Deduplication (FR-7) is by (type, normalised value).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

_DEFANG_SUBS = [
    (re.compile(r"hxxps?", re.I), "http"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}"), "."),
    (re.compile(r"\[\:\]|\(\:\)"), ":"),
    (re.compile(r"\s*\[\s*dot\s*\]\s*", re.I), "."),
]
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL = re.compile(r"\bhttps?://[^\s\"'<>\)\]]+", re.I)
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|uk|de|app|dev|online|site)\b", re.I)
_SHA256 = re.compile(r"\b[a-f0-9]{64}\b", re.I)
_MD5 = re.compile(r"\b[a-f0-9]{32}\b", re.I)
_REGISTRY = re.compile(r"\bHK(?:LM|CU)\\[^\s\"'<>]+", re.I)
_FILEPATH = re.compile(r"\b[A-Za-z]:\\[^\s\"'<>]+", re.I)
_EXE = re.compile(r"\b[\w\-.]+\.(?:exe|dll|ps1|bat|vbs|scr)\b", re.I)

_CONTEXT_BOOST = ("malicious", "c2", "command and control", "payload",
                   "beacon", "implant", "dropper", "indicator")
_BENIGN = ("example.com", "example.org", "contoso.com", "microsoft.com",
           "windows.com")
_BASE = {"ipv4": 0.7, "domain": 0.6, "url": 0.7, "sha256": 0.9,
         "md5": 0.8, "registry": 0.7, "filepath": 0.6, "executable": 0.5}

@dataclass
class IOC:
    type: str
    value: str
    original: str
    confidence: float
    context: str

def defang_normalise(text: str) -> str:
    out = text
    for pattern, repl in _DEFANG_SUBS:
        out = pattern.sub(repl, out)
    return out

def _valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return not value.startswith(("0.", "127.", "10.", "192.168.", "172.16."))
    except ValueError:
        return False

def _confidence(ioc_type: str, value: str, context: str) -> float:
    score = _BASE[ioc_type]
    low = context.lower()
    if any(word in low for word in _CONTEXT_BOOST):
        score += 0.15
    if any(b in value.lower() for b in _BENIGN):
        score -= 0.4
    return round(max(0.0, min(1.0, score)), 2)

def extract_iocs(sentences: list[str]) -> list[IOC]:
    """Extract, defang, score and deduplicate IOCs from sentences."""
    seen: dict[tuple[str, str], IOC] = {}
    patterns: list[tuple[str, re.Pattern]] = [
        ("sha256", _SHA256), ("md5", _MD5), ("url", _URL),
        ("ipv4", _IPV4), ("registry", _REGISTRY),
        ("filepath", _FILEPATH), ("domain", _DOMAIN), ("executable", _EXE),
    ]
    for sentence in sentences:
        normalised = defang_normalise(sentence)
        for ioc_type, pattern in patterns:
            for match in pattern.finditer(normalised):
                value = match.group(0).rstrip(".,;:")
                if ioc_type == "ipv4" and not _valid_ipv4(value):
                    continue
                if ioc_type == "domain" and "://" in normalised[max(0, match.start() - 8):match.start()]:
                    continue  # already captured as part of a URL
                key = (ioc_type, value.lower())
                if key in seen:
                    continue
                seen[key] = IOC(
                    type=ioc_type,
                    value=value,
                    original=sentence.strip()[:200],
                    confidence=_confidence(ioc_type, value, sentence),
                    context=sentence.strip()[:300],
                )
    return sorted(seen.values(), key=lambda i: (-i.confidence, i.type, i.value))
