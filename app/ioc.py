"""Extract canonical IOCs, with exact source spelling and sentence evidence."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

_PATTERN = [
    ("sha256", re.compile(r"\b[a-f0-9]{64}\b", re.I)),
    ("md5", re.compile(r"\b[a-f0-9]{32}\b", re.I)),
    ("url", re.compile(r"""https?://[^\s"'<>\\\[\]{}]+""", re.I)),
    ("registry", re.compile(r"""\b(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[^\s"'<>;,]+""", re.I)),
    ("filepath", re.compile(r'''"[A-Za-z]:\\[^"\r\n]+"|(?<!\w)[A-Za-z]:\\[^\s"'<>;,]+''')),
    ("ipv4", re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\w)")),
    ("executable", re.compile(r"\b[\w-][\w.-]*\.(?:exe|dll|ps1|bat|vbs|scr)\b", re.I)),
    ("domain", re.compile(r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w-]|\.[\w-])", re.I)),
]
_REFANG = re.compile(r"\bhxxps?(?=[:[(])|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\[:\]|\(:\)", re.I)
_POSITIVE = re.compile(r"\b(?:malicious|c2|command and control|payload|beacon|implant|dropper|indicator)\b", re.I)
_NEGATIVE = re.compile(r"\b(?:benign|allowlist(?:ed)?|legitimate|false positive)\b", re.I)
_FILE_SUFFIX = re.compile(r"\.(?:docx?|pdf|txt|json|xml|zip|html?|png|jpe?g|log|csv|bin|sys)$", re.I)
_BASE = {"ipv4": .7, "domain": .6, "url": .7, "sha256": .9, "md5": .8,
         "registry": .7, "filepath": .6, "executable": .5}


@dataclass(frozen=True)
class IOCEvidence:
    original: str
    context: str
    confidence: float
    page: int | None


@dataclass
class IOC:
    type: str
    value: str
    original: str
    confidence: float
    context: str
    evidence: list[IOCEvidence] = field(default_factory=list)


def _replace(match: re.Match) -> str:
    value = match[0].lower()
    if value.startswith("hxxp"):
        return value.replace("xx", "tt")
    return ":" if ":" in value else "."


def defang_normalise(text: str) -> str:
    return _REFANG.sub(_replace, text)


def _source_offsets(text: str) -> list[tuple[int, int]]:
    offsets = []
    cursor = 0
    for match in _REFANG.finditer(text):
        offsets.extend((index, index + 1) for index in range(cursor, match.start()))
        offsets.extend((match.start(), match.end()) for _ in _replace(match))
        cursor = match.end()
    offsets.extend((index, index + 1) for index in range(cursor, len(text)))
    return offsets


def _confidence(kind: str, context: str) -> float:
    if _NEGATIVE.search(context):
        return .25
    return round(min(1.0, _BASE[kind] + (.15 if _POSITIVE.search(context) else 0)), 2)


def _normalise(kind: str, value: str) -> str | None:
    if kind == "ipv4":
        try:
            return str(ipaddress.IPv4Address(value))
        except ValueError:
            return None
    if kind == "url":
        try:
            url = urlsplit(value)
            host = url.hostname
            if not host or "." not in host or url.username or url.password:
                return None
            port = url.port
            return urlunsplit((url.scheme.lower(), host.lower() + (f":{port}" if port else ""),
                               url.path, url.query, url.fragment))
        except ValueError:
            return None
    if kind == "domain" and (len(value) > 253 or _FILE_SUFFIX.search(value)):
        return None
    if kind == "registry":
        value = re.sub(r"^HKEY_LOCAL_MACHINE(?=\\)", "HKLM", value, flags=re.I)
        value = re.sub(r"^HKEY_CURRENT_USER(?=\\)", "HKCU", value, flags=re.I)
    return value.lower()


def extract_iocs(sentences: list[str], sentence_pages: list[int] | None = None) -> list[IOC]:
    seen: dict[tuple[str, str], IOC] = {}
    pages = sentence_pages if sentence_pages is not None else [None] * len(sentences)
    for sentence, page in zip(sentences, pages, strict=True):
        normalised = defang_normalise(sentence)
        offsets = _source_offsets(sentence)
        occupied = []
        for kind, pattern in _PATTERN:
            for match in pattern.finditer(normalised):
                quoted = match[0].startswith('"')
                value = match[0][1:-1] if quoted else match[0].rstrip(".,;:!?)")
                start = match.start() + int(quoted)
                end = start + len(value)
                if not value or any(start < right and end > left for left, right in occupied):
                    continue
                canonical = _normalise(kind, value)
                if canonical is None:
                    continue
                # Reserve matched spans so a path or URL does not generate accidental substring IOCs.
                occupied.append((start, end))
                original = sentence[offsets[start][0]:offsets[end - 1][1]]
                confidence = _confidence(kind, sentence)
                key = (kind, canonical)
                indicator = seen.setdefault(key, IOC(kind, canonical, original, confidence, sentence))
                item = IOCEvidence(original, sentence, confidence, page)
                if item not in indicator.evidence:
                    indicator.evidence.append(item)
                if confidence > indicator.confidence:
                    indicator.confidence, indicator.context, indicator.original = confidence, sentence, original
    return sorted(seen.values(), key=lambda item: (-item.confidence, item.type, item.value))

