"""Behavioural Fact Model construction (FR-13).

Builds one BFM per mapped procedure from the procedure text and the
already-extracted IOCs / technique mappings. Implements the BFM schema
proposal v0.1 (agreed by Naeem Dec 26 23:04; SDS v1.6__3 is the design
authority) and SRS v1.4 FR-13.

Design rules (proposal SS3, R1-R7):
  R1  One BFM per procedure: one mapped technique instance (technique +
      source sentence + page) in one report.
  R2  Only facts observable in the procedure text or in the already
      extracted IOCs / mappings. NEVER invent a parent process, a path,
      or a flag the report does not name.
  R3  Every selectable fact maps to exactly one Sigma field on one of
      the three Sysmon log sources (process creation Event 1, network
      connection Event 3, registry modification Event 13). Context
      attributes with no Sigma field are recorded as context only and
      are never offered to the synthesiser.
  R4  Every fact carries a specificity tag: literal / parameterised /
      categorical.
  R5  Deterministic: same procedure text yields the same BFM. No
      randomness, no model calls, no time dependence except the build
      timestamp. CON-1: no LLM, no embeddings in FR-13.
  R6  JSON serialisable, stored in SQLite, reproducible from the stored
      report text plus the frozen technique dictionary.
  R7  FR-13 produces the model only. FR-14 to FR-17 read it; they never
      re-parse procedure text.

BFMs are sparse by design: a procedure naming only an image and a flag
yields two facts, not fourteen.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

SCHEMA_VERSION = "bfm-schema-0.1"

SPECIFICITY = ("literal", "parameterised", "categorical")

# Fact kinds that are literal IOC references kept in the BFM so FR-18 can
# classify / route the rule. The synthesiser ignores them when building
# behavioural detection logic (proposal SS5 notes).
IOC_FACT_KINDS = ("image.hash", "network.destination_ip")

# Catalogue (proposal SS5): kind -> (sigma_field, logsource, default specificity).
# sigma_field None means context only: recorded, never selected.
CATALOGUE = {
    "process.image": ("Image|endswith", "process_creation", "categorical"),
    "process.parent_image": ("ParentImage|endswith", "process_creation", "categorical"),
    "process.command_line": ("CommandLine", "process_creation", "parameterised"),
    "process.command_line_token": ("CommandLine|contains", "process_creation", "literal"),
    "process.obfuscation_marker": ("CommandLine|contains", "process_creation", "categorical"),
    "file.path": ("TargetFilename", "process_creation", "parameterised"),
    "file.name": ("Image|endswith", "process_creation", "categorical"),
    "registry.key": ("TargetObject", "registry_event", "parameterised"),
    "registry.value": ("TargetObject|contains", "registry_event", "literal"),
    "network.destination_ip": ("DestinationIp", "network_connection", "literal"),
    "network.destination_port": ("DestinationPort", "network_connection", "categorical"),
    "network.protocol": (None, "network_connection", "categorical"),
    "image.name": ("Image|endswith", "process_creation", "categorical"),
    "image.hash": ("Hashes|contains", "process_creation", "literal"),
}

# Known flags: a dash/slash token naming a flag is a literal fact as observed.
# Any other dash-token in a command line is still recorded (it was observed),
# but only these are treated as known flags for the obfuscation markers.
_KNOWN_FLAGS = {
    "-enc", "-encodedcommand", "-e", "-nop", "-noprofile", "-w", "-windowstyle",
    "-exec", "-executionpolicy", "-command", "-c", "-file", "/c", "/k",
    "-decode", "-hidden", "-noni", "-noninteractive", "-sta", "-mta",
    "-frombase64string", "-join", "-invoke", "-downloadstring", "-downloadfile",
}
_FLAG_TOKEN = re.compile(r"^[-/][A-Za-z][A-Za-z0-9_-]*$")
_EXECUTABLE = re.compile(r"(?i)\b[\w.-]+\.(?:exe|dll|ps1|bat|vbs|scr|msi)\b")
_BASE64_TOKEN = re.compile(r"^[A-Za-z0-9+/]{20,}={0,2}$")
_HEX_TOKEN = re.compile(r"^[0-9a-fA-F]{32,}$")
_EXECUTION_VERB = re.compile(
    r"(?i)\b(?:executed?|launched?|ran|running|invoked?|spawned?|started?|used|using|dropped?|installed?)\b")
_PARENT_PATTERNS = [
    # "parent process explorer.exe", "parent is winword.exe"
    re.compile(r"(?i)\bparent(?:\s+process)?\s+(?:is\s+|was\s+|of\s+)?([\w.-]+\.exe)\b"),
    # "spawned by explorer.exe", "launched from winword.exe"
    re.compile(r"(?i)\b(?:spawned|launched|started|executed|invoked)\s+(?:by|from)\s+([\w.-]+\.exe)\b"),
    # "explorer.exe spawned powershell.exe"
    re.compile(r"(?i)\b([\w.-]+\.exe)\s+(?:spawned|launched|started)\s+[\w.-]+\.exe\b"),
]
_PORT_MENTION = re.compile(r"(?i)\bport\s+(\d{1,5})\b")
_PORT_SUFFIX = re.compile(r"(?i)(?:\b\d{1,3}(?:\.\d{1,3}){3}|\b[\w.-]+\.[a-z]{2,63}):(\d{2,5})\b")
_REGISTRY_VALUE = re.compile(r"""(?i)\bvalue\s+(?:named\s+)?\\?["']([\w .-]+)\\?["']""")
_PROTOCOL = re.compile(r"(?i)\b(https?)\b")
_STRING_CONCAT = re.compile(r"""["'][^"']*["']\s*\+\s*["']|["']\s*\+\s*["'][^"']*["']|\+["']""")
_CHAR_CODE = re.compile(r"(?i)\[char\]|fromcharcode|char\s*\(\s*\d")
_HEX_WORD = re.compile(r"(?i)\bhex(?:adecimal)?(?:-encoded| encoded)?\b|0x[0-9a-f]{4,}")


def _sentence_sha(sentence: str) -> str:
    return hashlib.sha256(sentence.encode("utf-8")).hexdigest()


def bfm_id_for(report_sha256: str, technique_id: str, sentence: str) -> str:
    """Deterministic uuid5 ID (proposal SS7)."""
    return str(uuid.uuid5(
        uuid.NAMESPACE_OID,
        f"sigmaforge:bfm:{report_sha256}:{technique_id}:{_sentence_sha(sentence)}"))


@dataclass
class BehaviouralFact:
    kind: str
    sigma_field: str | None
    value: str | dict
    specificity: str
    confidence: float
    source_sentence: str
    source_page: int | None = None

    def __post_init__(self):
        if self.kind not in CATALOGUE:
            raise ValueError(f"Unknown BFM fact kind: {self.kind!r}")
        if self.specificity not in SPECIFICITY:
            raise ValueError(f"Unknown specificity: {self.specificity!r}")

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "sigma_field": self.sigma_field, "value": self.value,
            "specificity": self.specificity, "confidence": self.confidence,
            "source_sentence": self.source_sentence, "source_page": self.source_page,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "BehaviouralFact":
        return cls(
            kind=data["kind"], sigma_field=data["sigma_field"], value=data["value"],
            specificity=data["specificity"], confidence=data["confidence"],
            source_sentence=data["source_sentence"], source_page=data.get("source_page"),
        )


@dataclass
class BehaviouralFactModel:
    bfm_id: str
    report_id: int | None
    technique_id: str
    technique_name: str
    source_sentence: str
    source_page: int | None
    logsource: str
    facts: list[BehaviouralFact] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION
    report_sha256: str = ""
    built_at: str = ""

    def __post_init__(self):
        if not self.built_at:
            self.built_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    @property
    def fact_count(self) -> int:
        return len(self.facts)

    def facts_by_kind(self, kind: str) -> list[BehaviouralFact]:
        return [fact for fact in self.facts if fact.kind == kind]

    def selectable_fields(self) -> list[BehaviouralFact]:
        """Every fact with a real Sigma field, excluding context-only
        attributes such as network.protocol (proposal SS8)."""
        return [fact for fact in self.facts if fact.sigma_field is not None]

    def to_json(self) -> dict:
        return {
            "bfm_id": self.bfm_id, "schema_version": self.schema_version,
            "report_id": self.report_id, "report_sha256": self.report_sha256,
            "technique_id": self.technique_id, "technique_name": self.technique_name,
            "source_sentence": self.source_sentence, "source_page": self.source_page,
            "logsource": self.logsource,
            "facts": [fact.to_dict() for fact in self.facts],
            "fact_count": self.fact_count, "built_at": self.built_at,
        }

    @classmethod
    def from_json(cls, data: dict) -> "BehaviouralFactModel":
        return cls(
            bfm_id=data["bfm_id"], report_id=data.get("report_id"),
            technique_id=data["technique_id"], technique_name=data["technique_name"],
            source_sentence=data["source_sentence"], source_page=data.get("source_page"),
            logsource=data["logsource"],
            facts=[BehaviouralFact.from_dict(item) for item in data.get("facts", [])],
            schema_version=data.get("schema_version", SCHEMA_VERSION),
            report_sha256=data.get("report_sha256", ""),
            built_at=data.get("built_at", ""),
        )


def _generalise_path(value: str) -> str:
    """Parameterise an observed file path: strip the drive, mask the user
    profile segment, and replace the basename with a *.ext pattern."""
    # Trailing sentence punctuation (including curly quotes) is not part
    # of the path; the IOC extractor can carry it in the value.
    value = value.rstrip("”\"'`).,;:")
    path = value.replace("/", "\\")
    path = re.sub(r"^[A-Za-z]:", "", path)
    path = re.sub(r"(?i)\\users\\[^\\]+\\", r"\\Users\\*\\", path)
    head, _, tail = path.rpartition("\\")
    if "." in tail:
        tail = "*" + tail[tail.rindex("."):]
    elif tail:
        tail = "*"
    return (head + "\\" + tail) if head else tail


# Extensions for which a basename is an executable-class fact (file.name
# / image.name). A .txt or .doc basename is not an executed image.
_EXECUTABLE_EXTENSIONS = (".exe", ".dll", ".ps1", ".bat", ".vbs", ".scr", ".msi", ".sys")


def _tokenise_command_line(sentence: str, image: str) -> list[str] | None:
    """Structured token list for the command line starting at `image`.

    Encoded blobs are stored as the marker <base64>, long hex blobs as
    <hex>, never as the raw blob, so a BFM never carries an executable
    payload (proposal SS6). Returns None when no command line is present.
    """
    start = sentence.lower().find(image.lower())
    if start < 0:
        return None
    segment = sentence[start:]
    segment = segment.split(". ", 1)[0].split("; ", 1)[0]
    raw_tokens = [token.strip("\"'`,;:") for token in segment.split()]
    tokens: list[str] = []
    for token in raw_tokens:
        if not token:
            continue
        if _BASE64_TOKEN.match(token):
            tokens.append("<base64>")
        elif _HEX_TOKEN.match(token):
            tokens.append("<hex>")
        else:
            tokens.append(token)
        if len(tokens) >= 24:
            break
    # A command line needs the image plus at least one further token, and
    # at least one flag-like token: "updater.exe to establish persistence"
    # is a mention, not a command line.
    if len(tokens) < 2 or not any(_FLAG_TOKEN.match(token) for token in tokens[1:]):
        return None
    return tokens


def _detect_obfuscation(sentence: str, tokens: list[str] | None) -> list[str]:
    markers: list[str] = []
    lowered = sentence.lower()
    token_set = {token.lower() for token in (tokens or [])}
    if ("base64" in lowered or "frombase64string" in lowered
            or "<base64>" in token_set
            or any(_BASE64_TOKEN.match(token) for token in (tokens or []))):
        markers.append("base64")
    if ({"-enc", "-encodedcommand", "-e"} & token_set
            or "encoded command" in lowered or "encodedcommand" in lowered):
        markers.append("encoded_command")
    if _STRING_CONCAT.search(sentence) or "concatenat" in lowered:
        markers.append("string_concat")
    if _CHAR_CODE.search(sentence):
        markers.append("char_code")
    if (_HEX_WORD.search(sentence)
            or any(_HEX_TOKEN.match(token) for token in (tokens or []))
            or "<hex>" in token_set):
        markers.append("hex")
    return markers


def _build_one(report_sha256: str, report_id: int | None, mapping, iocs) -> BehaviouralFactModel:
    sentence = mapping.source_sentence
    page = mapping.page
    confidence = round(mapping.confidence, 2)
    facts: list[BehaviouralFact] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value, specificity: str | None = None, conf: float | None = None):
        sigma_field, _, default_specificity = CATALOGUE[kind]
        key_value = json.dumps(value, sort_keys=True) if isinstance(value, dict) else str(value)
        key = (kind, key_value)
        if key in seen:
            return
        seen.add(key)
        facts.append(BehaviouralFact(
            kind=kind, sigma_field=sigma_field, value=value,
            specificity=specificity or default_specificity,
            confidence=round(conf if conf is not None else confidence, 2),
            source_sentence=sentence, source_page=page))

    # IOCs evidenced by this exact procedure sentence.
    sentence_iocs = [ioc for ioc in iocs
                     if any(evidence.context == sentence for evidence in ioc.evidence)]
    by_type: dict[str, list] = {}
    for ioc in sentence_iocs:
        by_type.setdefault(ioc.type, []).append(ioc)

    executables = [ioc.value for ioc in by_type.get("executable", [])]
    # Executable names also appear inline in the sentence even when the IOC
    # extractor merged them into a filepath; scan the sentence directly.
    for name in _EXECUTABLE.findall(sentence):
        if name.lower() not in {value.lower() for value in executables}:
            executables.append(name)

    # --- process image + command line -------------------------------------
    image = None
    tokens: list[str] | None = None
    fallback: tuple[str, list[str]] | None = None
    for candidate in executables:
        candidate_tokens = _tokenise_command_line(sentence, candidate)
        if candidate_tokens is None:
            continue
        if fallback is None:
            fallback = (candidate, candidate_tokens)
        # The executed image is the one immediately followed by flags:
        # "explorer.exe spawned powershell.exe -enc ..." must pick
        # powershell.exe, not the parent that merely precedes it.
        if len(candidate_tokens) > 1 and _FLAG_TOKEN.match(candidate_tokens[1]):
            image, tokens = candidate, candidate_tokens
            break
    if image is None and fallback is not None:
        image, tokens = fallback
    if image is None and executables and _EXECUTION_VERB.search(sentence):
        image = executables[0]
    if image is not None:
        add("process.image", "\\" + image.lower())
    if tokens is not None:
        add("process.command_line", {"tokens": tokens})
        for token in tokens[1:]:
            if _FLAG_TOKEN.match(token):
                add("process.command_line_token", token)
    for marker in _detect_obfuscation(sentence, tokens):
        add("process.obfuscation_marker", marker)

    # --- parent process: only when the report names one (R2) ---------------
    for pattern in _PARENT_PATTERNS:
        match = pattern.search(sentence)
        if match:
            parent = match.group(1).lower()
            if image is None or parent != image.lower():
                add("process.parent_image", "\\" + parent)
            break

    # --- files --------------------------------------------------------------
    for ioc in by_type.get("filepath", []):
        # Use the original spelling as observed; the canonical IOC value is
        # lowercased by the extractor, but the BFM records what the report
        # named (R2).
        value = ioc.original or ioc.value
        basename = value.rsplit("\\", 1)[-1].lower().rstrip("”\"'`).,;:")
        if image is not None and basename == image.lower():
            # The executed image itself: already covered by process.image.
            continue
        add("file.path", _generalise_path(value), conf=ioc.confidence)
        if basename.endswith(_EXECUTABLE_EXTENSIONS):
            add("file.name", "\\" + basename, conf=ioc.confidence)
    for name in executables:
        if image is not None and name.lower() == image.lower():
            continue
        if any(name.lower() == ioc.value.rsplit("\\", 1)[-1].lower()
               for ioc in by_type.get("filepath", [])):
            continue
        add("image.name", "\\" + name.lower())

    # --- registry -------------------------------------------------------------
    for ioc in by_type.get("registry", []):
        # Original spelling as observed (the canonical value is lowercased).
        add("registry.key", ioc.original or ioc.value, conf=ioc.confidence)
    value_match = _REGISTRY_VALUE.search(sentence)
    if value_match:
        add("registry.value", value_match.group(1))

    # --- network --------------------------------------------------------------
    for ioc in by_type.get("ipv4", []):
        add("network.destination_ip", ioc.value, conf=ioc.confidence)
    port = None
    port_match = _PORT_MENTION.search(sentence)
    if port_match:
        port = port_match.group(1)
    else:
        suffix_match = _PORT_SUFFIX.search(sentence)
        if suffix_match:
            port = suffix_match.group(1)
    if port is not None:
        add("network.destination_port", port)
    protocol_match = _PROTOCOL.search(sentence)
    if protocol_match or by_type.get("url"):
        scheme = protocol_match.group(1).lower() if protocol_match else "https"
        add("network.protocol", scheme)

    # --- image hashes (literal IOC facts, for FR-18 routing) ------------------
    for ioc in by_type.get("sha256", []):
        add("image.hash", "SHA256=" + ioc.value, conf=ioc.confidence)
    for ioc in by_type.get("md5", []):
        add("image.hash", "MD5=" + ioc.value, conf=ioc.confidence)

    # --- logsource: the log source of the behavioural anchor. A real
    # command line (or its flags / markers / parent) anchors the rule on
    # process creation; otherwise registry facts anchor registry_event and
    # network facts anchor network_connection. A merely-named image does
    # not anchor the rule: a Run-key procedure naming updater.exe is a
    # registry rule, not a process rule. FR-14/FR-17 select only facts
    # matching this log source, since one Sigma rule has one log source.
    kinds = {fact.kind for fact in facts}
    if {"process.command_line", "process.command_line_token",
            "process.obfuscation_marker", "process.parent_image"} & kinds:
        logsource = "process_creation"
    elif any(kind.startswith("registry.") for kind in kinds):
        logsource = "registry_event"
    elif any(kind.startswith("network.") and kind != "network.protocol"
             for kind in kinds):
        logsource = "network_connection"
    else:
        logsource = "process_creation"

    return BehaviouralFactModel(
        bfm_id=bfm_id_for(report_sha256, mapping.technique_id, sentence),
        report_id=report_id, technique_id=mapping.technique_id,
        technique_name=mapping.technique_name, source_sentence=sentence,
        source_page=page, logsource=logsource, facts=facts,
        report_sha256=report_sha256,
    )


def build_bfm(report, mappings, iocs) -> list[BehaviouralFactModel]:
    """One BFM per mapped technique instance.

    `report` is the extracted report (has `.sha256`, and `.id` when it was
    already saved); `mappings` are TechniqueMapping records and `iocs` are
    IOC records, both from the same report. Mappings the mapper could not
    verify (method `explicit_id_unverified`, confidence 0.0) are skipped:
    an unverified technique ID is not a confirmed procedure to model.
    """
    report_sha256 = getattr(report, "sha256", None)
    if report_sha256 is None and isinstance(report, dict):
        report_sha256 = report.get("sha256")
    if not report_sha256:
        raise ValueError("build_bfm needs a report with a sha256")
    report_id = getattr(report, "id", None)
    if report_id is None and isinstance(report, dict):
        report_id = report.get("id")
    out: list[BehaviouralFactModel] = []
    for mapping in mappings:
        if mapping.method == "explicit_id_unverified" or mapping.confidence <= 0:
            continue
        out.append(_build_one(report_sha256, report_id, mapping, iocs))
    return out
