"""IOC-based Sigma synthesis — a 30% placeholder, NOT Module 4.

Module 4 (Behavioural Fact Model + field-selection / generalisation
algorithm, BO-4) is intentionally out of this milestone. What this file
does is the smallest honest end-to-end step: turn a high-confidence IOC
into a syntactically valid Sigma rule for Sysmon Event 1 / 3 / 13, so
the pipeline can be exercised and reviewed. Behavioural rules must come
from Module 4 later; do not present these IOC rules as behavioural
detection.
"""
from __future__ import annotations

import uuid
from pathlib import PureWindowsPath

import yaml

from .attack import TechniqueMapping
from .ioc import IOC

_LOG_SOURCE = {
    "ipv4": ("network_connection", "Image|endswith", "DestinationIp"),
    "domain": ("network_connection", "Image|endswith", "DestinationHostname"),
    "url": ("network_connection", "Image|endswith", "DestinationHostname"),
    "sha256": ("process_creation", "Image|endswith", "Hashes|contains"),
    "md5": ("process_creation", "Image|endswith", "Hashes|contains"),
    "registry": ("registry_event", "Image|endswith", "TargetObject"),
    "filepath": ("process_creation", "Image|endswith", "Image"),
    "executable": ("process_creation", "Image|endswith", "Image"),
}

def ioc_to_sigma(ioc: IOC, technique_ids: list[str] | None = None) -> dict:
    category, _field_hint, selection_field = _LOG_SOURCE.get(
        ioc.type, ("process_creation", "", "Image|endswith"))
    # Stable across restarts: UUID5 over type+value, not Python's hash(),
    # which is randomised per process and would break Detection-as-Code
    # reproducibility (Module 7).
    rule_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"sigmaforge:{ioc.type}:{ioc.value}"))
    rule = {
        "title": f"SigmaForge IOC — {ioc.type}: {ioc.value[:60]}",
        "id": rule_id,
        "status": "experimental",
        "description": f"IOC-based rule synthesised from CTI (confidence {ioc.confidence}). "
                       "IOC rules are a correctness smoke test, not a behavioural detection claim.",
        "author": "SigmaForge",
        "logsource": {"category": category, "product": "windows"},
        "detection": {
            "selection": {selection_field: ioc.value},
            "condition": "selection",
        },
        "level": "medium",
        "tags": [f"attack.{t}" for t in (technique_ids or [])],
        "falsepositives": ["Unknown"],
    }
    # YAML round-trip validates serialisability; sigma-cli validation
    # (M5-FE-1) is a later milestone.
    yaml.safe_load(yaml.safe_dump(rule))
    return rule

def _dedupe_cross_type(iocs: list[IOC]) -> list[IOC]:
    """Drop an executable IOC already covered by a filepath IOC.

    E.g. filepath ``C:\\Users\\Public\\payload.exe`` and executable
    ``payload.exe`` previously produced two rules for one artefact.
    The filepath rule is kept; the bare-name rule is dropped.
    """
    file_basenames = {
        PureWindowsPath(i.value).name.lower()
        for i in iocs if i.type == "filepath"
    }
    return [
        i for i in iocs
        if not (i.type == "executable" and i.value.lower() in file_basenames)
    ]

def synthesise_ioc_rules(iocs: list[IOC], threshold: float = 0.5,
                         techniques: list[TechniqueMapping] | None = None) -> list[dict]:
    # Technique tags only where provenance exists: a technique mapped
    # from the same sentence as the IOC. Rules with no same-sentence
    # technique keep empty tags rather than being tagged with every
    # technique in the report.
    by_sentence: dict[str, list[str]] = {}
    for tech in techniques or []:
        # IOC.context is truncated to 300 chars, so key on the same slice.
        by_sentence.setdefault(tech.source_sentence[:300], []).append(tech.technique_id)
    rules = []
    for ioc in _dedupe_cross_type(iocs):
        if ioc.confidence < threshold:
            continue
        tags = by_sentence.get(ioc.context, [])
        rules.append(ioc_to_sigma(ioc, technique_ids=tags))
    return rules
