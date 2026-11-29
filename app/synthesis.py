"""Draft Sigma selectors for IOCs that have a supported Windows event field."""
from __future__ import annotations

import uuid
from pathlib import PureWindowsPath

from .attack import TechniqueMapping
from .ioc import IOC

_LOG_SOURCE = {
    "ipv4": ("network_connection", "DestinationIp"),
    "domain": ("dns_query", "QueryName"),
    "sha256": ("process_creation", "Hashes|contains"),
    "md5": ("process_creation", "Hashes|contains"),
    "registry": ("registry_event", "TargetObject"),
    "filepath": ("process_creation", "Image"),
    "executable": ("process_creation", "Image|endswith"),
}


def ioc_to_sigma(ioc: IOC, technique_ids: list[str] | None = None) -> dict:
    category, field = _LOG_SOURCE[ioc.type]
    value = ioc.value.replace("*", r"\*").replace("?", r"\?")
    if ioc.type == "executable":
        value = "\\" + value
    if ioc.type in {"md5", "sha256"}:
        value = ioc.type.upper() + "=" + value
    return {
        "title": f"SigmaForge IOC - {ioc.type}: {ioc.value[:60]}",
        "id": str(uuid.uuid5(uuid.NAMESPACE_OID, f"sigmaforge:{ioc.type}:{ioc.value}")),
        "status": "experimental",
        "description": f"Draft selector for an extracted {ioc.type} indicator (confidence {ioc.confidence}).",
        "author": "SigmaForge",
        "logsource": {"category": category, "product": "windows"},
        "detection": {"selection": {field: value}, "condition": "selection"},
        "level": "medium",
        "tags": sorted({f"attack.{identifier.lower()}" for identifier in technique_ids or []}),
        "falsepositives": ["Unknown"],
    }


def synthesise_ioc_rules(iocs: list[IOC], threshold: float = 0.5,
                         techniques: list[TechniqueMapping] | None = None) -> list[dict]:
    eligible = [item for item in iocs if item.confidence >= threshold and item.type in _LOG_SOURCE]
    basenames = {PureWindowsPath(item.value).name.casefold() for item in eligible if item.type == "filepath"}
    by_sentence: dict[tuple[str, int | None], set[str]] = {}
    for mapping in techniques or []:
        if mapping.method != "explicit_id_unverified":
            by_sentence.setdefault((mapping.source_sentence, mapping.page), set()).add(mapping.technique_id)
    rules = []
    for item in eligible:
        if item.type == "executable" and item.value.casefold() in basenames:
            continue
        sources = {(entry.context, entry.page) for entry in item.evidence} or {(item.context, None)}
        tags = sorted({tag for source in sources for tag in by_sentence.get(source, set())})
        rules.append(ioc_to_sigma(item, technique_ids=tags))
    return rules

