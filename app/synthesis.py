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

import yaml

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

def ioc_to_sigma(ioc: IOC, technique_id: str | None = None) -> dict:
    category, _field_hint, selection_field = _LOG_SOURCE.get(
        ioc.type, ("process_creation", "", "Image|endswith"))
    rule = {
        "title": f"SigmaForge IOC — {ioc.type}: {ioc.value[:60]}",
        "id": f"sigmaforge-ioc-{abs(hash((ioc.type, ioc.value))) % 10**12:012d}",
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
        "tags": [f"attack.{t}" for t in [technique_id] if t],
        "falsepositives": ["Unknown"],
    }
    # YAML round-trip validates serialisability; sigma-cli validation
    # (M5-FE-1) is a later milestone.
    yaml.safe_load(yaml.safe_dump(rule))
    return rule

def synthesise_ioc_rules(iocs: list[IOC], threshold: float = 0.5,
                         technique_id: str | None = None) -> list[dict]:
    return [ioc_to_sigma(i) for i in iocs if i.confidence >= threshold]
