"""Load active Enterprise ATT&CK techniques from an analyst-supplied STIX bundle."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

_TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")


@dataclass(frozen=True)
class CatalogTechnique:
    name: str
    description: str
    aliases: tuple[str, ...]


@lru_cache(maxsize=2)
def load_catalog(path: Path) -> dict[str, CatalogTechnique]:
    with path.open(encoding="utf-8-sig") as stream:
        bundle = json.load(stream)
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("ATT&CK catalog must be a STIX bundle.")
    techniques = {}
    for item in bundle["objects"]:
        if not isinstance(item, dict) or item.get("type") != "attack-pattern" or item.get("revoked") or item.get("x_mitre_deprecated"):
            continue
        for ref in item.get("external_references", []):
            external_id = ref.get("external_id", "")
            if ref.get("source_name") == "mitre-attack" and _TECHNIQUE.fullmatch(external_id):
                techniques[external_id] = CatalogTechnique(item["name"], item.get("description", ""),
                                                           tuple(item.get("x_mitre_aliases", item.get("aliases", []))))
                break
    if not techniques:
        raise ValueError("The STIX bundle contains no active MITRE ATT&CK technique records.")
    return techniques
