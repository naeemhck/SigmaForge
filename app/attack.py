"""ATT&CK candidates from explicit IDs and the frozen thirty-technique dictionary.

The dictionary is app/techniques.json (FR-9): the thirty most-prevalent
ATT&CK techniques, frozen before any evaluation report is processed, built
only from ATT&CK names/descriptions/procedures (see
tools/build_techniques.py for the sourcing method). The inline development
dictionary it replaces is gone; technique names and keywords come from the
frozen file, so editing a keyword means regenerating the file, not patching
code here.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .catalog import load_catalog

@dataclass
class TechniqueMapping:
    technique_id: str
    technique_name: str
    confidence: float
    method: str
    source_sentence: str
    page: int | None = None


@lru_cache(maxsize=1)
def load_techniques(path: Path | None = None) -> dict[str, tuple[str, tuple[str, ...]]]:
    """Load the frozen FR-9 dictionary: technique_id -> (name, keywords)."""
    candidate = path or Path(__file__).resolve().parent / "techniques.json"
    try:
        payload = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Frozen technique dictionary missing or invalid: {candidate}") from exc
    techniques = {}
    for entry in payload["techniques"]:
        keywords = tuple(entry["keywords"])
        if not entry["technique_id"] or not entry["name"] or not keywords:
            raise ValueError(f"Frozen technique dictionary has an incomplete entry: {entry}")
        techniques[entry["technique_id"]] = (entry["name"], keywords)
    if len(techniques) != 30:
        raise ValueError(f"Frozen technique dictionary must hold exactly 30 techniques, found {len(techniques)}")
    return techniques


# technique_id -> (name, keywords); loaded from the frozen file at import.
TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = load_techniques()


def _parent_id(technique_id: str) -> str:
    """Parent technique of a sub-technique ID (T1059.001 -> T1059)."""
    return technique_id.split(".")[0].upper()
_EXPLICIT_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b(?!\.\d)", re.I)


def load_threshold(path: Path | None = None) -> float:
    """Frozen sweep threshold (FR-10): read app/threshold.json when a sweep has
    written one, else 0.5 — the pre-sweep default, so behaviour and tests are
    unchanged until a sweep actually runs."""
    import json

    candidate = path or Path(__file__).resolve().parent / "threshold.json"
    try:
        value = float(json.loads(candidate.read_text(encoding="utf-8"))["threshold"])
    except (OSError, ValueError, KeyError, TypeError):
        return 0.5
    return value if 0.0 <= value <= 1.0 else 0.5


@lru_cache(maxsize=1)
def _dictionary_patterns():
    return {
        tid: [re.compile(r"(?<!\w)" + re.escape(kw.strip()) + ("" if kw in {"obfuscat", "deobfuscat", "run\\"} else r"(?!\w)"), re.I)
              for kw in keywords]
        for tid, (_, keywords) in TECHNIQUES.items()
    }


@lru_cache(maxsize=1)
def _semantic_model(path: str):
    from sentence_transformers import SentenceTransformer

    return SentenceTransformer(path, local_files_only=True)

def semantic_similarity(sentence: str, technique_name: str) -> float | None:
    """Return a semantic score, or None if sentence-transformers is absent.

    Kept intentionally separate so the caller can record the method used.
    """
    path = os.getenv("SIGMAFORGE_MODEL_PATH")
    if not path:
        return None
    try:
        from sentence_transformers import util
    except ImportError:
        return None
    model = _semantic_model(path)
    emb = model.encode([sentence, technique_name], convert_to_tensor=True)
    return float(util.cos_sim(emb[0], emb[1]).item())

def map_techniques(sentences: list[str], threshold: float = 0.5, *,
                   sentence_pages: list[int] | None = None) -> list[TechniqueMapping]:
    out: list[TechniqueMapping] = []
    seen = set()
    pages = sentence_pages if sentence_pages is not None else [None] * len(sentences)
    patterns = _dictionary_patterns()
    catalog_path = os.getenv("SIGMAFORGE_ATTACK_STIX")
    catalog = load_catalog(Path(catalog_path).resolve()) if catalog_path else None
    for sentence, page in zip(sentences, pages, strict=True):
        for match in _EXPLICIT_ID.finditer(sentence):
            tid = match.group(0).upper()
            # An explicitly cited sub-technique counts as known when its parent
            # is one of the frozen thirty (FR-11); the STIX catalog, when
            # configured, stays authoritative and is checked exactly.
            if catalog is not None:
                known = tid in catalog
            else:
                known = tid in TECHNIQUES or _parent_id(tid) in TECHNIQUES
            if known and catalog is not None:
                name = catalog[tid].name
            elif tid in TECHNIQUES:
                name = TECHNIQUES[tid][0]
            elif _parent_id(tid) in TECHNIQUES:
                name = TECHNIQUES[_parent_id(tid)][0]
            else:
                name = tid
            key = (tid, sentence, page)
            if key not in seen:
                seen.add(key)
                method = "explicit_id" if known else "explicit_id_unverified"
                out.append(TechniqueMapping(tid, name, 1.0 if known else 0.0, method, sentence.strip(), page))
        for tid, (name, _) in TECHNIQUES.items():
            if catalog is not None:
                if tid not in catalog:
                    continue
                name = catalog[tid].name
            hits = sum(1 for pattern in patterns[tid] if pattern.search(sentence))
            if not hits:
                continue
            confidence = round(min(0.95, 0.55 + 0.15 * (hits - 1)), 2)
            sem = semantic_similarity(sentence, name) if hits >= 2 else None
            method = "dictionary+semantic" if sem is not None else "dictionary"
            if sem is not None:
                confidence = round(max(confidence, sem), 2)
            if confidence < threshold:
                continue
            key = (tid, sentence, page)
            if key not in seen:
                seen.add(key)
                out.append(TechniqueMapping(tid, name, confidence, method, sentence.strip(), page))
    return sorted(out, key=lambda m: (-m.confidence, m.technique_id))
