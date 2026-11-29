"""ATT&CK candidates from explicit IDs and a small development dictionary."""
from __future__ import annotations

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

# technique_id -> (name, keywords)
TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1059.001": ("PowerShell", ("powershell", "invoke-expression", "iex",
                                 "downloadstring", "encodedcommand", "-enc")),
    "T1059.003": ("Windows Command Shell", ("cmd.exe", "cmd /c", "command shell")),
    "T1059": ("Command and Scripting Interpreter", ("script", "interpreter")),
    "T1547.001": ("Registry Run Keys / Startup Folder",
                  ("run key", "run\\", "currentversion\\run", "startup folder",
                   "autorun", "persistence")),
    "T1071.001": ("Web Protocols", ("http", "https", "c2 server", "beacon")),
    "T1005": ("Data from Local System", ("collect", "exfiltrate", "steal")),
    "T1027": ("Obfuscated Files or Information",
              ("obfuscat", "base64", "encoded", "xor")),
    "T1055": ("Process Injection", ("process injection", "inject", "hollowing")),
    "T1036": ("Masquerading", ("masquerad", "renamed", "spoof")),
    "T1083": ("File and Directory Discovery", ("directory discovery", "dir ", "enumerate files")),
    "T1016": ("System Network Configuration Discovery", ("ipconfig", "network discovery")),
    "T1049": ("System Network Connections Discovery", ("netstat", "network connections")),
    "T1105": ("Ingress Tool Transfer", ("download", "curl", "certutil", "bitsadmin")),
    "T1140": ("Deobfuscate/Decode Files or Information", ("decode", "deobfuscat")),
    "T1204.002": ("Malicious File", ("malicious file", "user execution", "opened the attachment")),
    "T1566.001": ("Spearphishing Attachment", ("phishing", "spearphishing", "attachment")),
}
_EXPLICIT_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b(?!\.\d)", re.I)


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
            known = tid in catalog if catalog is not None else tid in TECHNIQUES
            name = catalog[tid].name if known and catalog is not None else TECHNIQUES.get(tid, (tid, ()))[0]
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
