"""Module 3 — TTP Extraction and ATT&CK Mapping (FR-8 to FR-12, BO-3).

30% milestone: a frozen keyword-to-technique dictionary plus explicit
technique-ID extraction (FR-10 in the SRS numbering used here: explicit
IDs at maximum confidence). The dictionary is built only from ATT&CK
technique names/descriptions/procedure examples, as the Scope requires.

Semantic similarity (sentence-transformers, all-MiniLM-L6-v2) is behind
the ``semantic_similarity`` hook: when that library + model are present
it is used and its score is combined with the dictionary score;
otherwise mapping falls back to the dictionary alone and the method is
recorded honestly as ``dictionary`` — never silently claimed as semantic.
The full Red Canary 2025 thirty-technique list must be frozen before
the evaluation threshold sweep (M3-FE-4); the technique table below is
the initial, documented subset to be completed during annotation, not
a claim to be the final frozen list.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

@dataclass
class TechniqueMapping:
    technique_id: str
    technique_name: str
    confidence: float
    method: str
    source_sentence: str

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
_EXPLICIT_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

def semantic_similarity(sentence: str, technique_name: str) -> float | None:
    """Return a semantic score, or None if sentence-transformers is absent.

    Kept intentionally separate so the caller can record the method used.
    """
    try:
        from sentence_transformers import SentenceTransformer, util  # type: ignore
    except ImportError:
        return None
    # Model is loaded lazily and cached on the function object.
    model = getattr(semantic_similarity, "_model", None)
    if model is None:
        model = SentenceTransformer("all-MiniLM-L6-v2")
        semantic_similarity._model = model
    emb = model.encode([sentence, technique_name], convert_to_tensor=True)
    return float(util.cos_sim(emb[0], emb[1]).item())

def map_techniques(sentences: list[str], threshold: float = 0.5) -> list[TechniqueMapping]:
    out: list[TechniqueMapping] = []
    seen: set[tuple[str, str]] = set()
    for sentence in sentences:
        low = sentence.lower()
        for match in _EXPLICIT_ID.finditer(sentence):
            tid = match.group(0)
            name = TECHNIQUES.get(tid, (tid, ()))[0]
            key = (tid, sentence[:80])
            if key not in seen:
                seen.add(key)
                out.append(TechniqueMapping(tid, name, 1.0, "explicit_id", sentence.strip()))
        for tid, (name, keywords) in TECHNIQUES.items():
            hits = sum(1 for kw in keywords if kw in low)
            if not hits:
                continue
            confidence = round(min(0.95, 0.55 + 0.15 * (hits - 1)), 2)
            sem = semantic_similarity(sentence, name) if hits >= 2 else None
            method = "dictionary+semantic" if sem is not None else "dictionary"
            if sem is not None:
                confidence = round(max(confidence, sem), 2)
            if confidence < threshold:
                continue
            key = (tid, sentence[:80])
            if key not in seen:
                seen.add(key)
                out.append(TechniqueMapping(tid, name, confidence, method, sentence.strip()))
    return sorted(out, key=lambda m: (-m.confidence, m.technique_id))
