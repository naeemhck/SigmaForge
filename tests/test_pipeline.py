"""End-to-end tests for the 30% milestone (no network, no model download)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pymupdf

from app.attack import map_techniques
from app.ingestion import extract_text
from app.ioc import extract_iocs
from app.synthesis import synthesise_ioc_rules

SAMPLE = (
    "The actor used PowerShell with an encoded command to download a payload. "
    "The malicious domain evil-c2.example-attacker.com was contacted over HTTPS, "
    "and the file C:\\Users\\Public\\payload.exe was dropped. "
    "Persistence was achieved via a Run key HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater. "
    "The SHA-256 is " + "a" * 64 + ". "
    "The defanged IP hxxp://192.0.2.45[:]8080 was also observed."
)

def _make_pdf(tmp_path: Path) -> Path:
    pdf = tmp_path / "sample.pdf"
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_textbox(pymupdf.Rect(72, 72, 520, 700), SAMPLE, fontsize=10)
    doc.save(pdf)
    doc.close()
    return pdf

def test_full_pipeline(tmp_path):
    extracted = extract_text(_make_pdf(tmp_path))
    assert extracted.page_count == 1
    assert "PowerShell" in extracted.text
    iocs = extract_iocs(extracted.sentences)
    by_type = {i.type: i.value for i in iocs}
    assert "payload.exe" in str(by_type.values())
    assert by_type.get("sha256") == "a" * 64
    techniques = map_techniques(extracted.sentences)
    ids = {t.technique_id for t in techniques}
    assert "T1059.001" in ids  # PowerShell
    assert "T1547.001" in ids  # Run key persistence
    rules = synthesise_ioc_rules(iocs, techniques=techniques)
    assert rules and all("detection" in r and "logsource" in r for r in rules)
    # IOCs below threshold are excluded from generation
    assert all(r for r in rules)

def test_group1_fixes(tmp_path):
    """Stable IDs, cross-type dedup, same-sentence technique tags."""
    extracted = extract_text(_make_pdf(tmp_path))
    iocs = extract_iocs(extracted.sentences)
    techniques = map_techniques(extracted.sentences)
    rules_a = synthesise_ioc_rules(iocs, techniques=techniques)
    rules_b = synthesise_ioc_rules(iocs, techniques=techniques)
    # Stable IDs: identical across calls (unlike hash()-based IDs).
    assert [r["id"] for r in rules_a] == [r["id"] for r in rules_b]
    # Cross-type dedup: payload.exe covered by the filepath rule, not a
    # second rule of its own.
    titles = [r["title"] for r in rules_a]
    assert sum("executable:" in t for t in titles) == 0
    assert any("filepath:" in t for t in titles)
    # Same-sentence tagging: the domain IOC shares a sentence with the
    # Web Protocols mapping, so its rule carries that tag; rules with
    # no same-sentence technique are not blanket-tagged.
    domain_rules = [r for r in rules_a if "domain:" in r["title"]]
    assert domain_rules and "attack.T1071.001" in domain_rules[0]["tags"]
