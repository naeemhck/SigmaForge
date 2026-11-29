"""Core pipeline shared by the HTTP service and corpus importer."""
from __future__ import annotations

from contextlib import closing
from datetime import date
from pathlib import Path

from .attack import map_techniques
from .db import connect, save_report
from .ingestion import extract_text
from .ioc import extract_iocs
from .synthesis import synthesise_ioc_rules

IOC_THRESHOLD = .5


def expired(publication_date: date | None, today: date) -> bool:
    if publication_date is None:
        return False
    try:
        anniversary = publication_date.replace(year=publication_date.year + 1)
    except ValueError:
        anniversary = publication_date.replace(year=publication_date.year + 1, day=28)
    return today > anniversary


def process_report(db_path: Path, filename: str, pdf: bytes, *, source_url: str | None = None,
                   publication_date: date | None = None, threat_actor: str | None = None):
    report = extract_text(pdf)
    iocs = extract_iocs(report.sentences, report.sentence_pages)
    techniques = map_techniques(report.sentences, sentence_pages=report.sentence_pages)
    stale = expired(publication_date, date.today())
    rules = [] if stale else synthesise_ioc_rules(iocs, threshold=IOC_THRESHOLD, techniques=techniques)
    with closing(connect(db_path)) as conn:
        report_id = save_report(conn, filename, report, iocs, techniques, rules, source_url=source_url,
                                publication_date=publication_date.isoformat() if publication_date else None,
                                threat_actor=threat_actor)
    return {"report_id": report_id, "sha256": report.sha256, "pages": report.page_count,
            "ioc_count": len(iocs), "technique_count": len(techniques), "rule_count": len(rules),
            "expired": stale}

