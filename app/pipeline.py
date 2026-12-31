"""Core pipeline shared by the HTTP service and corpus importer."""
from __future__ import annotations

from contextlib import closing
from datetime import date
from pathlib import Path

from .attack import load_threshold, map_techniques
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
                   publication_date: date | None = None, threat_actor: str | None = None,
                   on_progress=None):
    """Process one report. on_progress(stage, percent) is called at each pipeline
    stage when supplied, so a job worker can stream live progress (FR-2/FR-28)."""
    def progress(stage, percent):
        if on_progress is not None:
            on_progress(stage, percent)

    progress("extracting", 5)
    report = extract_text(pdf)
    progress("extracting", 30)
    iocs = extract_iocs(report.sentences, report.sentence_pages)
    progress("extracting indicators", 50)
    techniques = map_techniques(report.sentences, sentence_pages=report.sentence_pages,
                                threshold=load_threshold())
    progress("mapping techniques", 70)
    stale = expired(publication_date, date.today())
    rules = [] if stale else synthesise_ioc_rules(iocs, threshold=IOC_THRESHOLD, techniques=techniques)
    progress("synthesising rules", 85)
    with closing(connect(db_path)) as conn:
        report_id = save_report(conn, filename, report, iocs, techniques, rules, source_url=source_url,
                                publication_date=publication_date.isoformat() if publication_date else None,
                                threat_actor=threat_actor)
    progress("done", 100)
    return {"report_id": report_id, "sha256": report.sha256, "pages": report.page_count,
            "ioc_count": len(iocs), "technique_count": len(techniques), "rule_count": len(rules),
            "expired": stale}

