"""Background upload jobs (FR-2): run the pipeline in a worker thread and record
progress on the jobs table so the dashboard can poll or stream it (FR-28)."""
from __future__ import annotations

import threading
from contextlib import closing
from datetime import date
from pathlib import Path

from .db import connect, get_job, update_job
from .ingestion import InvalidReport
from .pipeline import process_report


def run_job(db_path: Path, job_id: int, filename: str, pdf: bytes, *, source_url=None,
            publication_date: date | None = None, threat_actor=None) -> None:
    """Process one queued upload. Runs in its own thread with its own connections."""
    def progress(stage, percent):
        with closing(connect(db_path)) as conn:
            update_job(conn, job_id, status="processing", progress=percent, stage=stage)

    with closing(connect(db_path)) as conn:
        update_job(conn, job_id, status="processing", progress=5, stage="extracting")
    try:
        result = process_report(db_path, filename, pdf, source_url=source_url,
                                publication_date=publication_date, threat_actor=threat_actor,
                                on_progress=progress)
    except InvalidReport as exc:
        with closing(connect(db_path)) as conn:
            update_job(conn, job_id, status="failed", progress=100, stage="failed",
                       error=str(exc))
        return
    except Exception as exc:  # keep the job row honest instead of dying silently
        with closing(connect(db_path)) as conn:
            update_job(conn, job_id, status="failed", progress=100, stage="failed",
                       error=f"{type(exc).__name__}: {exc}")
        return
    with closing(connect(db_path)) as conn:
        update_job(conn, job_id, status="done", progress=100, stage="done",
                   report_id=result["report_id"])


def start_job(db_path: Path, job_id: int, filename: str, pdf: bytes, **kwargs) -> threading.Thread:
    """Start run_job in a daemon thread and return the thread (for tests)."""
    thread = threading.Thread(target=run_job, args=(db_path, job_id, filename, pdf),
                            kwargs=kwargs, daemon=True, name=f"sigmaforge-job-{job_id}")
    thread.start()
    return thread


def job_or_none(db_path: Path, job_id: int):
    with closing(connect(db_path)) as conn:
        return get_job(conn, job_id)
