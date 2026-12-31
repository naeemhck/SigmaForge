"""Run locally with python -m uvicorn app.main:app."""
from __future__ import annotations

import json
import os
import time
from contextlib import closing
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .db import (DECISIONS, HeldOutVariantError, add_decision, connect, create_job,
                 create_variant, get_variant, list_decisions, list_jobs, list_reports,
                 list_variant_access, list_variants, lock_variant, read_report,
                 update_variant)
from .jobs import job_or_none, start_job
from .pipeline import IOC_THRESHOLD
from .uploads import read_upload

_ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("SIGMAFORGE_DB", str(_ROOT.parent / "data" / "sigmaforge.db")))
app = FastAPI(title="SigmaForge", version="0.3.0")
app.mount("/assets", StaticFiles(directory=_ROOT / "static"), name="assets")


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(_ROOT / "static" / "index.html", headers={
        "Content-Security-Policy": "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        "X-Content-Type-Options": "nosniff",
    })


@app.get("/health")
def health():
    return {"status": "ok", "version": app.version, "ioc_threshold": IOC_THRESHOLD}


@app.get("/reports")
def reports():
    with closing(connect(DB_PATH)) as conn:
        return list_reports(conn)


@app.post("/reports/upload", status_code=202, openapi_extra={"requestBody": {"required": True, "content": {
    "multipart/form-data": {"schema": {"type": "object", "required": ["file"], "properties": {
        "file": {"type": "string", "format": "binary"}, "source_url": {"type": "string"},
        "publication_date": {"type": "string", "format": "date"}, "threat_actor": {"type": "string"},
    }}}, "application/pdf": {"schema": {"type": "string", "format": "binary"}},
}}})
async def upload_report(request: Request):
    """Accept a report PDF and queue it for extraction (FR-2). Returns 202 with the
    job id at once; the dashboard polls GET /jobs/{id} or streams its SSE feed
    (FR-28) for live progress instead of waiting on the upload call."""
    name, contents, metadata = await read_upload(request)
    if not contents.startswith(b"%PDF-"):
        # Reject files that are not PDFs at all at once; deeper validation
        # (encryption, page count, readability) still fails the job async.
        raise HTTPException(400, "The file does not have a valid PDF header.")
    source_url = metadata.get("source_url") or None
    publication_date = None
    if metadata.get("publication_date"):
        try:
            publication_date = date.fromisoformat(metadata["publication_date"])
        except ValueError as exc:
            raise HTTPException(422, "Publication date must use YYYY-MM-DD.") from exc
    if source_url:
        try:
            source = urlsplit(source_url)
            if source.scheme not in ("http", "https") or not source.hostname or source.username or source.password:
                raise ValueError
        except ValueError as exc:
            raise HTTPException(422, "Source URL must be an HTTP or HTTPS URL without credentials.") from exc
    if publication_date and publication_date > date.today():
        raise HTTPException(422, "Publication date cannot be in the future.")
    with closing(connect(DB_PATH)) as conn:
        job_id = create_job(conn, name)
    start_job(DB_PATH, job_id, name, contents, source_url=source_url,
              publication_date=publication_date, threat_actor=metadata.get("threat_actor") or None)
    return {"job_id": job_id, "status": "queued", "filename": name}


@app.get("/jobs")
def jobs():
    """List recent upload jobs, newest first (FR-2)."""
    with closing(connect(DB_PATH)) as conn:
        return list_jobs(conn)


@app.get("/jobs/{job_id}")
def get_job_status(job_id: int):
    """One upload job: status, progress, stage, error and report id (FR-2)."""
    job = job_or_none(DB_PATH, job_id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    return job


@app.get("/jobs/{job_id}/events")
def job_events(job_id: int):
    """Stream a job's progress as server-sent events (FR-28). One data event per
    progress change, then the stream ends when the job is done or failed (or
    after 120 seconds with a timeout event, so no connection hangs forever)."""
    if job_or_none(DB_PATH, job_id) is None:
        raise HTTPException(404, "Job not found.")

    def events():
        seen = None
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            job = job_or_none(DB_PATH, job_id)
            if job is None:
                break
            snapshot = (job["status"], job["progress"], job["stage"], job["error"],
                        job["report_id"])
            if snapshot != seen:
                seen = snapshot
                yield f"data: {json.dumps(job)}\n\n"
            if job["status"] in ("done", "failed"):
                return
            time.sleep(0.25)
        yield "event: timeout\ndata: {\"error\": \"job did not finish within 120 seconds\"}\n\n"

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache"})


@app.get("/reports/{report_id}")
def get_report(report_id: int):
    with closing(connect(DB_PATH)) as conn:
        report = read_report(conn, report_id)
    if report is None:
        raise HTTPException(404, "Report not found.")
    return report


class DecisionIn(BaseModel):
    decision: str
    rule_id: str | None = None
    rule_title: str | None = None
    comment: str = ""
    analyst: str = "analyst"


@app.post("/reports/{report_id}/decisions", status_code=201)
def add_report_decision(report_id: int, body: DecisionIn):
    """Record one analyst review decision for audit (FR-34). Approve, Reject and
    Needs Tuning take effect as recorded decisions. Re-Test and Rollback are
    recorded too, but their execution is FR-45 / FR-41 (both deferred), so the
    response says plainly that execution is not available yet."""
    if body.decision not in DECISIONS:
        raise HTTPException(422, f"Decision must be one of: {', '.join(DECISIONS)}.")
    with closing(connect(DB_PATH)) as conn:
        if read_report(conn, report_id) is None:
            raise HTTPException(404, "Report not found.")
        decision_id = add_decision(conn, report_id, body.decision, rule_id=body.rule_id,
                                   rule_title=body.rule_title, comment=body.comment,
                                   analyst=body.analyst)
        decision = dict(conn.execute(
            "SELECT * FROM analyst_decisions WHERE id=?", (decision_id,)).fetchone())
    if body.decision in ("retest", "rollback"):
        decision["execution"] = "not_available"
        decision["execution_note"] = ("Recorded for audit. Re-Test/Rollback execution is not "
                                      "available yet (FR-45/FR-41, deferred).")
    else:
        decision["execution"] = "recorded"
    return decision


@app.get("/reports/{report_id}/decisions")
def get_report_decisions(report_id: int):
    """Decision history for one report, oldest first (FR-34)."""
    with closing(connect(DB_PATH)) as conn:
        if read_report(conn, report_id) is None:
            raise HTTPException(404, "Report not found.")
        return list_decisions(conn, report_id)


class VariantIn(BaseModel):
    name: str
    kind: str
    technique_id: str | None = None
    content: str = ""
    author: str = "analyst"


@app.post("/procedure-variants", status_code=201)
def create_procedure_variant(body: VariantIn):
    """Author a procedure variant (FR-23). Kind is 'tuning' (the Rule Tuning
    Agent may use it) or 'held_out' (locked, withheld from all generation and
    tuning, used once for the final generalisation measurement). No content is
    seeded: variants are authored by a human, so only what is supplied is stored."""
    if body.kind not in ("tuning", "held_out"):
        raise HTTPException(422, "Variant kind must be 'tuning' or 'held_out'.")
    with closing(connect(DB_PATH)) as conn:
        variant_id = create_variant(conn, body.name, body.kind, technique_id=body.technique_id,
                                    content=body.content, author=body.author)
        return next(v for v in list_variants(conn) if v["id"] == variant_id)


@app.get("/procedure-variants")
def procedure_variants():
    """Variant metadata only; content is never listed (FR-23)."""
    with closing(connect(DB_PATH)) as conn:
        return list_variants(conn)


@app.get("/procedure-variants/{variant_id}")
def read_procedure_variant(variant_id: int, purpose: str = ""):
    """Read one variant's content behind the FR-23 guard: a held-out variant is
    returned only for purpose=final_measurement, and only once (FR-45)."""
    with closing(connect(DB_PATH)) as conn:
        try:
            variant = get_variant(conn, variant_id, purpose=purpose or "unspecified")
        except HeldOutVariantError as exc:
            raise HTTPException(403, str(exc)) from exc
    if variant is None:
        raise HTTPException(404, "Variant not found.")
    return variant


@app.put("/procedure-variants/{variant_id}")
def update_procedure_variant(variant_id: int, body: dict):
    """Edit a variant's content; refused once it is locked (FR-23)."""
    with closing(connect(DB_PATH)) as conn:
        try:
            update_variant(conn, variant_id, body.get("content", ""))
        except KeyError as exc:
            raise HTTPException(404, "Variant not found.") from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
    return {"id": variant_id, "status": "updated"}


@app.post("/procedure-variants/{variant_id}/lock")
def lock_procedure_variant(variant_id: int):
    """Lock a variant: its content can no longer be edited (FR-23)."""
    with closing(connect(DB_PATH)) as conn:
        if not any(v["id"] == variant_id for v in list_variants(conn)):
            raise HTTPException(404, "Variant not found.")
        lock_variant(conn, variant_id)
    return {"id": variant_id, "status": "locked"}


@app.get("/procedure-variants/{variant_id}/access-log")
def procedure_variant_access_log(variant_id: int):
    """Access audit for one variant: every held-out access attempt (FR-23)."""
    with closing(connect(DB_PATH)) as conn:
        if not any(v["id"] == variant_id for v in list_variants(conn)):
            raise HTTPException(404, "Variant not found.")
        return list_variant_access(conn, variant_id)

