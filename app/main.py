"""Run locally with python -m uvicorn app.main:app."""
from __future__ import annotations

import os
from contextlib import closing
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from .db import connect, list_reports, read_report
from .ingestion import InvalidReport
from .pipeline import IOC_THRESHOLD, process_report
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


@app.post("/reports/upload", openapi_extra={"requestBody": {"required": True, "content": {
    "multipart/form-data": {"schema": {"type": "object", "required": ["file"], "properties": {
        "file": {"type": "string", "format": "binary"}, "source_url": {"type": "string"},
        "publication_date": {"type": "string", "format": "date"}, "threat_actor": {"type": "string"},
    }}}, "application/pdf": {"schema": {"type": "string", "format": "binary"}},
}}})
async def upload_report(request: Request):
    name, contents, metadata = await read_upload(request)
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
    try:
        return await run_in_threadpool(process_report, DB_PATH, name, contents, source_url=source_url,
                                      publication_date=publication_date, threat_actor=metadata.get("threat_actor") or None)
    except InvalidReport as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get("/reports/{report_id}")
def get_report(report_id: int):
    with closing(connect(DB_PATH)) as conn:
        report = read_report(conn, report_id)
    if report is None:
        raise HTTPException(404, "Report not found.")
    return report

