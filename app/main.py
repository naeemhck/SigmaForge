"""FastAPI entry point — Module 6 skeleton (dashboard API only at 30%).

POST /reports/upload  -> run Modules 1-3 + IOC Sigma synthesis, store in SQLite
GET  /reports/{id}    -> report + IOCs + techniques + rules
GET  /health          -> liveness
Run:  .venv/bin/uvicorn app.main:app --reload   (from sigmaforge/)
"""
from __future__ import annotations

import tempfile
from pathlib import Path

import yaml
from fastapi import FastAPI, File, HTTPException, UploadFile

from .attack import map_techniques
from .db import connect, save_report
from .ingestion import extract_text
from .ioc import extract_iocs
from .synthesis import synthesise_ioc_rules

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "sigmaforge.db"
app = FastAPI(title="SigmaForge (30% milestone)")

@app.get("/health")
def health():
    return {"status": "ok", "milestone": "30% — Modules 1-3 + IOC Sigma stub"}

@app.post("/reports/upload")
async def upload_report(file: UploadFile = File(...)):
    if not file.filename or not file.filename.lower().endswith(".pdf"):
        raise HTTPException(400, "Only PDF reports are accepted (LI-1).")
    with tempfile.TemporaryDirectory() as tmp:
        pdf = Path(tmp) / file.filename
        pdf.write_bytes(await file.read())
        try:
            extracted = extract_text(pdf)
        except Exception as exc:  # corrupt / invalid PDF (UC-1, 2.E1)
            raise HTTPException(400, f"Could not extract PDF text: {exc}") from exc
        iocs = extract_iocs(extracted.sentences)
        techniques = map_techniques(extracted.sentences)
        rules = synthesise_ioc_rules(iocs, techniques=techniques)
        conn = connect(DB_PATH)
        report_id = save_report(conn, file.filename, extracted, iocs, techniques, rules)
        conn.close()
    return {
        "report_id": report_id,
        "sha256": extracted.sha256,
        "pages": extracted.page_count,
        "ioc_count": len(iocs),
        "technique_count": len(techniques),
        "rule_count": len(rules),
    }

@app.get("/reports/{report_id}")
def get_report(report_id: int):
    conn = connect(DB_PATH)
    row = conn.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "Report not found")
    data = {
        "id": row[0], "filename": row[1], "sha256": row[2],
        "pages": row[3], "status": row[5],
        "iocs": [dict(zip(("type", "value", "confidence"), r))
                 for r in conn.execute(
                     "SELECT type, value, confidence FROM iocs WHERE report_id=? ORDER BY confidence DESC", (report_id,))],
        "techniques": [dict(zip(("technique_id", "technique_name", "confidence", "method"), r))
                       for r in conn.execute(
                           "SELECT technique_id, technique_name, confidence, method FROM techniques WHERE report_id=?", (report_id,))],
        "rules": [yaml.safe_load(r[0]) for r in conn.execute(
            "SELECT rule_yaml FROM rules WHERE report_id=?", (report_id,))],
    }
    conn.close()
    return data
