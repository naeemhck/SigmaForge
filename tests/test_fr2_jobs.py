"""FR-2 tests: on-demand upload queues a persisted job; the endpoint returns 202
with a job id and the job reaches done (or failed) with its report linked."""
from __future__ import annotations

import sqlite3
import time
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from app import main
from app.db import connect, create_job, get_job, list_jobs, update_job
from app.demo import make_pdf


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "jobs.db")
    return TestClient(main.app)


def wait_for_job(client, job_id, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = client.get(f"/jobs/{job_id}").json()
        if job["status"] in ("done", "failed"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish within {timeout}s")


def test_upload_queues_job_and_finishes(client):
    response = client.post("/reports/upload", files={"file": ("sample.pdf", make_pdf(), "application/pdf")})
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "queued" and body["filename"] == "sample.pdf"
    job_id = body["job_id"]
    job = wait_for_job(client, job_id)
    assert job["status"] == "done" and job["progress"] == 100 and job["stage"] == "done"
    assert job["report_id"] is not None and job["error"] is None
    report = client.get(f"/reports/{job['report_id']}").json()
    assert report["filename"] == "sample.pdf" and len(report["iocs"]) == 9
    listed = client.get("/jobs").json()
    assert [item["id"] for item in listed] == [job_id]
    assert client.get("/jobs/99999").status_code == 404


def test_failed_pdf_marks_job_failed_not_500(client):
    # Valid PDF header but unreadable body: the job fails honestly, the API stays 202.
    response = client.post("/reports/upload", content=b"%PDF-1.4\n%garbage-not-a-pdf",
                           headers={"content-type": "application/pdf", "x-filename": "broken.pdf"})
    assert response.status_code == 202
    job = wait_for_job(client, response.json()["job_id"])
    assert job["status"] == "failed" and job["report_id"] is None
    assert job["error"]


def test_job_helpers_and_migration(tmp_path):
    database = tmp_path / "helpers.db"
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] >= 2  # jobs added at v2
        job_id = create_job(conn, "a.pdf")
        job = get_job(conn, job_id)
        assert job["status"] == "queued" and job["progress"] == 0
        update_job(conn, job_id, status="processing", progress=42, stage="extracting")
        job = get_job(conn, job_id)
        assert (job["status"], job["progress"], job["stage"]) == ("processing", 42, "extracting")
        assert get_job(conn, 99999) is None
        assert [item["id"] for item in list_jobs(conn)] == [job_id]


def test_legacy_database_migrates_to_current_version(tmp_path):
    database = tmp_path / "legacy.db"
    with closing(sqlite3.connect(database)) as conn:
        with conn:
            conn.execute("""CREATE TABLE reports (id INTEGER PRIMARY KEY, filename TEXT, sha256 TEXT,
                                                  page_count INTEGER, text_length INTEGER, status TEXT)""")
            conn.execute("""CREATE TABLE iocs (id INTEGER PRIMARY KEY, report_id INTEGER,
                                                type TEXT, value TEXT, confidence REAL, context TEXT)""")
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] >= 2
        assert conn.execute("SELECT count(*) FROM jobs").fetchone()[0] == 0
