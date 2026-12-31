"""FR-34 tests: all five review controls persist decisions with comments to
SQLite; Re-Test and Rollback are recorded honestly with execution marked
not_available (their execution is FR-45/FR-41, deferred)."""
from __future__ import annotations

import sqlite3
import time
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from app import main
from app.db import add_decision, connect, list_decisions
from app.demo import make_pdf


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "fr34.db")
    return TestClient(main.app)


def wait_for_job(client, job_id, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = client.get(f"/jobs/{job_id}").json()
        if job["status"] in ("done", "failed"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish within {timeout}s")


@pytest.fixture
def report_id(client):
    response = client.post("/reports/upload", files={"file": ("sample.pdf", make_pdf(), "application/pdf")})
    assert response.status_code == 202
    job = wait_for_job(client, response.json()["job_id"])
    assert job["status"] == "done"
    return job["report_id"]


def test_all_five_decisions_persist(client, report_id):
    report = client.get(f"/reports/{report_id}").json()
    rule = report["rules"][0]
    expectations = {
        "approve": "recorded", "reject": "recorded", "needs_tuning": "recorded",
        "retest": "not_available", "rollback": "not_available",
    }
    for decision, execution in expectations.items():
        response = client.post(f"/reports/{report_id}/decisions", json={
            "decision": decision, "rule_id": rule["id"], "rule_title": rule["title"],
            "comment": f"{decision} because the rule looks right", "analyst": "zohaib"})
        assert response.status_code == 201, response.text
        saved = response.json()
        assert saved["decision"] == decision and saved["execution"] == execution
        assert saved["comment"] == f"{decision} because the rule looks right"
        assert saved["rule_id"] == rule["id"] and saved["analyst"] == "zohaib"
        if execution == "not_available":
            assert "FR-45" in saved["execution_note"] and "FR-41" in saved["execution_note"]
    history = client.get(f"/reports/{report_id}/decisions").json()
    assert [item["decision"] for item in history] == list(expectations)
    assert all(item["comment"] for item in history)


def test_decision_validation(client, report_id):
    assert client.post(f"/reports/{report_id}/decisions", json={"decision": "maybe"}).status_code == 422
    assert client.post("/reports/99999/decisions", json={"decision": "approve"}).status_code == 404
    assert client.get("/reports/99999/decisions").status_code == 404
    assert client.get(f"/reports/{report_id}/decisions").json() == []


def test_decision_helpers_and_migration(tmp_path):
    database = tmp_path / "decisions.db"
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] >= 3  # decisions added at v3
        with pytest.raises(ValueError, match="Unknown decision"):
            add_decision(conn, 1, "maybe")
    # A legacy v0 database migrates all the way to v3.
    legacy = tmp_path / "legacy.db"
    with closing(sqlite3.connect(legacy)) as conn:
        with conn:
            conn.execute("""CREATE TABLE reports (id INTEGER PRIMARY KEY, filename TEXT, sha256 TEXT,
                                                  page_count INTEGER, text_length INTEGER, status TEXT)""")
            conn.execute("""CREATE TABLE iocs (id INTEGER PRIMARY KEY, report_id INTEGER,
                                                type TEXT, value TEXT, confidence REAL, context TEXT)""")
    with closing(connect(legacy)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] >= 3
        assert conn.execute("SELECT count(*) FROM analyst_decisions").fetchone()[0] == 0
        assert list_decisions(conn, 1) == []
