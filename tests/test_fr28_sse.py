"""FR-28 tests: upload progress streams over server-sent events until the job
finishes, with monotonic progress and a final done event carrying the report id."""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app import main
from app.demo import make_pdf


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "sse.db")
    return TestClient(main.app)


def test_job_events_stream_progress_to_done(client):
    response = client.post("/reports/upload", files={"file": ("sample.pdf", make_pdf(), "application/pdf")})
    assert response.status_code == 202
    job_id = response.json()["job_id"]
    events = []
    with client.stream("GET", f"/jobs/{job_id}/events") as stream:
        assert stream.status_code == 200
        assert "text/event-stream" in stream.headers["content-type"]
        for line in stream.iter_lines():
            if line.startswith("data: "):
                events.append(json.loads(line[len("data: "):]))
    assert events, "no SSE data events received"
    last = events[-1]
    assert last["status"] == "done" and last["progress"] == 100
    assert last["report_id"] is not None
    progress = [event["progress"] for event in events]
    assert progress == sorted(progress), "progress must be monotonic"
    assert set(event["stage"] for event in events) & {"extracting", "done"}


def test_job_events_unknown_job_is_404(client):
    assert client.get("/jobs/99999/events").status_code == 404
