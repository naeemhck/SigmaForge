"""FR-31 tests: generated Sigma rules are served with their raw YAML text and
rule class, and the shipped dashboard renders them with a dependency-free YAML
highlighter plus class / lifecycle / quality badges. Quality is honestly
"Not scored yet" (scoring is FR-38, deferred) and lifecycle is "Generated"
only — neither is invented."""
from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import main
from app.demo import make_pdf

_STATIC = Path(__file__).resolve().parent.parent / "app" / "static"


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "fr31.db")
    return TestClient(main.app)


def wait_for_job(client, job_id, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = client.get(f"/jobs/{job_id}").json()
        if job["status"] in ("done", "failed"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish within {timeout}s")


def test_rules_carry_yaml_and_class(client):
    response = client.post("/reports/upload", files={"file": ("sample.pdf", make_pdf(), "application/pdf")})
    assert response.status_code == 202
    job = wait_for_job(client, response.json()["job_id"])
    assert job["status"] == "done"
    report = client.get(f"/reports/{job['report_id']}").json()
    assert len(report["rules"]) == 7
    for rule in report["rules"]:
        assert rule["rule_class"] == "ioc_based"
        assert isinstance(rule["yaml"], str) and rule["yaml"].startswith("title: ")
        assert rule["title"] in rule["yaml"]
        assert "detection:" in rule["yaml"]


def test_dashboard_highlights_yaml_and_shows_honest_badges():
    js = (_STATIC / "dashboard.js").read_text()
    assert "function highlightYaml" in js and "yamlTokens" in js
    assert "Lifecycle: Generated" in js and "Quality: Not scored yet" in js
    assert "Class: " in js and "IOC-based" in js
    assert "JSON.stringify(item" not in js, "rules must render as YAML, not JSON"
    css = (_STATIC / "styles.css").read_text()
    for token in (".yaml-key", ".yaml-string", ".yaml-number", ".yaml-bool", ".yaml-comment", ".rule-badges"):
        assert token in css
