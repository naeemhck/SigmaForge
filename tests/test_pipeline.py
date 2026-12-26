"""Regression checks for the SigmaForge implementation milestone."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import closing
from datetime import date
from io import BytesIO
from urllib.error import URLError

import pytest
from fastapi.testclient import TestClient

from app import main
from app.attack import map_techniques
from app.corpus import fetch_pdf, import_entry
from app.db import connect, read_report
from app.demo import make_pdf
from app.ingestion import InvalidReport, _order_blocks, extract_text
from app.ioc import extract_iocs
from app.pipeline import expired
from app.synthesis import synthesise_ioc_rules


def test_text_and_indicators_from_pdf():
    pdf = make_pdf()
    report = extract_text(pdf)
    assert report.sha256 == hashlib.sha256(pdf).hexdigest()
    assert report.page_count == 1
    assert len(report.paragraphs) > 1
    assert "Page 1 of 1" not in report.text
    indicators = {(item.type, item.value): item for item in extract_iocs(report.sentences, report.sentence_pages)}
    assert len(indicators) == 9
    assert {kind for kind, _ in indicators} == {"ipv4", "domain", "url", "sha256", "md5", "registry", "filepath", "executable"}
    address = indicators["ipv4", "192.0.2.42"]
    assert [entry.original for entry in address.evidence] == ["192[.]0[.]2[.]42", "192.0.2.42"]
    assert all(entry.page == 1 for entry in address.evidence)
    assert indicators["url", "https://upload.example/collect"].original == "hxxps[:]//upload[.]example/collect"
    assert indicators["ipv4", "198.51.100.11"].confidence == .25


def test_token_boundaries_case_and_context():
    indicators = extract_iocs([
        "The benign address 172.20.0.1 was allowlisted.",
        "The malicious beacon reached 172.20.0.1; reject 999.20.0.1.",
        r'The malicious payload was "C:\Program Files\Example\UPDATER.exe".',
        "Observed user@example.net and example.net.",
        "Observed hxxps[:]//Example[.]net/Case-Sensitive?q=Yes.",
    ])
    values = {(item.type, item.value): item for item in indicators}
    assert values["ipv4", "172.20.0.1"].confidence == .85
    assert [e.confidence for e in values["ipv4", "172.20.0.1"].evidence] == [.25, .85]
    assert ("ipv4", "999.20.0.1") not in values
    assert ("filepath", r"c:\program files\example\updater.exe") in values
    assert ("executable", "updater.exe") not in values
    assert ("url", "https://example.net/Case-Sensitive?q=Yes") in values


def test_two_column_block_ordering():
    blocks = [(10, 60, 220, 100, "left A"), (300, 61, 450, 95, "right A"),
              (10, 109, 220, 140, "left B"), (300, 108, 450, 130, "right B"),
              (10, 10, 480, 38, "title")]
    assert [block[4] for block in _order_blocks(blocks, 500)] == ["title", "left A", "left B", "right A", "right B"]


def test_unknown_explicit_ids_and_rule_provenance():
    sentences = ["The case mentions t1059.001 and T9999.999.", "Malicious beacon.example was contacted using HTTPS.",
                 "The benign control 198.51.100.11 was allowlisted.", "The actor used hxxps[:]//beacon[.]example/endpoint."]
    pages = [1, 2, 2, 3]
    mappings = map_techniques(sentences, sentence_pages=pages)
    lookup = {item.technique_id: item for item in mappings}
    assert lookup["T1059.001"].confidence == 1.0
    assert lookup["T9999.999"].method == "explicit_id_unverified"
    assert lookup["T9999.999"].confidence == 0.0
    indicators = extract_iocs(sentences, pages)
    rules = synthesise_ioc_rules(indicators, techniques=mappings)
    assert len(rules) == 1
    rule = rules[0]
    assert rule["logsource"] == {"category": "dns_query", "product": "windows"}
    assert rule["detection"]["selection"] == {"QueryName": "beacon.example"}
    assert rule["tags"] == ["attack.t1071.001"]
    assert rule["id"] == synthesise_ioc_rules(indicators, techniques=mappings)[0]["id"]


def test_optional_stix_catalog_filters_and_confirms_explicit_ids(monkeypatch, tmp_path):
    path = tmp_path / "attack.json"
    path.write_text(json.dumps({"type": "bundle", "objects": [
        {"type": "attack-pattern", "name": "Catalog name", "description": "Fixture",
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1234"}]},
        {"type": "attack-pattern", "name": "Revoked", "revoked": True,
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}]},
    ]}), encoding="utf-8")
    monkeypatch.setenv("SIGMAFORGE_ATTACK_STIX", str(path))
    found = {item.technique_id: item for item in map_techniques(["T1234 and T1059.001 were cited."])}
    assert found["T1234"].technique_name == "Catalog name"
    assert found["T1234"].confidence == 1.0
    assert found["T1059.001"].method == "explicit_id_unverified"


def test_dedup_applies_after_confidence_filter():
    indicators = extract_iocs([
        r"The benign control C:\Lab\updater.exe was allowlisted.",
        "The malicious executable updater.exe was observed.",
    ])
    rules = synthesise_ioc_rules(indicators)
    assert len(rules) == 1
    assert rules[0]["detection"]["selection"] == {"Image|endswith": "\\updater.exe"}


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "milestone.db")
    return TestClient(main.app)


def wait_for_job(client, job_id, timeout=15):
    """Poll GET /jobs/{id} until the job finishes (FR-2 async upload contract)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = client.get(f"/jobs/{job_id}").json()
        if job["status"] in ("done", "failed"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish within {timeout}s")


def test_dashboard_upload_and_persistence(client):
    pdf = make_pdf()
    assert "Report workspace" in client.get("/").text
    assert client.get("/assets/dashboard.js").is_success
    first = client.post("/reports/upload", files={"file": ("sample.pdf", pdf, "application/pdf")},
                        data={"source_url": "https://example.org/sample.pdf", "threat_actor": "Synthetic case"})
    assert first.status_code == 202, first.text
    job = wait_for_job(client, first.json()["job_id"])
    assert job["status"] == "done", job
    result = {"report_id": job["report_id"]}
    saved = client.get(f"/reports/{result['report_id']}").json()
    assert (len(saved["iocs"]), len(saved["rules"]), saved["pages"]) == (9, 7, 1)
    assert saved["text"].startswith("SigmaForge synthetic CTI report")
    assert saved["metadata"]["threat_actor"] == "Synthetic case"
    assert all(item["source_sentence"] for item in saved["techniques"])
    original = next(item for item in saved["iocs"] if item["value"] == "192.0.2.42")
    second = client.post("/reports/upload", content=make_pdf(["Malicious beacon 192.0.2.42 was observed."]),
                         headers={"content-type": "application/pdf", "x-filename": "second.pdf"})
    assert second.status_code == 202, second.text
    job2 = wait_for_job(client, second.json()["job_id"])
    assert job2["status"] == "done", job2
    with TestClient(main.app) as another_client:
        replay = another_client.get(f"/reports/{result['report_id']}").json()
        shared = next(item for item in replay["iocs"] if item["value"] == "192.0.2.42")
        assert shared["id"] == original["id"] and shared["report_count"] == 2 and shared["occurrence_count"] == 3
        assert len(another_client.get("/reports").json()) == 2
        assert another_client.get("/reports/99999").status_code == 404


def test_reject_invalid_uploads_and_expire_old_reports(client):
    assert client.post("/reports/upload", files={"file": ("fake.pdf", b"not a PDF")}).status_code == 400
    assert client.post("/reports/upload", files={"file": ("fake.txt", make_pdf())}).status_code == 400
    assert client.post("/reports/upload", content=b"", headers={"content-type": "application/pdf", "content-length": "10485761"}).status_code == 413
    assert client.post("/reports/upload", content=b"", headers={"content-type": "application/json"}).status_code == 415
    assert client.post("/reports/upload", files={"file": ("fake.pdf", make_pdf())},
                       data={"source_url": "file:///bad"}).status_code == 422
    old = client.post("/reports/upload", files={"file": ("../old.pdf", make_pdf())},
                      data={"publication_date": "2021-01-01"})
    assert old.status_code == 202, old.text
    old_job = wait_for_job(client, old.json()["job_id"])
    assert old_job["status"] == "done", old_job
    old_report = client.get(f"/reports/{old_job['report_id']}").json()
    assert old_report["rules"] == []  # expired report: no rules synthesised
    assert old_report["filename"] == "old.pdf"
    assert not expired(date(2024, 2, 29), date(2025, 2, 28))
    assert expired(date(2024, 2, 29), date(2025, 3, 1))
    with pytest.raises(InvalidReport):
        extract_text(make_pdf(["Page 1 of 1"]))


def test_corpus_import_checksum_and_retry(tmp_path):
    pdf = make_pdf()
    entry = {"filename": "sample.pdf", "url": "https://app.box.com/shared/static/example.pdf",
             "sha256": hashlib.sha256(pdf).hexdigest()}
    database = tmp_path / "corpus.db"
    with pytest.raises(ValueError, match="SHA-256 verification failed"):
        import_entry(entry, database, fetch=lambda _: pdf + b"changed")
    assert not database.exists()
    assert import_entry(entry, database, fetch=lambda _: pdf)["ioc_count"] == 9

    class TemporaryFailure:
        def __init__(self):
            self.calls = 0

        def open(self, request, timeout):
            self.calls += 1
            if self.calls == 1:
                raise URLError("transient connection issue")
            return BytesIO(pdf)

    waits = []
    opener = TemporaryFailure()
    assert fetch_pdf(entry["url"], opener=opener, backoff=waits.append) == pdf
    assert opener.calls == 2 and waits == [1]
    with pytest.raises(ValueError, match="APTnotes"):
        fetch_pdf("https://app.box.com.example.org/bad.pdf", opener=opener)


def test_legacy_database_preserves_report(tmp_path):
    database = tmp_path / "legacy.db"
    with closing(sqlite3.connect(database)) as conn:
        with conn:
            conn.execute("""CREATE TABLE reports (id INTEGER PRIMARY KEY, filename TEXT, sha256 TEXT,
                                                  page_count INTEGER, text_length INTEGER, status TEXT)""")
            conn.execute("""CREATE TABLE iocs (id INTEGER PRIMARY KEY, report_id INTEGER,
                                                type TEXT, value TEXT, confidence REAL, context TEXT)""")
            conn.execute("INSERT INTO reports VALUES(1,'legacy.pdf','old-hash',1,200,'processed')")
            conn.execute("INSERT INTO iocs VALUES(1,1,'domain','old.example',.8,'Evidence from older app')")
    with closing(connect(database)) as conn:
        report = read_report(conn, 1)
        assert report["filename"] == "legacy.pdf"
        assert report["text"] is None and report["iocs"][0]["evidence"][0]["page"] is None
        assert report["iocs"][0]["report_count"] == 1

