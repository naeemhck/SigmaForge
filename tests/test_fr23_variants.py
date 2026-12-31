"""FR-23 tests: procedure-variant authoring support. Two kinds exist (tuning,
usable by the Rule Tuning Agent; held_out, locked and withheld). The held-out
variant is readable only for the single final generalisation measurement
(FR-45: exactly once), every held-out access attempt is audited, locked
variants cannot be edited, and no content is ever seeded — variants are
human-authored. Generation/tuning code paths never touch variants."""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import main

_APP = Path(__file__).resolve().parent.parent / "app"


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "fr23.db")
    return TestClient(main.app)


def create(client, name, kind, content="procedure text", author="zohaib"):
    response = client.post("/procedure-variants", json={
        "name": name, "kind": kind, "technique_id": "T1059.001", "content": content, "author": author})
    assert response.status_code == 201, response.text
    return response.json()


def test_tuning_variant_is_readable_for_tuning(client):
    variant = create(client, "PowerShell tuning variant", "tuning")
    assert "content" not in variant, "list/create responses must not leak content"
    read = client.get(f"/procedure-variants/{variant['id']}", params={"purpose": "tuning"}).json()
    assert read["content"] == "procedure text" and read["kind"] == "tuning"
    listed = client.get("/procedure-variants").json()
    assert len(listed) == 1 and "content" not in listed[0]


def test_held_out_variant_guard_and_exactly_once(client):
    variant = create(client, "PowerShell held-out variant", "held_out")
    # Withheld from generation and tuning, and from unspecified reads.
    for purpose in ("tuning", "generation", "unspecified", ""):
        assert client.get(f"/procedure-variants/{variant['id']}", params={"purpose": purpose}).status_code == 403
    # The single final measurement read works once...
    read = client.get(f"/procedure-variants/{variant['id']}", params={"purpose": "final_measurement"})
    assert read.status_code == 200 and read.json()["content"] == "procedure text"
    # ...and never again.
    assert client.get(f"/procedure-variants/{variant['id']}", params={"purpose": "final_measurement"}).status_code == 403
    log = client.get(f"/procedure-variants/{variant['id']}/access-log").json()
    assert [entry["allowed"] for entry in log] == [0, 0, 0, 0, 1, 0]
    assert [entry["purpose"] for entry in log] == ["tuning", "generation", "unspecified", "unspecified",
                                                   "final_measurement", "final_measurement"]


def test_locked_variant_cannot_be_edited(client):
    variant = create(client, "Locked variant", "tuning")
    assert client.post(f"/procedure-variants/{variant['id']}/lock").status_code == 200
    assert client.put(f"/procedure-variants/{variant['id']}", json={"content": "changed"}).status_code == 409
    read = client.get(f"/procedure-variants/{variant['id']}", params={"purpose": "tuning"}).json()
    assert read["content"] == "procedure text" and read["status"] == "locked"


def test_variant_validation_and_404s(client):
    assert client.post("/procedure-variants", json={"name": "x", "kind": "other"}).status_code == 422
    assert client.get("/procedure-variants/99999", params={"purpose": "tuning"}).status_code == 404
    assert client.put("/procedure-variants/99999", json={"content": "x"}).status_code == 404
    assert client.post("/procedure-variants/99999/lock").status_code == 404
    assert client.get("/procedure-variants/99999/access-log").status_code == 404


def test_no_content_seeded_and_generation_never_reads_variants(tmp_path):
    # A fresh database has no variants at all: the system seeds no content.
    from app.db import connect, list_variants

    with closing(connect(tmp_path / "empty.db")) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] >= 4  # variants added at v4
        assert list_variants(conn) == []
    # No generation or tuning module references procedure variants, so no code
    # path can leak the held-out variant into rule generation.
    for module in ("synthesis.py", "pipeline.py", "attack.py", "ingestion.py", "ioc.py"):
        assert "variant" not in (_APP / module).read_text().lower(), module
    # A legacy v0 database migrates all the way to v4.
    legacy = tmp_path / "legacy.db"
    with closing(sqlite3.connect(legacy)) as conn:
        with conn:
            conn.execute("""CREATE TABLE reports (id INTEGER PRIMARY KEY, filename TEXT, sha256 TEXT,
                                                  page_count INTEGER, text_length INTEGER, status TEXT)""")
            conn.execute("""CREATE TABLE iocs (id INTEGER PRIMARY KEY, report_id INTEGER,
                                                type TEXT, value TEXT, confidence REAL, context TEXT)""")
    with closing(connect(legacy)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] >= 4
        assert conn.execute("SELECT count(*) FROM procedure_variants").fetchone()[0] == 0
