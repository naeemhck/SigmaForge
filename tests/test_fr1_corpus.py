"""FR-1 tests: corpus manifests and the --check verify-only mode."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import date
from pathlib import Path

import pytest

from app.corpus import allowed_source, check_entry, import_entry

REPO = Path(__file__).resolve().parent.parent
PDF = b"%PDF-1.5 fake report bytes"


def _entry(**overrides):
    entry = {
        "url": "https://app.box.com/index.php?rm=box_download_shared_file&shared_name=x&file_id=f_1",
        "filename": "Example_Report.pdf",
        "sha256": hashlib.sha256(PDF).hexdigest(),
        "publication_date": "2020-01-15",
    }
    entry.update(overrides)
    return entry


def _fake_fetch(url):
    assert allowed_source(url)
    return PDF


def test_check_verifies_without_processing(monkeypatch):
    def _must_not_process(*args, **kwargs):
        raise AssertionError("check mode must not process or store anything")

    monkeypatch.setattr("app.corpus.process_report", _must_not_process)
    result = check_entry(_entry(), fetch=_fake_fetch)
    assert result == {
        "filename": "Example_Report.pdf",
        "sha256": "ok",
        "bytes": len(PDF),
        "url": _entry()["url"],
    }


def test_check_rejects_a_changed_file():
    with pytest.raises(ValueError, match="SHA-256 verification failed"):
        check_entry(_entry(sha256="0" * 64), fetch=_fake_fetch)


def test_check_rejects_a_disallowed_host():
    with pytest.raises(ValueError, match="Invalid APTnotes archive URL"):
        check_entry(_entry(url="https://example.com/report.pdf"), fetch=_fake_fetch)


def test_check_rejects_a_bad_filename():
    with pytest.raises(ValueError, match="plain PDF basenames"):
        check_entry(_entry(filename="../escape.pdf"), fetch=_fake_fetch)


def test_import_entry_still_processes(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr("app.corpus.process_report",
                        lambda *args, **kwargs: calls.append(args) or {"ok": True})
    assert import_entry(_entry(), tmp_path / "db.sqlite", fetch=_fake_fetch) == {"ok": True}
    assert calls, "import_entry must still call process_report"


def _load_manifest(name):
    return json.loads((REPO / "corpus" / name).read_text(encoding="utf-8"))


def test_manifests_are_fifteen_and_five_disjoint_sets():
    evaluation = _load_manifest("evaluation_manifest.json")
    development = _load_manifest("development_manifest.json")
    assert len(evaluation) == 15
    assert len(development) == 5
    assert not ({e["url"] for e in evaluation} & {e["url"] for e in development})
    assert not ({e["filename"] for e in evaluation} & {e["filename"] for e in development})
    assert not ({e["title"] for e in evaluation} & {e["title"] for e in development})


def test_manifest_entries_are_pinned_and_valid():
    entries = _load_manifest("evaluation_manifest.json") + _load_manifest("development_manifest.json")
    assert len(entries) == 20
    for entry in entries:
        assert allowed_source(entry["url"]), entry["filename"]
        assert re.fullmatch(r"[\w .()-]{1,220}\.pdf", entry["filename"], re.I), entry["filename"]
        assert re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]), entry["filename"]
        published = date.fromisoformat(entry["publication_date"])
        assert published <= date.today(), entry["filename"]
        assert entry["title"] and entry["source"], entry["filename"]
    years = sorted({e["publication_date"][:4] for e in entries})
    assert years[0] <= "2013" and years[-1] >= "2024", "corpus must span a decade of reports"
