"""FR-9 tests: the frozen thirty-technique dictionary (app/techniques.json).

The dictionary is the externally-fixed target list: ranks 1-15 are the MITRE
CTID Sightings Ecosystem v2.0 published top 15, ranks 16-30 the next
most-observed techniques in the same public dataset (see
tools/build_techniques.py). Keywords come only from ATT&CK names,
descriptions and documented procedure examples; nothing is invented here.
"""
from __future__ import annotations

import json
from pathlib import Path

from app.attack import TECHNIQUES, load_techniques, map_techniques, semantic_similarity

PUBLISHED_TOP15 = [
    "T1059", "T1027", "T1105", "T1112", "T1070", "T1204", "T1564", "T1055",
    "T1003", "T1021", "T1486", "T1091", "T1082", "T1047", "T1562",
]


def _payload():
    path = Path(__file__).resolve().parent.parent / "app" / "techniques.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_dictionary_holds_exactly_the_frozen_thirty():
    payload = _payload()
    assert len(payload["techniques"]) == 30
    ids = [entry["technique_id"] for entry in payload["techniques"]]
    assert len(set(ids)) == 30, "technique IDs must be unique"
    assert ids[:15] == PUBLISHED_TOP15, "ranks 1-15 must be the published Sightings top 15"
    assert set(TECHNIQUES) == set(ids)
    for entry in payload["techniques"]:
        assert entry["name"], entry
        assert entry["keywords"], entry
        assert len(set(entry["keywords"])) == len(entry["keywords"]), entry
        assert entry["rank_basis"] in ("published_top15", "computed_extension"), entry
        assert entry["sightings_count"] > 0, entry


def test_dictionary_provenance_is_recorded():
    provenance = _payload()["provenance"]
    assert "Sightings Ecosystem v2.0" in provenance["source"]
    assert "Red Canary" in provenance["deviation"], "the re-sourcing must be stated, not hidden"
    assert "frozen" in provenance
    assert provenance["attack_version"] == "MITRE ATT&CK v18.0"


def test_load_techniques_rejects_a_short_dictionary(tmp_path):
    bad = tmp_path / "techniques.json"
    bad.write_text(json.dumps({"techniques": [{"technique_id": "T1059", "name": "x",
                                               "keywords": ["powershell"]}]}), encoding="utf-8")
    try:
        load_techniques(bad)
    except ValueError as exc:
        assert "exactly 30" in str(exc)
    else:
        raise AssertionError("a 1-technique dictionary must be rejected")


def test_dictionary_maps_parent_techniques():
    found = {item.technique_id: item for item in map_techniques(
        ["The loader used PowerShell to run a payload and created a Run key for persistence.",
         "The malware used certutil to download a second stage and encrypted files."])}
    assert found["T1059"].method == "dictionary"
    assert found["T1547"].method == "dictionary"
    assert found["T1105"].method == "dictionary"
    assert found["T1486"].method == "dictionary"
    # No technique outside the frozen thirty is ever emitted by the dictionary.
    assert set(found) <= set(TECHNIQUES)


def test_explicit_subtechnique_id_verifies_against_its_parent():
    found = {item.technique_id: item for item in map_techniques(
        ["The case mentions T1059.001 and T9999.999."])}
    assert found["T1059.001"].confidence == 1.0
    assert found["T1059.001"].method == "explicit_id"
    assert found["T9999.999"].method == "explicit_id_unverified"
    assert found["T9999.999"].confidence == 0.0


def test_semantic_hook_degrades_gracefully_without_a_model(monkeypatch):
    # No model is installed in this environment (the sentence-transformers
    # install failed on a network error while downloading torch); the
    # dictionary path must still work and say so in its method.
    monkeypatch.delenv("SIGMAFORGE_MODEL_PATH", raising=False)
    assert semantic_similarity(
        "PowerShell ran a payload.", "Command and Scripting Interpreter") is None
    found = map_techniques(["The loader used PowerShell to run a payload."])
    assert found[0].technique_id == "T1059"
    assert found[0].method == "dictionary"
