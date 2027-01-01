"""FR-13: Behavioural Fact Model construction (BFM schema proposal v0.1)."""
from __future__ import annotations

import hashlib
import json
from contextlib import closing
from types import SimpleNamespace

import pytest

from app.attack import TechniqueMapping, map_techniques
from app.bfm import (
    SCHEMA_VERSION,
    BehaviouralFactModel,
    bfm_id_for,
    build_bfm,
)
from app.db import connect, list_bfms, save_bfms
from app.demo import make_pdf
from app.ingestion import extract_text
from app.ioc import extract_iocs

BLOB = "SQBFAFgAIAAoACgAKAAgACgAIAAoACgAKAAgACgAIAAoACgAKAAgACgAIAAoACgA"
PS_SENTENCE = (
    "The actor executed powershell.exe -enc " + BLOB +
    " to download the payload from the command and control server."
)
REG_SENTENCE = (
    "The malware created the registry key "
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run with value \"Updater\" "
    "and dropped updater.exe to establish persistence."
)
NET_SENTENCE = "The implant connected to 192.0.2.42 on port 443 using HTTPS to beacon."
SPARSE_SENTENCE = "The actor used rundll32.exe to load the malicious library."


def _report(sentences):
    return SimpleNamespace(
        sha256=hashlib.sha256("fixture".encode()).hexdigest(), id=12,
        sentences=sentences, sentence_pages=[1] * len(sentences))


def _mapping(sentence, technique_id="T1059.001", name="PowerShell", confidence=0.95):
    return TechniqueMapping(technique_id, name, confidence, "dictionary", sentence, 1)


def test_powershell_encoded_command_bfm_matches_proposal_example():
    report = _report([PS_SENTENCE])
    mappings = [_mapping(PS_SENTENCE)]
    iocs = extract_iocs([PS_SENTENCE], [1])
    (bfm,) = build_bfm(report, mappings, iocs)
    assert bfm.schema_version == SCHEMA_VERSION
    assert bfm.technique_id == "T1059.001"
    assert bfm.logsource == "process_creation"
    kinds = {fact.kind for fact in bfm.facts}
    assert {"process.image", "process.command_line",
            "process.command_line_token", "process.obfuscation_marker"} <= kinds
    image = bfm.facts_by_kind("process.image")[0]
    assert image.value == "\\powershell.exe" and image.specificity == "categorical"
    assert image.sigma_field == "Image|endswith"
    tokens = bfm.facts_by_kind("process.command_line")[0].value["tokens"]
    assert tokens[0] == "powershell.exe" and tokens[1] == "-enc"
    # The encoded blob is stored as the marker in the token list, never as
    # the raw blob (the source sentence itself keeps the original text).
    assert "<base64>" in tokens and BLOB not in tokens
    flag = bfm.facts_by_kind("process.command_line_token")[0]
    assert flag.value == "-enc" and flag.specificity == "literal"
    markers = {fact.value for fact in bfm.facts_by_kind("process.obfuscation_marker")}
    assert {"base64", "encoded_command"} <= markers
    # Every fact has exactly one of the three specificity levels.
    assert all(fact.specificity in ("literal", "parameterised", "categorical")
               for fact in bfm.facts)
    # Selectable fields exclude nothing here (no context-only fact present).
    assert len(bfm.selectable_fields()) == len(bfm.facts)


def test_bfm_id_is_deterministic_and_rebuild_stable():
    report = _report([PS_SENTENCE])
    mappings = [_mapping(PS_SENTENCE)]
    iocs = extract_iocs([PS_SENTENCE], [1])
    first = build_bfm(report, mappings, iocs)[0]
    second = build_bfm(report, mappings, iocs)[0]
    assert first.bfm_id == second.bfm_id
    assert first.bfm_id == bfm_id_for(report.sha256, "T1059.001", PS_SENTENCE)


def test_no_invented_parent_process():
    # R2: a sentence naming no parent yields no parent fact.
    report = _report([PS_SENTENCE])
    (bfm,) = build_bfm(report, [_mapping(PS_SENTENCE)],
                       extract_iocs([PS_SENTENCE], [1]))
    assert bfm.facts_by_kind("process.parent_image") == []


def test_parent_process_only_when_named():
    sentence = "explorer.exe spawned powershell.exe -enc to run the payload."
    report = _report([sentence])
    (bfm,) = build_bfm(report, [_mapping(sentence)],
                       extract_iocs([sentence], [1]))
    parents = bfm.facts_by_kind("process.parent_image")
    assert [fact.value for fact in parents] == ["\\explorer.exe"]


def test_registry_and_file_facts_parameterised():
    report = _report([REG_SENTENCE])
    mapping = TechniqueMapping("T1547.001", "Registry Run Keys", 0.9, "dictionary",
                               REG_SENTENCE, 1)
    (bfm,) = build_bfm(report, [mapping], extract_iocs([REG_SENTENCE], [1]))
    keys = bfm.facts_by_kind("registry.key")
    assert keys and keys[0].sigma_field == "TargetObject"
    assert keys[0].value == r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
    assert keys[0].specificity == "parameterised"
    values = bfm.facts_by_kind("registry.value")
    assert values and values[0].value == "Updater"
    assert bfm.logsource == "registry_event"


def test_network_facts_and_context_only_protocol():
    report = _report([NET_SENTENCE])
    mapping = TechniqueMapping("T1071.001", "Web Protocols", 0.9, "dictionary",
                               NET_SENTENCE, 1)
    (bfm,) = build_bfm(report, [mapping], extract_iocs([NET_SENTENCE], [1]))
    ips = bfm.facts_by_kind("network.destination_ip")
    assert [fact.value for fact in ips] == ["192.0.2.42"]
    assert ips[0].specificity == "literal"
    ports = bfm.facts_by_kind("network.destination_port")
    assert [fact.value for fact in ports] == ["443"]
    protocols = bfm.facts_by_kind("network.protocol")
    assert [fact.value for fact in protocols] == ["https"]
    # Context-only: recorded, never offered to the synthesiser.
    assert protocols[0].sigma_field is None
    assert all(fact.kind != "network.protocol" for fact in bfm.selectable_fields())
    assert bfm.logsource == "network_connection"


def test_sparse_bfm_and_hash_ioc_fact():
    sentence = "Malicious SHA-256: " + "ab" * 32 + ". The actor used rundll32.exe."
    report = _report([sentence])
    mapping = TechniqueMapping("T1218.011", "Rundll32", 0.85, "dictionary", sentence, 1)
    (bfm,) = build_bfm(report, [mapping], extract_iocs([sentence], [1]))
    hashes = bfm.facts_by_kind("image.hash")
    assert hashes and hashes[0].value == "SHA256=" + "ab" * 32
    assert hashes[0].specificity == "literal"
    # Sparse by design: image + hash only, no invented command line.
    assert bfm.facts_by_kind("process.command_line") == []
    assert bfm.facts_by_kind("process.image")


def test_unverified_mapping_yields_no_bfm():
    report = _report(["The case mentions T9999.999."])
    mapping = TechniqueMapping("T9999.999", "T9999.999", 0.0,
                               "explicit_id_unverified", "The case mentions T9999.999.", 1)
    assert build_bfm(report, [mapping], []) == []


def test_json_round_trip_and_sqlite_storage(tmp_path):
    report = _report([PS_SENTENCE, REG_SENTENCE])
    mappings = [_mapping(PS_SENTENCE),
                TechniqueMapping("T1547.001", "Registry Run Keys", 0.9,
                                 "dictionary", REG_SENTENCE, 1)]
    iocs = extract_iocs([PS_SENTENCE, REG_SENTENCE], [1, 1])
    bfms = build_bfm(report, mappings, iocs)
    assert len(bfms) == 2
    database = tmp_path / "bfm.db"
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 5
        conn.execute("INSERT INTO reports(id,filename,sha256,page_count,text_length,status)"
                     " VALUES(12,'fixture.pdf',?,1,100,'processed')", (report.sha256,))
        save_bfms(conn, 12, bfms)
        loaded = list_bfms(conn, 12)
    assert [item.bfm_id for item in loaded] == sorted(item.bfm_id for item in bfms)
    assert loaded[0].to_json() == next(
        item.to_json() for item in bfms if item.bfm_id == loaded[0].bfm_id)
    # Re-saving the same BFMs replaces in place (deterministic IDs).
    with closing(connect(database)) as conn:
        save_bfms(conn, 12, bfms)
        assert len(list_bfms(conn, 12)) == 2


def test_file_name_only_for_executable_basenames_and_no_curly_quote():
    # A .txt path yields a file.path fact but no file.name fact (a text
    # file is not an executed image), and trailing curly quotes from the
    # sentence are not part of the path.
    sentence = ("The actor wrote the results to "
                r"C:\WINNT\Temp\1.txt” for later use.")
    report = _report([sentence])
    mapping = TechniqueMapping("T1018", "Remote System Discovery", 0.9,
                               "dictionary", sentence, 1)
    (bfm,) = build_bfm(report, [mapping], extract_iocs([sentence], [1]))
    paths = bfm.facts_by_kind("file.path")
    assert paths and paths[0].value == r"\WINNT\Temp\*.txt"
    assert "”" not in paths[0].value
    assert bfm.facts_by_kind("file.name") == []


def test_bfm_from_real_pipeline_objects():
    """build_bfm consumes the real extractor / mapper / IOC outputs."""
    report = extract_text(make_pdf())
    mappings = map_techniques(report.sentences, sentence_pages=report.sentence_pages)
    iocs = extract_iocs(report.sentences, report.sentence_pages)
    bfms = build_bfm(report, mappings, iocs)
    assert bfms, "demo PDF maps at least one technique (T1059.001)"
    assert all(isinstance(item, BehaviouralFactModel) for item in bfms)
    assert all(item.fact_count >= 0 for item in bfms)
