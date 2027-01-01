"""FR-14: field-selection policy (specificity-generality trade-off)."""
from __future__ import annotations

import hashlib
from types import SimpleNamespace

from app.attack import TechniqueMapping
from app.bfm import build_bfm
from app.field_selection import FieldSelection, select_fields
from app.ioc import extract_iocs
from tests.test_fr13_bfm import (
    NET_SENTENCE,
    PS_SENTENCE,
    REG_SENTENCE,
)


def _bfm(sentence, technique_id="T1059.001", name="PowerShell"):
    report = SimpleNamespace(
        sha256=hashlib.sha256(b"fixture").hexdigest(), id=12,
        sentences=[sentence], sentence_pages=[1])
    mapping = TechniqueMapping(technique_id, name, 0.95, "dictionary", sentence, 1)
    return build_bfm(report, [mapping], extract_iocs([sentence], [1]))[0]


def test_powershell_selection_prefers_rename_invariant_facts():
    bfm = _bfm(PS_SENTENCE)
    selection = select_fields(bfm)
    kinds = {fact.kind for fact in selection.selected}
    # The obfuscation marker captures the behaviour without naming the
    # binary, so the rename-fragile image fact is out; the literal -enc
    # token loses the same-field contest to the categorical marker.
    assert "process.obfuscation_marker" in kinds
    assert "process.command_line_token" not in kinds
    assert "process.image" not in kinds
    assert "process.command_line" in kinds
    assert all(fact.sigma_field is not None for fact in selection.selected)
    robustness = selection.robustness()
    assert robustness["binary_renaming"] is True
    assert robustness["cli_syntax_change"] is True
    assert robustness["parent_substitution"] is True


def test_minimal_one_fact_per_sigma_field():
    bfm = _bfm(PS_SENTENCE)
    selection = select_fields(bfm)
    fields = [fact.sigma_field for fact in selection.selected]
    assert len(fields) == len(set(fields))
    # Two obfuscation markers share CommandLine|contains with the flag:
    # one fact per field, the categorical marker wins over the literal flag.
    assert "process.command_line_token" not in {fact.kind for fact in selection.selected}
    assert {fact.value for fact in selection.selected
            if fact.kind == "process.obfuscation_marker"} == {"base64"}


def test_registry_bfm_selects_registry_facts_only():
    bfm = _bfm(REG_SENTENCE, "T1547.001", "Registry Run Keys")
    assert bfm.logsource == "registry_event"
    selection = select_fields(bfm)
    kinds = {fact.kind for fact in selection.selected}
    assert "registry.key" in kinds
    # The image fact is on process_creation, a different log source than
    # this registry BFM: one Sigma rule has one log source.
    assert "process.image" not in kinds
    assert all(fact.sigma_field in ("TargetObject", "TargetObject|contains")
               for fact in selection.selected)


def test_network_bfm_excludes_literal_ip_and_context_protocol():
    bfm = _bfm(NET_SENTENCE, "T1071.001", "Web Protocols")
    selection = select_fields(bfm)
    kinds = {fact.kind for fact in selection.selected}
    assert "network.destination_ip" not in kinds  # literal IOC fact: FR-18 routes it
    assert "network.protocol" not in kinds  # context only, no Sigma field
    assert kinds == {"network.destination_port"}


def test_parent_fact_dropped_when_process_anchor_exists():
    sentence = "explorer.exe spawned powershell.exe -enc to run the payload."
    bfm = _bfm(sentence)
    assert bfm.facts_by_kind("process.parent_image")
    selection = select_fields(bfm)
    assert "process.parent_image" not in {fact.kind for fact in selection.selected}
    assert selection.robustness()["parent_substitution"] is True


def test_empty_bfm_selects_nothing_with_reason():
    bfm = _bfm("The actor was very persistent and careful.")
    selection = select_fields(bfm)
    assert selection.selected == []
    assert "no selectable" in selection.rationale


def test_selection_is_deterministic():
    first = select_fields(_bfm(PS_SENTENCE))
    second = select_fields(_bfm(PS_SENTENCE))
    assert [(fact.kind, str(fact.value)) for fact in first.selected] == \
           [(fact.kind, str(fact.value)) for fact in second.selected]
