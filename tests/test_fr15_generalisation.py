"""FR-15: generalisation operator (literal -> parameterised / categorical)."""
from __future__ import annotations

import hashlib
from types import SimpleNamespace

from app.attack import TechniqueMapping
from app.bfm import BehaviouralFact, build_bfm
from app.field_selection import select_fields
from app.generalisation import generalise_fact, generalise_selection
from app.ioc import extract_iocs
from tests.test_fr13_bfm import PS_SENTENCE, REG_SENTENCE


def _bfm(sentence, technique_id="T1059.001", name="PowerShell"):
    report = SimpleNamespace(
        sha256=hashlib.sha256(b"fixture").hexdigest(), id=12,
        sentences=[sentence], sentence_pages=[1])
    mapping = TechniqueMapping(technique_id, name, 0.95, "dictionary", sentence, 1)
    return build_bfm(report, [mapping], extract_iocs([sentence], [1]))[0]


def _fact(kind, value, specificity="literal", sigma_field="CommandLine|contains"):
    return BehaviouralFact(kind=kind, sigma_field=sigma_field, value=value,
                           specificity=specificity, confidence=0.9,
                           source_sentence="fixture", source_page=1)


def test_command_line_tokens_mask_values_keep_flags():
    bfm = _bfm(PS_SENTENCE)
    token_fact = bfm.facts_by_kind("process.command_line")[0]
    assert "<base64>" in token_fact.value["tokens"]
    generalised = generalise_fact(token_fact)
    tokens = generalised.value["tokens"]
    assert tokens[0] == "powershell.exe" and tokens[1] == "-enc"
    assert "<base64>" in tokens
    # Value words ("to", "download", "the") become placeholders; no new
    # token is invented and no raw blob appears.
    assert all(token in ("powershell.exe", "-enc", "<base64>", "<value>")
               for token in tokens)
    assert generalised.specificity == "parameterised"


def test_exact_path_parameterised_then_widened_one_level():
    exact = _fact("file.path", r"C:\Users\zohaib\AppData\Roaming\updater.ps1",
                  "literal", "TargetFilename")
    first = generalise_fact(exact)
    assert first.value == r"\Users\*\AppData\Roaming\*.ps1"
    assert first.specificity == "parameterised"
    second = generalise_fact(first)
    assert second.value == r"\Users\*\AppData\*\*.ps1"
    assert second.specificity == "parameterised"
    # Idempotent: a fully-widened path generalises to itself.
    assert generalise_fact(second).value == second.value


def test_registry_key_volatile_segments_masked():
    key = _fact("registry.key",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "parameterised", "TargetObject")
    assert generalise_fact(key).value == key.value  # nothing volatile here
    versioned = _fact("registry.key",
                      r"HKLM\SOFTWARE\Vendor\1.2.3\Settings",
                      "parameterised", "TargetObject")
    assert generalise_fact(versioned).value == r"HKLM\SOFTWARE\Vendor\*\Settings"


def test_registry_value_literal_rises_to_parameterised():
    value = _fact("registry.value", "Updater", "literal", "TargetObject|contains")
    generalised = generalise_fact(value)
    assert generalised.value == "Updater"
    assert generalised.specificity == "parameterised"


def test_categorical_facts_and_flags_unchanged():
    for fact in (
        _fact("process.image", "\\powershell.exe", "categorical", "Image|endswith"),
        _fact("process.obfuscation_marker", "base64", "categorical",
              "CommandLine|contains"),
        _fact("process.command_line_token", "-enc", "literal", "CommandLine|contains"),
        _fact("network.destination_port", "443", "categorical", "DestinationPort"),
    ):
        assert generalise_fact(fact) == fact


def test_literal_ioc_facts_unchanged():
    fact = _fact("image.hash", "SHA256=" + "ab" * 32, "literal", "Hashes|contains")
    assert generalise_fact(fact) == fact
    ip = _fact("network.destination_ip", "192.0.2.42", "literal", "DestinationIp")
    assert generalise_fact(ip) == ip


def test_generalise_selection_preserves_kinds_and_order():
    bfm = _bfm(PS_SENTENCE)
    selection = select_fields(bfm).selected
    generalised = generalise_selection(selection)
    assert [fact.kind for fact in generalised] == [fact.kind for fact in selection]
    assert all(fact.source_sentence == "fixture" or fact.source_sentence
               for fact in generalised)
    # No fact kind appears that was not in the selection.
    assert {fact.kind for fact in generalised} <= {fact.kind for fact in selection}
