"""FR-17: Sigma rule synthesis from the BFM (BFM -> rule, algorithmic)."""
from __future__ import annotations

import hashlib
from types import SimpleNamespace

import yaml

from app.attack import TechniqueMapping
from app.bfm import build_bfm
from app.bfm_synthesis import (
    rule_to_yaml,
    sigma_cli_available,
    synthesise_bfm_rule,
    synthesise_bfm_rules,
    validate_rule_structure,
)
from app.ioc import extract_iocs
from tests.test_fr13_bfm import NET_SENTENCE, PS_SENTENCE, REG_SENTENCE


def _bfm(sentence, technique_id="T1059.001", name="PowerShell"):
    report = SimpleNamespace(
        sha256=hashlib.sha256(b"fixture").hexdigest(), id=12,
        sentences=[sentence], sentence_pages=[1])
    mapping = TechniqueMapping(technique_id, name, 0.95, "dictionary", sentence, 1)
    return build_bfm(report, [mapping], extract_iocs([sentence], [1]))[0]


def test_powershell_bfm_synthesises_well_formed_rule():
    bfm = _bfm(PS_SENTENCE)
    rule = synthesise_bfm_rule(bfm)
    assert rule is not None, "the token+marker selection must pass the FR-16 bound"
    assert validate_rule_structure(rule) == []
    assert rule["tags"] == ["attack.t1059.001"]
    assert rule["logsource"] == {"category": "process_creation", "product": "windows"}
    assert rule["level"] in ("low", "medium", "high")
    assert "PowerShell" in rule["title"]
    assert "synthetic" in rule["description"]  # calibration source is stated
    detection = rule["detection"]
    assert detection["condition"] == "selection"
    selection = detection["selection"]
    # The -enc flag is the contains anchor; the base64 marker is a regex
    # on a long base64-looking token. No literal IOC fact leaks in.
    assert selection.get("CommandLine|contains") == "-enc"
    assert selection.get("CommandLine|re") == r"[A-Za-z0-9+/]{40,}={0,2}"
    assert "Hashes|contains" not in selection and "DestinationIp" not in selection
    # YAML round-trip: the rule is a real Sigma document, not a dict sketch.
    assert yaml.safe_load(rule_to_yaml(rule)) == rule


def test_rule_id_is_deterministic():
    first = synthesise_bfm_rule(_bfm(PS_SENTENCE))
    second = synthesise_bfm_rule(_bfm(PS_SENTENCE))
    assert first["id"] == second["id"]


def test_registry_bfm_rule_targets_registry_event():
    bfm = _bfm(REG_SENTENCE, "T1547.001", "Registry Run Keys")
    rule = synthesise_bfm_rule(bfm)
    assert rule is not None
    assert validate_rule_structure(rule) == []
    assert rule["logsource"]["category"] == "registry_event"
    assert rule["detection"]["selection"]["TargetObject"] == \
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
    assert rule["tags"] == ["attack.t1547.001"]


def test_network_bfm_lone_port_is_rejected_by_the_bound():
    # A lone DestinationPort 443 fact has selectivity 0.35 on the
    # calibration set: far above the bound, so no rule is synthesised.
    # The literal IP is never selected (FR-18 routes it), so a
    # network-only BFM with a single port fact cannot pass the bound --
    # a known limitation, recorded here rather than worked around.
    bfm = _bfm(NET_SENTENCE, "T1071.001", "Web Protocols")
    assert synthesise_bfm_rule(bfm) is None
    _, rejected = synthesise_bfm_rules([bfm])
    assert bfm.bfm_id in rejected
    assert "exceeds bound" in rejected[bfm.bfm_id]


def test_too_broad_selection_is_rejected_not_synthesised():
    # A lone explorer.exe image fact: selectivity 0.15, far above the bound.
    sentence = "The actor used explorer.exe to browse the files."
    bfm = _bfm(sentence, "T1083", "File and Directory Discovery")
    assert synthesise_bfm_rule(bfm) is None
    rules, rejected = synthesise_bfm_rules([bfm, _bfm(PS_SENTENCE)])
    assert len(rules) == 1 and len(rejected) == 1
    assert bfm.bfm_id in rejected


def test_empty_bfm_synthesises_nothing():
    bfm = _bfm("The actor was very persistent and careful.")
    assert synthesise_bfm_rule(bfm) is None


def test_validate_rule_structure_catches_broken_rules():
    good = synthesise_bfm_rule(_bfm(PS_SENTENCE))
    assert validate_rule_structure({})  # everything missing
    broken = dict(good)
    broken["detection"] = {"selection": {}, "condition": "selection"}
    assert any("selection" in problem for problem in validate_rule_structure(broken))
    broken = dict(good)
    broken["tags"] = ["random-tag"]
    assert any("attack" in problem for problem in validate_rule_structure(broken))
    broken = dict(good)
    broken["level"] = "extreme"
    assert any("level" in problem for problem in validate_rule_structure(broken))


def test_sigma_cli_availability_is_reported_not_claimed():
    # sigma-cli is NOT installed here, so no sigma-cli pass may be claimed;
    # full sigma-cli validation is FR-19 (Week 3). This test pins the
    # reporting behaviour: a bool, whatever the environment.
    assert isinstance(sigma_cli_available(), bool)
