"""FR-16: specificity-bound cost model (synthetic calibration fallback)."""
from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

import pytest

from app.attack import TechniqueMapping
from app.bfm import BehaviouralFact, build_bfm
from app.cost_model import (
    DEFAULT_MAX_FP_RATE,
    CalibrationCapture,
    bound_ok,
    bound_selection,
    expected_fp_per_100k,
    from_lab_capture,
    load_synthetic_calibration,
    selectivity,
)
from app.field_selection import select_fields
from app.generalisation import generalise_selection
from app.ioc import extract_iocs
from tests.test_fr13_bfm import NET_SENTENCE, PS_SENTENCE


def _fact(kind, value, specificity="categorical", sigma_field="Image|endswith"):
    return BehaviouralFact(kind=kind, sigma_field=sigma_field, value=value,
                           specificity=specificity, confidence=0.9,
                           source_sentence="fixture", source_page=1)


def _ps_selection():
    report = SimpleNamespace(
        sha256=hashlib.sha256(b"fixture").hexdigest(), id=12,
        sentences=[PS_SENTENCE], sentence_pages=[1])
    mapping = TechniqueMapping("T1059.001", "PowerShell", 0.95,
                               "dictionary", PS_SENTENCE, 1)
    bfm = build_bfm(report, [mapping], extract_iocs([PS_SENTENCE], [1]))[0]
    selected = select_fields(bfm).selected
    return generalise_selection(selected)


def test_synthetic_calibration_is_marked_synthetic():
    calibration = load_synthetic_calibration()
    assert calibration.source == "synthetic"
    assert calibration.needs_recalibration is True
    assert "SYNTHETIC" in calibration.notes
    assert calibration.event_count == 100_000


def test_lone_broad_facts_fail_the_bound():
    calibration = load_synthetic_calibration()
    explorer = _fact("process.image", "\\explorer.exe")
    assert selectivity(explorer, calibration) == 0.15
    assert expected_fp_per_100k(explorer, calibration) == 15_000
    assert bound_ok(explorer, calibration) is False
    assert bound_selection([explorer], calibration).accepted is False
    port443 = _fact("network.destination_port", "443", "categorical",
                    "DestinationPort")
    assert selectivity(port443, calibration) == 0.35
    assert bound_selection([port443], calibration).accepted is False


def test_narrow_token_fact_passes_alone():
    calibration = load_synthetic_calibration()
    enc = _fact("process.command_line_token", "-enc", "literal",
                "CommandLine|contains")
    assert selectivity(enc, calibration) == 0.0001
    assert bound_ok(enc, calibration) is True


def test_full_powershell_selection_passes_by_orders_of_magnitude():
    calibration = load_synthetic_calibration()
    selection = _ps_selection()
    assert selection, "FR-14 must select facts from the PowerShell BFM"
    result = bound_selection(selection, calibration)
    assert result.accepted is True
    assert result.combined_fp_rate <= DEFAULT_MAX_FP_RATE / 10
    assert result.calibration_source == "synthetic"
    assert any("SYNTHETIC" in reason for reason in result.reasons)


def test_unknown_value_falls_back_to_conservative_default():
    calibration = load_synthetic_calibration()
    unknown = _fact("process.image", "\\never-seen-before.exe")
    assert selectivity(unknown, calibration) == 0.01  # field default, not zero
    assert bound_selection([unknown], calibration).accepted is False


def test_lab_capture_recalibration_path(tmp_path):
    summary = tmp_path / "calibration.json"
    summary.write_text(json.dumps({
        "event_count": 50_000,
        "frequencies": {
            "Image|endswith": {"\\explorer.exe": 7500, "\\powershell.exe": 100},
            "CommandLine|contains": {"-enc": 5},
        }}), encoding="utf-8")
    calibration = from_lab_capture(summary)
    assert calibration.source == "lab"
    assert calibration.needs_recalibration is False
    explorer = _fact("process.image", "\\explorer.exe")
    assert selectivity(explorer, calibration) == 0.15
    assert selectivity(_fact("process.command_line_token", "-enc", "literal",
                             "CommandLine|contains"), calibration) == 0.0001
    with pytest.raises(FileNotFoundError):
        from_lab_capture(tmp_path / "does-not-exist.json")


def test_empty_selection_rejected():
    calibration = load_synthetic_calibration()
    result = bound_selection([], calibration)
    assert result.accepted is False
    assert "empty selection" in result.reasons[0]
