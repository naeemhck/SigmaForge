"""Specificity-bound cost model (FR-16, SRS v1.4).

Bounds each constraint's breadth using a false-positive-risk cost model
that estimates field selectivity from the background frequency of fields
on a dedicated calibration benign capture, SEPARATE from the evaluation
benign capture (FR-26).

CALIBRATION STATUS -- READ THIS FIRST:
  The Wazuh lab is NOT up (it runs on Zohaib's PC, his step after
  finals, terminals end Jan 16, 2027), so no real calibration capture
  exists yet. This module therefore calibrates against a SYNTHETIC
  calibration set: plausible benign background frequencies written
  down as constants, clearly marked ``source="synthetic"`` everywhere
  they appear. NOTHING here claims lab calibration. When the lab
  capture lands, re-calibrate with :func:`from_lab_capture` (which
  reads a real capture summary and yields ``source="lab"``) and the
  synthetic set is retired. ``needs_recalibration`` is True until then.

Cost model:
  * selectivity(fact) -- fraction of benign calibration events the
    constraint matches (background frequency of the field value).
  * A selection is a conjunction (AND) of its facts, so its combined
    false-positive rate is the PRODUCT of the individual selectivities
    (independence assumption, documented: fields are treated as
    independent, which over-estimates breadth when they correlate --
    the bound is therefore conservative in the safe direction only
    when correlation is positive; see notes in ``bound_selection``).
  * The bound: combined FP rate <= ``max_fp_rate`` (default 1e-3, i.e.
    at most ~100 false positives per 100,000 benign events). A lone
    broad fact (explorer.exe, port 443) fails on its own; a token +
    marker conjunction passes by orders of magnitude.
  * Unknown values fall back to a conservative per-field default
    (assumed common), so an unmeasured constraint is bounded as broad,
    never silently assumed narrow.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# Synthetic calibration set (see module docstring: NOT lab data).
# Frequencies are the fraction of benign events matching the value.
# ---------------------------------------------------------------------------
SYNTHETIC_EVENT_COUNT = 100_000

_SYNTHETIC_FREQUENCIES: dict[str, dict[str, float]] = {
    "Image|endswith": {
        "\\explorer.exe": 0.15, "\\chrome.exe": 0.12, "\\svchost.exe": 0.10,
        "\\cmd.exe": 0.005, "\\powershell.exe": 0.002, "\\rundll32.exe": 0.001,
        "\\wscript.exe": 0.0005, "\\mshta.exe": 0.0002, "\\updater.exe": 0.0001,
    },
    "ParentImage|endswith": {
        "\\explorer.exe": 0.10, "\\services.exe": 0.05, "\\svchost.exe": 0.03,
    },
    "CommandLine|contains": {
        "-enc": 0.0001, "-encodedcommand": 0.00005, "-e": 0.001,
        "-nop": 0.0005, "-noprofile": 0.0005, "-w": 0.0002,
        "-exec": 0.0001, "-executionpolicy": 0.0002, "-command": 0.001,
        "-c": 0.002, "-file": 0.001,
        "base64": 0.0005, "encoded_command": 0.0001, "string_concat": 0.0002,
        "char_code": 0.0001, "hex": 0.001,
    },
    "CommandLine": {},
    "TargetFilename": {"*.ps1": 0.002, "*.exe": 0.01, "*.dll": 0.005},
    "TargetObject": {
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run": 0.001,
    },
    "TargetObject|contains": {},
    "DestinationIp": {},
    "DestinationPort": {"443": 0.35, "80": 0.25, "8080": 0.02},
    "Hashes|contains": {},
}

# Conservative per-field default when a value was never measured: assume
# the constraint is common, so the bound treats it as broad.
_FIELD_DEFAULTS = {
    "Image|endswith": 0.01, "ParentImage|endswith": 0.01,
    "CommandLine|contains": 0.005, "CommandLine": 0.001,
    "TargetFilename": 0.005, "TargetObject": 0.002,
    "TargetObject|contains": 0.002, "DestinationIp": 0.00001,
    "DestinationPort": 0.005, "Hashes|contains": 0.000001,
}

DEFAULT_MAX_FP_RATE = 1e-3  # <= ~100 false positives per 100,000 benign events


@dataclass
class CalibrationCapture:
    """Background frequencies from one benign capture.

    ``source`` is "synthetic" until a real lab capture is loaded with
    :func:`from_lab_capture`. ``frequencies`` maps Sigma field ->
    value -> fraction of benign events matching.
    """
    source: str
    event_count: int
    frequencies: dict[str, dict[str, float]] = field(default_factory=dict)
    notes: str = ""

    @property
    def needs_recalibration(self) -> bool:
        return self.source != "lab"


def load_synthetic_calibration() -> CalibrationCapture:
    """The synthetic fallback calibration set (see module docstring)."""
    return CalibrationCapture(
        source="synthetic", event_count=SYNTHETIC_EVENT_COUNT,
        frequencies={field_name: dict(values)
                     for field_name, values in _SYNTHETIC_FREQUENCIES.items()},
        notes=("SYNTHETIC calibration set: plausible benign background "
               "frequencies, NOT measured on a lab capture. The Wazuh lab "
               "is not up yet; re-calibrate with from_lab_capture() when "
               "the real calibration capture lands (FR-16 re-calibration)."))


def from_lab_capture(path: Path | str) -> CalibrationCapture:
    """Load a real calibration capture summary and build lab calibration.

    Input JSON: {"event_count": N, "frequencies": {sigma_field:
    {value: count, ...}, ...}} where counts are benign events matching
    the value. This is the re-calibration entry point for when the
    Wazuh lab capture exists; no such file exists yet (lab not up).
    """
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    event_count = int(payload["event_count"])
    if event_count <= 0:
        raise ValueError("Lab capture event_count must be positive")
    frequencies = {
        field_name: {value: count / event_count
                     for value, count in values.items()}
        for field_name, values in payload.get("frequencies", {}).items()
    }
    return CalibrationCapture(source="lab", event_count=event_count,
                              frequencies=frequencies,
                              notes=f"Lab calibration capture: {path}")


def selectivity(fact, calibration: CalibrationCapture) -> float:
    """Estimated fraction of benign events matching this one constraint."""
    if fact.sigma_field is None:
        raise ValueError("Context-only facts have no Sigma field to bound")
    table = calibration.frequencies.get(fact.sigma_field, {})
    value = fact.value
    if isinstance(value, dict):
        # A structured token list: bound on the field default.
        return _FIELD_DEFAULTS.get(fact.sigma_field, 0.01)
    key = str(value).lower() if fact.sigma_field in ("Image|endswith", "ParentImage|endswith") else str(value)
    for stored, frequency in table.items():
        if stored.lower() == key.lower():
            return frequency
    if fact.sigma_field == "TargetFilename":
        # Match on the *.ext pattern when the exact path was not measured.
        extension = str(value)[str(value).rfind("."):]
        if extension in table:
            return table[extension]
    return _FIELD_DEFAULTS.get(fact.sigma_field, 0.01)


def expected_fp_per_100k(fact, calibration: CalibrationCapture) -> float:
    return selectivity(fact, calibration) * 100_000


def bound_ok(fact, calibration: CalibrationCapture,
             max_fp_rate: float = DEFAULT_MAX_FP_RATE) -> bool:
    return selectivity(fact, calibration) <= max_fp_rate


@dataclass
class BoundResult:
    accepted: bool
    combined_fp_rate: float
    per_fact: list[tuple[object, float]]
    reasons: list[str]
    calibration_source: str

    @property
    def expected_fp_per_100k(self) -> float:
        return self.combined_fp_rate * 100_000


def bound_selection(selection, calibration: CalibrationCapture,
                    max_fp_rate: float = DEFAULT_MAX_FP_RATE) -> BoundResult:
    """Bound a whole (generalised) selection.

    The combined FP rate is the product of the individual selectivities:
    the selection is a conjunction, so an event must match every fact.
    Independence is assumed between fields; where fields correlate
    (e.g. powershell.exe with -enc) the true rate is higher than the
    product, so the bound is checked with that caveat in mind -- a
    selection passing by less than an order of magnitude should be
    treated as marginal. An empty selection cannot be bounded and is
    rejected.
    """
    reasons: list[str] = []
    if not selection:
        return BoundResult(False, 1.0, [], ["empty selection: nothing to bound"],
                           calibration.source)
    per_fact = [(fact, selectivity(fact, calibration)) for fact in selection]
    combined = 1.0
    for _, rate in per_fact:
        combined *= rate
    accepted = combined <= max_fp_rate
    if accepted:
        reasons.append(
            f"combined FP rate {combined:.2e} <= bound {max_fp_rate:.0e} "
            f"({combined * 100_000:.2f} expected per 100k benign events)")
    else:
        worst = max(per_fact, key=lambda item: item[1])
        reasons.append(
            f"combined FP rate {combined:.2e} exceeds bound {max_fp_rate:.0e}; "
            f"broadest fact {worst[0].kind}={worst[0].value!r} "
            f"at {worst[1]:.2e}")
    if calibration.needs_recalibration:
        reasons.append(
            "calibration is SYNTHETIC (lab capture not yet available); "
            "re-calibrate against the real capture when the lab lands")
    return BoundResult(accepted, combined, per_fact, reasons, calibration.source)
