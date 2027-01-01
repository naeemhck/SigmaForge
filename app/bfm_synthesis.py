"""Sigma rule synthesis from the BFM (FR-17, SRS v1.4).

Synthesises the Sigma detection block from the Behavioural Fact Model
through the FR-14 field-selection + FR-15 generalisation + FR-16
cost-model path, and populates rule metadata (title, description,
references, ATT&CK tags, level). The detection logic is produced
algorithmically from the selected facts, NOT by fixed-template
substitution: each selected fact contributes its own Sigma field and
value, grouped by field, and the condition is the conjunction of them.

This is a SEPARATE path from the IOC-based synthesiser in
app/synthesis.py: that one drafts selectors for extracted indicators;
this one builds behavioural detection logic from the BFM. Literal IOC
facts (hashes, IPs) are never selected here -- FR-18 routes them.

Rendering notes (how each selected fact becomes Sigma):
  * process.command_line (structured token list) -- rendered as
    CommandLine|contains over the distinctive tokens only (flags and
    the <base64> / <hex> markers); value placeholders ("<value>") are
    dropped because they match nothing real. The marker itself is
    covered by the obfuscation-marker rendering below.
  * process.obfuscation_marker -- rendered with a fixed, documented
    pattern per marker type: base64 and hex use the Sigma |re modifier
    (a long base64 / hex token); encoded_command, string_concat and
    char_code use CommandLine|contains on the observed marker token.
  * Every other fact -- its own Sigma field and (generalised) value.
  * DestinationPort values are emitted as integers when numeric.

sigma-cli: the >=95% business rule (SRS FR-17) is measured by
sigma-cli, which is NOT installed in this environment, so no
sigma-cli pass is claimed here. :func:`sigma_cli_available` reports
whether the validator exists; structural validation
(:func:`validate_rule_structure`) checks required fields, a
well-formed detection block and YAML round-trip. Full sigma-cli
validation is FR-19 (Week 3).
"""
from __future__ import annotations

import importlib.util
import shutil
import uuid

import yaml

from .bfm import BehaviouralFactModel
from .cost_model import (
    DEFAULT_MAX_FP_RATE,
    CalibrationCapture,
    bound_selection,
    load_synthetic_calibration,
)
from .field_selection import select_fields
from .generalisation import generalise_selection

# Fixed rendering of each obfuscation marker as a Sigma constraint.
# These patterns are the marker's definition, not report-invented facts:
# a base64 marker means "a long base64-looking token", a hex marker
# means "a long hex token", the others are the observed marker token.
MARKER_DETECTION: dict[str, tuple[str, str]] = {
    "base64": ("CommandLine|re", r"[A-Za-z0-9+/]{40,}={0,2}"),
    "hex": ("CommandLine|re", r"[0-9a-fA-F]{32,}"),
    "encoded_command": ("CommandLine|contains", "-enc"),
    "string_concat": ("CommandLine|contains", "+"),
    "char_code": ("CommandLine|contains", "[char]"),
}

_LEVELS = ("low", "medium", "high", "critical")
_REQUIRED_FIELDS = ("title", "id", "status", "description", "author",
                    "logsource", "detection", "level", "tags")


def sigma_cli_available() -> bool:
    """Whether a sigma-cli validator exists in this environment.

    FR-19 (Week 3) owns sigma-cli validation; FR-17 only reports
    availability and never claims a sigma-cli pass it did not run.
    """
    return shutil.which("sigma") is not None or \
        importlib.util.find_spec("sigma") is not None


def _anchor_label(bfm: BehaviouralFactModel, selected) -> str:
    markers = [fact.value for fact in selected
               if fact.kind == "process.obfuscation_marker"]
    if "base64" in markers:
        return "Base64 Encoded Command"
    if "encoded_command" in markers:
        return "Encoded Command"
    if any(fact.kind == "registry.key" for fact in selected):
        return "Registry Persistence"
    if any(fact.kind == "network.destination_port" for fact in selected):
        return "Network Connection"
    if any(fact.kind == "process.command_line_token" for fact in selected):
        return "Suspicious Command Line"
    if any(fact.kind == "process.image" for fact in selected):
        return "Suspicious Process Execution"
    return "Suspicious Behaviour"


def _detection_from_facts(selected) -> dict:
    """Build the Sigma detection block from the generalised selection."""
    selection: dict[str, object] = {}
    contains_values: list[str] = []

    def add_contains(value: str):
        if value and value not in contains_values:
            contains_values.append(value)

    for fact in selected:
        if fact.kind == "process.command_line" and isinstance(fact.value, dict):
            # Distinctive tokens only: flags and markers. "<value>"
            # placeholders match nothing real and are dropped; the
            # <base64>/<hex> markers are covered by MARKER_DETECTION.
            for token in fact.value.get("tokens", []):
                if token.startswith(("-", "/")):
                    add_contains(token)
            continue
        if fact.kind == "process.obfuscation_marker":
            field_name, value = MARKER_DETECTION[fact.value]
            if field_name == "CommandLine|contains":
                add_contains(value)
            else:
                selection.setdefault(field_name, value)
            continue
        value = fact.value
        if fact.sigma_field == "DestinationPort" and str(value).isdigit():
            value = int(str(value))
        if fact.sigma_field in selection and selection[fact.sigma_field] != value:
            existing = selection[fact.sigma_field]
            merged = existing if isinstance(existing, list) else [existing]
            if value not in merged:
                merged.append(value)
            selection[fact.sigma_field] = merged
        else:
            selection.setdefault(fact.sigma_field, value)
    if contains_values:
        existing = selection.get("CommandLine|contains")
        if existing is None:
            selection["CommandLine|contains"] = (
                contains_values[0] if len(contains_values) == 1 else contains_values)
        elif isinstance(existing, list):
            for value in contains_values:
                if value not in existing:
                    existing.append(value)
        elif existing not in contains_values:
            selection["CommandLine|contains"] = [existing, *contains_values]
    return {"selection": selection, "condition": "selection"}


def synthesise_bfm_rule(bfm: BehaviouralFactModel, *,
                        calibration: CalibrationCapture | None = None,
                        max_fp_rate: float = DEFAULT_MAX_FP_RATE,
                        references: list[str] | None = None) -> dict | None:
    """Synthesise one Sigma rule from one BFM, or None if the FR-16
    bound rejects the selection (the rule would be too broad to use)."""
    calibration = calibration or load_synthetic_calibration()
    selected = select_fields(bfm).selected
    generalised = generalise_selection(selected)
    bound = bound_selection(generalised, calibration, max_fp_rate)
    if not bound.accepted:
        return None
    detection = _detection_from_facts(generalised)
    if not detection["selection"]:
        return None
    anchor = _anchor_label(bfm, generalised)
    rule_id = str(uuid.uuid5(uuid.NAMESPACE_OID, f"sigmaforge:bfm-rule:{bfm.bfm_id}"))
    level = "high" if len(generalised) >= 3 else "medium" if len(generalised) == 2 else "low"
    sentence = bfm.source_sentence
    if len(sentence) > 200:
        sentence = sentence[:197] + "..."
    return {
        "title": f"{bfm.technique_name} {anchor}",
        "id": rule_id,
        "status": "experimental",
        "description": (
            f"Behavioural Sigma rule synthesised by SigmaForge from a CTI "
            f"procedure (technique {bfm.technique_id}, BFM {bfm.bfm_id}). "
            f"Detection is built algorithmically from the Behavioural Fact "
            f"Model through field selection, generalisation and the "
            f"specificity-bound cost model (calibration: "
            f"{calibration.source}), not by fixed-template substitution. "
            f"Procedure: {sentence}"),
        "author": "SigmaForge",
        "date": bfm.built_at[:10],
        "references": list(references or []),
        "logsource": {"category": bfm.logsource, "product": "windows"},
        "detection": detection,
        "level": level,
        "tags": [f"attack.{bfm.technique_id.lower()}"],
        "falsepositives": ["Unknown"],
    }


def synthesise_bfm_rules(bfms, *, calibration: CalibrationCapture | None = None,
                         max_fp_rate: float = DEFAULT_MAX_FP_RATE,
                         references: list[str] | None = None
                         ) -> tuple[list[dict], dict[str, str]]:
    """Synthesise rules for many BFMs.

    Returns (rules, rejected): rejected maps bfm_id -> reason (empty
    selection, or the FR-16 bound rejecting the selection as too broad).
    """
    calibration = calibration or load_synthetic_calibration()
    rules: list[dict] = []
    rejected: dict[str, str] = {}
    for bfm in bfms:
        rule = synthesise_bfm_rule(bfm, calibration=calibration,
                                   max_fp_rate=max_fp_rate, references=references)
        if rule is None:
            selected = select_fields(bfm).selected
            bound = bound_selection(generalise_selection(selected),
                                    calibration, max_fp_rate)
            rejected[bfm.bfm_id] = "; ".join(bound.reasons) or "no detection fields"
        else:
            rules.append(rule)
    return rules, rejected


def validate_rule_structure(rule: dict) -> list[str]:
    """Structural validation of a generated Sigma rule (FR-17's own
    check; sigma-cli validation itself is FR-19).

    Returns a list of problems; empty means the rule is well-formed:
    all required fields present, detection has a non-empty selection
    and a condition, level and tags valid, logsource has category and
    product, and the rule round-trips through YAML.
    """
    problems: list[str] = []
    for name in _REQUIRED_FIELDS:
        if name not in rule or rule[name] in (None, "", [], {}):
            problems.append(f"missing or empty required field: {name}")
    if rule.get("level") not in _LEVELS:
        problems.append(f"invalid level: {rule.get('level')!r}")
    logsource = rule.get("logsource") or {}
    if not logsource.get("category") or not logsource.get("product"):
        problems.append("logsource needs category and product")
    detection = rule.get("detection") or {}
    selection = detection.get("selection")
    if not isinstance(selection, dict) or not selection:
        problems.append("detection needs a non-empty selection")
    if not detection.get("condition"):
        problems.append("detection needs a condition")
    tags = rule.get("tags") or []
    if not any(str(tag).startswith("attack.") for tag in tags):
        problems.append("tags need at least one attack.* tag")
    try:
        uuid.UUID(str(rule.get("id", "")))
    except (ValueError, AttributeError, TypeError):
        problems.append("id is not a valid UUID")
    try:
        parsed = yaml.safe_load(yaml.safe_dump(rule, sort_keys=False))
        if parsed != rule:
            problems.append("rule does not round-trip through YAML")
    except yaml.YAMLError as exc:
        problems.append(f"rule is not valid YAML: {exc}")
    return problems


def rule_to_yaml(rule: dict) -> str:
    return yaml.safe_dump(rule, sort_keys=False)
