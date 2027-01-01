"""Generalisation operator (FR-15, SRS v1.4).

Replaces literal tokens with parameterised or categorical constraints
without inventing facts: every transform only widens something the
report actually observed (a wildcard, a placeholder, a broader class),
never adds a token, path, flag or port the report did not name.

Per-kind behaviour:
  * process.command_line_token -- known flags are already the general
    constraint ("command line contains -enc"); unchanged.
  * process.command_line -- value tokens in the token list become
    "<value>"; flags, "<base64>" and "<hex>" markers are kept.
  * file.path -- an exact path is parameterised (drive stripped, user
    masked, basename -> *.ext); an already-parameterised path is
    widened one directory level (the segment before the basename
    becomes "*"). Stays parameterised: a path pattern is not a class.
  * registry.key -- volatile segments (version numbers, SIDs) become
    "*"; otherwise unchanged.
  * registry.value -- literal -> parameterised: the TargetObject|contains
    match on the observed value name is the parameterised form.
  * categorical facts (image, file.name, obfuscation marker, port) --
    already general; unchanged.
  * literal IOC facts (image.hash, network.destination_ip) -- never
    selected for behavioural detection, and a hash / IP cannot be
    generalised without inventing a range; unchanged.

The operator is idempotent: generalising a generalised fact returns
the same value. It reads facts only; it never re-parses text (R7).
"""
from __future__ import annotations

import re

from .bfm import BehaviouralFact, _generalise_path

_FLAG_TOKEN = re.compile(r"^[-/][A-Za-z][A-Za-z0-9_-]*$")
_PLACEHOLDERS = {"<base64>", "<hex>", "<value>"}
_VERSION_SEGMENT = re.compile(r"^\d+(\.\d+)+$")
_SID_SEGMENT = re.compile(r"^S-\d+(-\d+)+$", re.I)

# specificity ladder: literal -> parameterised -> categorical.
_NEXT_LEVEL = {"literal": "parameterised", "parameterised": "categorical",
               "categorical": "categorical"}


def _raise(fact: BehaviouralFact, value, *, widened: bool) -> BehaviouralFact:
    """A new fact with the generalised value.

    The specificity level rises only when the transform actually
    broadens the constraint class; widening an already-parameterised
    pattern (a broader wildcard) keeps the parameterised level.
    """
    specificity = fact.specificity
    if widened and fact.specificity == "literal":
        specificity = "parameterised"
    return BehaviouralFact(
        kind=fact.kind, sigma_field=fact.sigma_field, value=value,
        specificity=specificity, confidence=fact.confidence,
        source_sentence=fact.source_sentence, source_page=fact.source_page)


def generalise_fact(fact: BehaviouralFact) -> BehaviouralFact:
    if fact.kind == "process.command_line" and isinstance(fact.value, dict):
        tokens = fact.value.get("tokens", [])
        generalised = [
            token if _FLAG_TOKEN.match(token) or token in _PLACEHOLDERS
            or token.lower().endswith((".exe", ".dll", ".ps1", ".bat", ".vbs", ".scr"))
            else "<value>"
            for token in tokens
        ]
        changed = generalised != tokens
        return _raise(fact, {"tokens": generalised}, widened=changed)

    if fact.kind == "file.path" and isinstance(fact.value, str):
        value = fact.value
        if "*" not in value:
            return _raise(fact, _generalise_path(value), widened=True)
        head, sep, tail = value.rpartition("\\")
        segments = head.split("\\") if head else []
        if len(segments) >= 2 and segments[-1] != "*":
            segments[-1] = "*"
            widened = "\\".join(segments) + sep + tail
            return _raise(fact, widened, widened=True)
        return fact

    if fact.kind == "registry.key" and isinstance(fact.value, str):
        segments = fact.value.split("\\")
        generalised = ["*" if _VERSION_SEGMENT.match(seg) or _SID_SEGMENT.match(seg)
                       else seg for seg in segments]
        if generalised != segments:
            return _raise(fact, "\\".join(generalised), widened=True)
        return fact

    if fact.kind == "registry.value":
        # The contains-match on the observed value name IS the
        # parameterised form; the level rises, the value does not change.
        if fact.specificity == "literal":
            return _raise(fact, fact.value, widened=True)
        return fact

    # Everything else is already general (categorical facts, known flags,
    # literal IOC facts) and is returned unchanged.
    return fact


def generalise_selection(selection: list[BehaviouralFact]) -> list[BehaviouralFact]:
    """Generalise each selected fact, preserving order."""
    return [generalise_fact(fact) for fact in selection]
