"""Field-selection policy (FR-14, SRS v1.4).

Selects a minimal set of BFM fields for detection under the
specificity-generality trade-off, robust to variant transformations:

  * binary renaming      -- an Image|endswith fact breaks when the binary
    is renamed, so image facts are dropped whenever a rename-invariant
    fact (command-line token, obfuscation marker) captures the same
    behaviour;
  * command-line syntax changes -- literal flag tokens are fragile to
    re-spelling, so a parameterised / categorical marker is preferred
    over a bare literal token when both describe the same behaviour;
  * parent-process substitution -- a ParentImage fact breaks when the
    parent changes, so it is selected only when nothing else anchors
    the process behaviour.

Rules, applied in order:
  1. Only facts on the BFM's own log source are selectable: one Sigma
     rule has one log source, so a process_creation BFM never selects
     a registry fact (and vice versa).
  2. Context-only facts (no Sigma field) are never selected.
  3. Literal IOC facts (image.hash, network.destination_ip) are never
     selected for behavioural detection; FR-18 routes them.
  4. At most one fact per Sigma field: within a field keep the most
     robust (categorical > parameterised > literal, then confidence).
  5. Rename-fragile image facts are dropped when a command-line token
     or obfuscation marker is selected.
  6. A parent-image fact is dropped when any other process fact is
     selected (the parent is the least robust anchor).

Reads the BFM only; never re-parses procedure text (R7).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .bfm import CATALOGUE, IOC_FACT_KINDS, BehaviouralFact, BehaviouralFactModel

_SPECIFICITY_RANK = {"literal": 1, "parameterised": 2, "categorical": 3}

# Sigma fields whose values break when the adversary renames the binary.
_RENAME_FRAGILE_FIELDS = {"Image|endswith"}

# Log source of each Sigma field, for rule 1. The BFM catalogue already
# fixes one log source per kind; this table maps fields back to it.
_FIELD_LOGSOURCE = {
    "Image|endswith": "process_creation",
    "ParentImage|endswith": "process_creation",
    "CommandLine": "process_creation",
    "CommandLine|contains": "process_creation",
    "TargetFilename": "process_creation",
    "TargetObject": "registry_event",
    "TargetObject|contains": "registry_event",
    "DestinationIp": "network_connection",
    "DestinationPort": "network_connection",
    "Hashes|contains": "process_creation",
}


@dataclass
class FieldSelection:
    """The policy outcome for one BFM."""
    selected: list[BehaviouralFact] = field(default_factory=list)
    dropped: list[tuple[BehaviouralFact, str]] = field(default_factory=list)
    rationale: str = ""

    def robustness(self) -> dict[str, bool]:
        """Variant-transformation verdicts for the selected set.

        binary_renaming: survives when no selected fact names a binary
          by its image path (Image|endswith).
        cli_syntax_change: survives when the selection carries a
          parameterised / categorical command-line fact (marker or
          parameterised token), not a bare literal flag alone.
        parent_substitution: survives when no ParentImage fact is
          selected.
        """
        fields = {fact.sigma_field for fact in self.selected}
        kinds = {fact.kind for fact in self.selected}
        cli = [fact for fact in self.selected
               if fact.kind in ("process.command_line_token", "process.obfuscation_marker")]
        return {
            "binary_renaming": "Image|endswith" not in fields,
            "cli_syntax_change": any(
                fact.specificity in ("parameterised", "categorical") for fact in cli),
            "parent_substitution": "process.parent_image" not in kinds,
        }


def select_fields(bfm: BehaviouralFactModel) -> FieldSelection:
    selection = FieldSelection()
    dropped: list[tuple[BehaviouralFact, str]] = []
    candidates: list[BehaviouralFact] = []
    for fact in bfm.selectable_fields():
        # Rule 1: one log source per rule.
        if _FIELD_LOGSOURCE.get(fact.sigma_field) != bfm.logsource:
            dropped.append((fact, f"fact is on a different log source ({fact.sigma_field}) "
                                  f"than the BFM logsource {bfm.logsource}"))
            continue
        # Rule 3: literal IOC facts are routed by FR-18, not selected here.
        if fact.kind in IOC_FACT_KINDS:
            dropped.append((fact, "literal IOC fact: kept in the BFM for FR-18 "
                                  "classification/routing, not behavioural detection"))
            continue
        candidates.append(fact)
    if not candidates:
        selection.dropped = dropped
        selection.rationale = "no selectable behavioural facts in this BFM"
        return selection

    # Rule 4: one fact per Sigma field, most robust wins.
    by_field: dict[str, BehaviouralFact] = {}
    for fact in candidates:
        current = by_field.get(fact.sigma_field)
        if current is None:
            by_field[fact.sigma_field] = fact
            continue
        rank = (_SPECIFICITY_RANK[fact.specificity], fact.confidence)
        current_rank = (_SPECIFICITY_RANK[current.specificity], current.confidence)
        if rank > current_rank:
            dropped.append((current, f"same Sigma field {fact.sigma_field}: "
                                    f"{fact.kind} ({fact.specificity}) is more robust"))
            by_field[fact.sigma_field] = fact
        else:
            dropped.append((fact, f"same Sigma field {fact.sigma_field}: "
                                  f"{current.kind} ({current.specificity}) is more robust"))
    selected = list(by_field.values())

    # Rule 5: drop rename-fragile image facts when a rename-invariant
    # command-line fact captures the behaviour.
    has_cli_anchor = any(fact.kind in ("process.command_line_token",
                                       "process.obfuscation_marker",
                                       "process.command_line")
                         for fact in selected)
    if has_cli_anchor:
        kept: list[BehaviouralFact] = []
        for fact in selected:
            if fact.sigma_field in _RENAME_FRAGILE_FIELDS:
                dropped.append((fact, "rename-fragile Image fact dropped: behaviour "
                                      "is already captured by a rename-invariant "
                                      "command-line fact"))
            else:
                kept.append(fact)
        selected = kept

    # Rule 6: drop the parent anchor when any other process fact is selected.
    if any(fact.kind == "process.parent_image" for fact in selected):
        others = [fact for fact in selected if fact.kind != "process.parent_image"]
        process_others = [fact for fact in others
                          if fact.kind.startswith("process.")
                          or fact.kind in ("file.name", "image.name")]
        if process_others:
            parent = next(fact for fact in selected
                          if fact.kind == "process.parent_image")
            dropped.append((parent, "parent-process fact dropped: parent substitution "
                                    "breaks it, and another process fact anchors "
                                    "the behaviour"))
            selected = others

    # Deterministic order: catalogue order, then value.
    catalogue_order = list(CATALOGUE)
    selected.sort(key=lambda fact: (catalogue_order.index(fact.kind), str(fact.value)))
    selection.selected = selected
    selection.dropped = dropped
    selection.rationale = (
        f"selected {len(selected)} of {len(bfm.facts)} BFM facts: "
        f"one per Sigma field, most robust wins, rename-fragile image and "
        f"parent facts dropped when a stronger anchor exists")
    return selection
