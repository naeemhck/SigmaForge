# Week 2 synthesis notes (FR-13 to FR-17, Jan 1, 2027)

## End-to-end run on a real report (FR-17)

Report: Mandiant APT1 (corpus evaluation manifest, SHA-256
`1b3f3823efbf29735c351791998505a39d8807b0c3599ce1e8c1d5b0fab9843c`,
verified against the manifest). Run with
`python -m tools.run_bfm_e2e /tmp/apt1.pdf` (the PDF itself is not
stored in the repo; re-download from the manifest URL to repeat).

- 76 pages, 1,367 sentences, 96 technique mappings, 200 IOCs.
- 96 BFMs built, 15 facts total (sparse by design; APT1's prose is
  mostly high-level and rarely names a concrete command line, flag or
  path -- most mapped sentences yield an empty BFM).
- 2 rules synthesised, 0 structural problems
  (`validate_rule_structure` clean on both):
  - Obfuscated Files or Information, Base64 Encoded Command (T1027,
    level low, `CommandLine|re: [A-Za-z0-9+/]{40,}={0,2}`).
  - Obfuscated Files or Information, Encoded Command (T1027, level
    low, `CommandLine|contains: -enc`).
- 94 rejections: mostly empty selections (no observable facts in the
  procedure sentence), the rest bound rejections (e.g. a lone
  `cmd.exe` image fact at selectivity 0.005).

## Calibration: SYNTHETIC, not lab (FR-16)

The Wazuh lab is not up (runs on Zohaib's PC, his step after finals,
terminals end Jan 16, 2027), so FR-16 calibrates against the synthetic
set in `app/cost_model.py` (`source="synthetic"`,
`needs_recalibration=True`). Every rule description states the
calibration source. Re-calibrate with `from_lab_capture()` when the
real calibration capture lands; the synthetic set is then retired.

## sigma-cli: NOT installed here (FR-17 business rule)

sigma-cli is not installed in this environment
(`sigma_cli_available()` is False), so the >=95% sigma-cli business
rule was NOT measured and no sigma-cli pass is claimed. Rules are
validated structurally (`validate_rule_structure`: required fields,
well-formed detection, YAML round-trip) and 0 problems were found on
the APT1 run. Full sigma-cli validation is FR-19 (Week 3).

## Known limitations (recorded, not worked around)

- A network-only BFM with a single port fact cannot pass the FR-16
  bound (port 443 selectivity 0.35), so it yields no rule; the
  literal IP is never selected (FR-18 routes it). Network rules need
  a conjunction of network facts that does not exist in the current
  catalogue.
- Single-fact rules (level low) are synthesised when they pass the
  bound (e.g. the two T1027 rules above); they are weak detectors and
  are labelled as such by their level.
- BFM yield on narrative prose is low: APT1 produced 15 facts from
  96 mappings. That is the design (R2: never invent a fact), not a
  bug -- but it bounds how many behavioural rules any report yields.
