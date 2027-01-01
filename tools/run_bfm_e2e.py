"""End-to-end BFM -> Sigma rule run on one real corpus report (FR-17).

Usage: python -m tools.run_bfm_e2e <report.pdf> [db.sqlite]

Runs extract -> technique map -> IOC extract -> build_bfm ->
synthesise_bfm_rules, validates every generated rule structurally,
and prints a summary. The report's age does not gate this path: BFM
synthesis models procedures, and these rules are validation of the
synthesis mechanics only -- deployment candidacy is FR-42's expiry
rule, not this script. No sigma-cli pass is claimed (FR-19, Week 3).
"""
from __future__ import annotations

import sys
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.attack import map_techniques  # noqa: E402
from app.bfm import build_bfm  # noqa: E402
from app.bfm_synthesis import (  # noqa: E402
    sigma_cli_available,
    synthesise_bfm_rules,
    validate_rule_structure,
)
from app.db import connect, save_bfms, save_report  # noqa: E402
from app.ingestion import extract_text  # noqa: E402
from app.ioc import extract_iocs  # noqa: E402


def main(argv: list[str]) -> int:
    pdf_path = Path(argv[1])
    pdf = pdf_path.read_bytes()
    report = extract_text(pdf)
    print(f"report: {pdf_path.name} sha256={report.sha256} pages={report.page_count} "
          f"sentences={len(report.sentences)}")
    mappings = map_techniques(report.sentences, sentence_pages=report.sentence_pages)
    print(f"technique mappings: {len(mappings)}")
    iocs = extract_iocs(report.sentences, report.sentence_pages)
    print(f"IOCs: {len(iocs)}")
    bfms = build_bfm(report, mappings, iocs)
    print(f"BFMs built: {len(bfms)}")
    rules, rejected = synthesise_bfm_rules(bfms)
    print(f"rules synthesised: {len(rules)}  rejected: {len(rejected)}")
    problems = 0
    for rule in rules:
        issues = validate_rule_structure(rule)
        problems += len(issues)
        print(f"  - {rule['title']} [{rule['logsource']['category']}] "
              f"level={rule['level']} tags={rule['tags']} "
              f"detection={rule['detection']['selection']}")
        for issue in issues:
            print(f"    PROBLEM: {issue}")
    for bfm_id, reason in list(rejected.items())[:10]:
        print(f"  rejected {bfm_id[:36]}...: {reason[:160]}")
    if len(rejected) > 10:
        print(f"  ... and {len(rejected) - 10} more rejections")
    print(f"structural problems: {problems}")
    print(f"sigma-cli available: {sigma_cli_available()} "
          f"(FR-19 owns sigma-cli validation; no sigma-cli pass claimed)")
    if len(argv) > 2:
        db_path = Path(argv[2])
        with closing(connect(db_path)) as conn:
            report_id = save_report(conn, pdf_path.name, report, iocs, mappings, [])
            save_bfms(conn, report_id, bfms)
        print(f"saved report_id={report_id} with {len(bfms)} BFMs to {db_path}")
    return 0 if problems == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
