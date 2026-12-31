"""Confidence-threshold sweep (FR-10).

Sweeps the technique-mapping confidence threshold over a dual-annotated
five-report development set (disjoint from the fifteen evaluation reports,
frozen before the sweep) and writes the F1-optimal threshold that meets the
precision >= 0.75 / recall >= 0.60 gate to app/threshold.json.

The sweep RUN is currently blocked: the development-set dual annotation is
not done (confirmed by Naeem, no timing). This module is the harness only;
it refuses to run without a labels file and never invents annotations.
Run it again once the annotations exist:

    python -m app.sweep --labels docs/dev-set-labels.json --manifest docs/development-manifest.json

Labels file format (JSON):
    {"reports": [{"report_id": "apt-2023-01", "sentences": [
        {"text": "...", "techniques": ["T1059.001"]}]}]}

Note: FR-9/FR-10 targets are the frozen thirty techniques
(app/techniques.json): ranks 1-15 are the MITRE CTID Sightings Ecosystem
v2.0 published top 15, ranks 16-30 the next most-observed techniques in
the same public dataset (see tools/build_techniques.py). The sweep
measures precision/recall over the techniques present in the labels and
records that count in the threshold file.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .attack import load_threshold, map_techniques

ROOT = Path(__file__).resolve().parent
DEFAULT_THRESHOLD_PATH = ROOT / "threshold.json"

MIN_PRECISION = 0.75
MIN_RECALL = 0.60
THRESHOLDS = [round(0.30 + 0.05 * i, 2) for i in range(14)]  # 0.30 .. 0.95


def load_labels(path: Path) -> list[dict]:
    """Load dev-set labels: a flat list of {text, techniques} sentences."""
    data = json.loads(path.read_text(encoding="utf-8"))
    sentences = []
    for report in data.get("reports", []):
        for item in report.get("sentences", []):
            sentences.append({"text": item["text"],
                              "techniques": set(item.get("techniques") or [])})
    if not sentences:
        raise ValueError(f"No labelled sentences in {path}")
    return sentences


def evaluate(sentences: list[dict], threshold: float) -> dict:
    """Micro-averaged precision/recall/F1 of map_techniques at one threshold."""
    tp = fp = fn = 0
    for item in sentences:
        predicted = {m.technique_id for m in map_techniques([item["text"]], threshold=threshold)}
        gold = item["techniques"]
        tp += len(predicted & gold)
        fp += len(predicted - gold)
        fn += len(gold - predicted)
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"threshold": threshold, "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(f1, 4), "tp": tp, "fp": fp, "fn": fn}


def sweep(sentences: list[dict], *, min_precision=MIN_PRECISION, min_recall=MIN_RECALL,
          thresholds=THRESHOLDS) -> dict:
    """Sweep thresholds; return the F1-optimal result meeting the gate, or the
    best result with gate_met=False when no threshold satisfies it."""
    results = [evaluate(sentences, t) for t in thresholds]
    passing = [r for r in results if r["precision"] >= min_precision and r["recall"] >= min_recall]
    best = max(passing, key=lambda r: (r["f1"], -r["threshold"])) if passing else max(results, key=lambda r: r["f1"])
    best["gate_met"] = bool(passing)
    best["target_techniques"] = len({t for item in sentences for t in item["techniques"]})
    best["sentences"] = len(sentences)
    return {"results": results, "best": best}


def write_threshold(path: Path, result: dict, *, manifest=None) -> None:
    best = result["best"]
    payload = {"threshold": best["threshold"], "precision": best["precision"],
               "recall": best["recall"], "f1": best["f1"],
               "target_techniques": best["target_techniques"],
               "sentences": best["sentences"],
               "min_precision": MIN_PRECISION, "min_recall": MIN_RECALL,
               "dev_manifest": manifest}
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--labels", required=True, help="Dev-set labels JSON (see module docstring).")
    parser.add_argument("--manifest", help="Development manifest the labels were drawn from.")
    parser.add_argument("--out", default=str(DEFAULT_THRESHOLD_PATH), help="Where to write the frozen threshold.")
    args = parser.parse_args(argv)
    labels_path = Path(args.labels)
    if not labels_path.exists():
        print(f"BLOCKED: dev-set labels not found at {labels_path}. The five-report "
              "development set has not been dual-annotated yet, so the sweep cannot run.",
              file=sys.stderr)
        return 2
    try:
        sentences = load_labels(labels_path)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot use labels file {labels_path}: {exc}", file=sys.stderr)
        return 2
    result = sweep(sentences)
    best = result["best"]
    if not best["gate_met"]:
        print(f"No threshold meets precision >= {MIN_PRECISION} and recall >= {MIN_RECALL} "
              f"(best F1 {best['f1']} at threshold {best['threshold']}: "
              f"precision {best['precision']}, recall {best['recall']}). "
              "No threshold file written.", file=sys.stderr)
        return 1
    write_threshold(Path(args.out), result, manifest=args.manifest)
    print(f"Frozen threshold {best['threshold']} written to {args.out} "
          f"(precision {best['precision']}, recall {best['recall']}, F1 {best['f1']}, "
          f"{best['target_techniques']} target techniques, {best['sentences']} sentences).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
