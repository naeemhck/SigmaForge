"""Corpus layout spot-check (FR-3, business rule: >= 90% of evaluation
reports verified by manual spot-check).

For every report in the two manifests, load the local PDF bytes (which
must match the manifest's pinned SHA-256), extract with the production
PyMuPDF path, and record metrics plus text samples. The samples are for
a human to read: this script measures, it does not judge. Verdicts go in
docs/extraction-spotcheck-YYYY-MM-DD.md next to the samples.

Usage: python tools/spotcheck_extraction.py --pdf-dir /tmp/fr1_probe
       --out docs/extraction-spotcheck-2026-12-31.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.ingestion import extract_text

NOISE_LEFT = re.compile(
    r"(?i)\bpage \d+(?: of \d+)?\b|table of contents|^\s*contents\s*$|"
    r"\.{3,}\s*\d+\s*$|^(?:figure|table) \d+[:.]", re.M)


def check_one(pdf_path: Path, manifest_entry: dict) -> dict:
    data = pdf_path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    pinned = digest == manifest_entry["sha256"]
    started = time.perf_counter()
    try:
        report = extract_text(data)
    except Exception as exc:  # noqa: BLE001 - spot-check records failures
        return {"filename": pdf_path.name, "pinned_sha256": pinned,
                "error": f"{type(exc).__name__}: {exc}",
                "seconds": round(time.perf_counter() - started, 2)}
    seconds = time.perf_counter() - started
    sentences = report.sentences
    mid = len(sentences) // 2
    samples = {
        "first": sentences[:3],
        "middle": sentences[max(0, mid - 1):mid + 2],
        "last": sentences[-2:],
    }
    noise_hits = NOISE_LEFT.findall(report.text)
    return {
        "filename": pdf_path.name,
        "title": manifest_entry.get("title"),
        "source": manifest_entry.get("source"),
        "pinned_sha256": pinned,
        "pages": report.page_count,
        "paragraphs": len(report.paragraphs),
        "sentences": len(sentences),
        "chars": len(report.text),
        "seconds": round(seconds, 2),
        "noise_markers_in_extracted_text": len(noise_hits),
        "samples": samples,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pdf-dir", type=Path, required=True)
    parser.add_argument("--manifests", nargs=2, type=Path,
                        default=[Path("corpus/evaluation_manifest.json"),
                                 Path("corpus/development_manifest.json")])
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    results = []
    for manifest_path in args.manifests:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        group = "evaluation" if "evaluation" in manifest_path.name else "development"
        for entry in manifest:
            pdf_path = args.pdf_dir / entry["filename"]
            if not pdf_path.exists():
                results.append({"filename": entry["filename"], "group": group,
                                "error": "local PDF copy missing"})
                continue
            result = check_one(pdf_path, entry)
            result["group"] = group
            results.append(result)
            status = result.get("error") or (
                f"{result['pages']}pp {result['sentences']} sentences "
                f"{result['noise_markers_in_extracted_text']} noise markers")
            print(f"{group:11s} {result['filename'][:50]:50s} {status}")
    args.out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    ok = [r for r in results if "error" not in r]
    print(f"\nextracted {len(ok)}/{len(results)}; "
          f"pinned SHA-256 matched on {sum(r.get('pinned_sha256', False) for r in results)}/{len(results)}")


if __name__ == "__main__":
    main()
