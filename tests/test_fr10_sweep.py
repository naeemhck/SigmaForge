"""FR-10 tests: the sweep harness measures precision/recall/F1 across
thresholds, freezes the F1-optimal threshold that meets the precision >= 0.75
/ recall >= 0.60 gate, and refuses to run without dev-set labels (the sweep
run itself is blocked until the five-report dev set is dual-annotated)."""
from __future__ import annotations

import json

from app.attack import load_threshold
from app.sweep import evaluate, load_labels, main, sweep, write_threshold

# Fixture sentences written against the frozen thirty-technique dictionary
# (app/techniques.json). Gold sets match what the dictionary predicts at the
# low thresholds, so the gate passes and the sweep has a real optimum to find.
FIXTURE = {"reports": [{"report_id": "dev-1", "sentences": [
    {"text": "The loader creates a Run key to run PowerShell and load shellcode.",
     "techniques": ["T1059", "T1547"]},
    {"text": "The malware used certutil to download a second stage.",
     "techniques": ["T1105"]},
    {"text": "The attacker encrypted files and left a ransom note.",
     "techniques": ["T1486"]},
    {"text": "The implant used Mimikatz to dump credentials from LSASS.",
     "techniques": ["T1003"]},
    {"text": "The binary used process injection to hide in explorer.",
     "techniques": ["T1055"]},
    {"text": "The script used PowerShell to enumerate running processes with Get-Process.",
     "techniques": ["T1059", "T1057"]},
    {"text": "The user opened the quarterly report in Excel.",
     "techniques": []},
    {"text": "The actor renamed the binary to spoof a system file.",
     "techniques": ["T1036"]},
]}]}

GATE_FAILING = {"reports": [{"report_id": "dev-2", "sentences": [
    {"text": "The loader creates a Run key to run PowerShell.",
     "techniques": ["T9999.999"]},
]}]}


def write_labels(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_evaluate_measures_precision_recall():
    sentences = [{"text": s["text"], "techniques": set(s["techniques"])}
                 for r in FIXTURE["reports"] for s in r["sentences"]]
    result = evaluate(sentences, 0.55)
    assert result["precision"] >= 0.75 and result["recall"] >= 0.60
    assert result["tp"] > 0 and result["fp"] == 0
    higher = evaluate(sentences, 0.85)
    assert higher["recall"] <= result["recall"], "a higher threshold cannot recall more"


def test_sweep_finds_gated_optimum_and_freezes_it(tmp_path):
    labels = write_labels(tmp_path, "labels.json", FIXTURE)
    sentences = load_labels(labels)
    assert len(sentences) == 8
    result = sweep(sentences)
    assert [r["threshold"] for r in result["results"]] == [round(0.30 + 0.05 * i, 2) for i in range(14)]
    best = result["best"]
    assert best["gate_met"] is True
    assert best["precision"] >= 0.75 and best["recall"] >= 0.60
    assert 0.30 <= best["threshold"] <= 0.95
    out = tmp_path / "threshold.json"
    write_threshold(out, result, manifest="docs/development-manifest.json")
    frozen = json.loads(out.read_text())
    assert frozen["threshold"] == best["threshold"]
    assert frozen["dev_manifest"] == "docs/development-manifest.json"
    assert load_threshold(out) == best["threshold"]


def test_sweep_cli_end_to_end(tmp_path):
    labels = write_labels(tmp_path, "labels.json", FIXTURE)
    out = tmp_path / "threshold.json"
    assert main(["--labels", str(labels), "--manifest", "docs/development-manifest.json",
                 "--out", str(out)]) == 0
    assert json.loads(out.read_text())["threshold"] == load_threshold(out)


def test_sweep_blocked_without_labels(tmp_path, capsys):
    assert main(["--labels", str(tmp_path / "missing.json")]) == 2
    assert "BLOCKED" in capsys.readouterr().err
    assert not (tmp_path / "threshold.json").exists()


def test_sweep_gate_failure_writes_nothing(tmp_path, capsys):
    labels = write_labels(tmp_path, "labels.json", GATE_FAILING)
    out = tmp_path / "threshold.json"
    assert main(["--labels", str(labels), "--out", str(out)]) == 1
    assert "No threshold meets" in capsys.readouterr().err
    assert not out.exists()


def test_load_threshold_defaults(tmp_path):
    assert load_threshold(tmp_path / "missing.json") == 0.5
    bad = tmp_path / "bad.json"
    bad.write_text('{"threshold": "not a number"}', encoding="utf-8")
    assert load_threshold(bad) == 0.5
    out_of_range = tmp_path / "range.json"
    out_of_range.write_text('{"threshold": 1.5}', encoding="utf-8")
    assert load_threshold(out_of_range) == 0.5
    good = tmp_path / "good.json"
    good.write_text('{"threshold": 0.65}', encoding="utf-8")
    assert load_threshold(good) == 0.65
