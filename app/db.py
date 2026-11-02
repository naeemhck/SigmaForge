"""SQLite persistence (FR-4, FR-7, FR-12). Stdlib sqlite3 only, so the
30% milestone runs without a database server. Tables mirror the SRS
conceptual model at ingestion/evidence level: reports, IOCs, mappings,
generated rules."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  filename TEXT, sha256 TEXT, page_count INTEGER,
  text_length INTEGER, status TEXT
);
CREATE TABLE IF NOT EXISTS iocs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_id INTEGER,
  type TEXT, value TEXT, confidence REAL, context TEXT,
  UNIQUE(report_id, type, value)
);
CREATE TABLE IF NOT EXISTS techniques (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_id INTEGER,
  technique_id TEXT, technique_name TEXT, confidence REAL,
  method TEXT, source_sentence TEXT
);
CREATE TABLE IF NOT EXISTS rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_id INTEGER,
  title TEXT, rule_yaml TEXT, rule_class TEXT
);
"""

def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)
    return conn

def save_report(conn, filename, extracted, iocs, techniques, rules) -> int:
    cur = conn.execute(
        "INSERT INTO reports (filename, sha256, page_count, text_length, status)"
        " VALUES (?,?,?,?,?)",
        (filename, extracted.sha256, extracted.page_count, len(extracted.text), "processed"))
    report_id = cur.lastrowid
    for i in iocs:
        conn.execute(
            "INSERT OR IGNORE INTO iocs (report_id, type, value, confidence, context)"
            " VALUES (?,?,?,?,?)", (report_id, i.type, i.value, i.confidence, i.context))
    for t in techniques:
        conn.execute(
            "INSERT INTO techniques (report_id, technique_id, technique_name, confidence, method, source_sentence)"
            " VALUES (?,?,?,?,?,?)",
            (report_id, t.technique_id, t.technique_name, t.confidence, t.method, t.source_sentence))
    for r in rules:
        import yaml
        conn.execute(
            "INSERT INTO rules (report_id, title, rule_yaml, rule_class) VALUES (?,?,?,?)",
            (report_id, r["title"], yaml.safe_dump(r, sort_keys=False), "ioc_based"))
    conn.commit()
    return report_id
