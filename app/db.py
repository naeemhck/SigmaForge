"""SQLite persistence with a migration from the uploaded repository schema."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  filename TEXT, sha256 TEXT, page_count INTEGER, text_length INTEGER, status TEXT
);
CREATE TABLE IF NOT EXISTS iocs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_id INTEGER REFERENCES reports(id),
  type TEXT, value TEXT, confidence REAL, context TEXT,
  UNIQUE(report_id, type, value)
);
CREATE TABLE IF NOT EXISTS techniques (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_id INTEGER REFERENCES reports(id),
  technique_id TEXT, technique_name TEXT, confidence REAL,
  method TEXT, source_sentence TEXT
);
CREATE TABLE IF NOT EXISTS rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_id INTEGER REFERENCES reports(id),
  title TEXT, rule_yaml TEXT, rule_class TEXT
);
CREATE TABLE IF NOT EXISTS canonical_iocs (
  id INTEGER PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL,
  UNIQUE(type, value)
);
CREATE TABLE IF NOT EXISTS ioc_evidence (
  id INTEGER PRIMARY KEY,
  indicator_id INTEGER NOT NULL REFERENCES canonical_iocs(id),
  report_id INTEGER NOT NULL REFERENCES reports(id),
  original TEXT NOT NULL, context TEXT NOT NULL, confidence REAL NOT NULL,
  page INTEGER
);
CREATE INDEX IF NOT EXISTS ix_evidence_report_indicator ON ioc_evidence(report_id, indicator_id);
CREATE INDEX IF NOT EXISTS ix_technique_report ON techniques(report_id);
CREATE INDEX IF NOT EXISTS ix_rule_report ON rules(report_id);
"""
_REPORT_COLUMNS = {
    "extracted_text": "TEXT",
    "paragraphs_json": "TEXT",
    "source_url": "TEXT",
    "publication_date": "TEXT",
    "threat_actor": "TEXT",
}


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version < 1:
            conn.executescript(_SCHEMA)
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                columns = {row["name"] for row in conn.execute("PRAGMA table_info(reports)")}
                for name, kind in _REPORT_COLUMNS.items():
                    if name not in columns:
                        conn.execute(f"ALTER TABLE reports ADD COLUMN {name} {kind}")
                if "source_page" not in {row["name"] for row in conn.execute("PRAGMA table_info(techniques)")}:
                    conn.execute("ALTER TABLE techniques ADD COLUMN source_page INTEGER")
                conn.execute("INSERT OR IGNORE INTO canonical_iocs(type,value) SELECT type,value FROM iocs")
                conn.execute("""INSERT INTO ioc_evidence(indicator_id,report_id,original,context,confidence,page)
                                SELECT c.id,i.report_id,i.value,coalesce(i.context,''),i.confidence,NULL
                                FROM iocs i JOIN canonical_iocs c ON c.type=i.type AND c.value=i.value
                                WHERE NOT EXISTS (SELECT 1 FROM ioc_evidence e WHERE e.report_id=i.report_id AND e.indicator_id=c.id)""")
                conn.execute("PRAGMA user_version = 1")
            version = 1
        if version < 2:
            conn.executescript("""
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_id INTEGER REFERENCES reports(id),
  filename TEXT NOT NULL, status TEXT NOT NULL, progress INTEGER NOT NULL DEFAULT 0,
  stage TEXT NOT NULL DEFAULT 'queued', error TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS ix_jobs_status_created ON jobs(status, created_at);
""")
            with conn:
                conn.execute("PRAGMA user_version = 2")
            version = 2
        if version < 3:
            conn.executescript("""
CREATE TABLE IF NOT EXISTS analyst_decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_id INTEGER NOT NULL REFERENCES reports(id),
  rule_id TEXT, rule_title TEXT, decision TEXT NOT NULL, comment TEXT NOT NULL DEFAULT '',
  analyst TEXT NOT NULL DEFAULT 'analyst',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS ix_decisions_report ON analyst_decisions(report_id, created_at);
""")
            with conn:
                conn.execute("PRAGMA user_version = 3")
            version = 3
        if version < 4:
            conn.executescript("""
CREATE TABLE IF NOT EXISTS procedure_variants (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, technique_id TEXT,
  kind TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'draft', content TEXT NOT NULL DEFAULT '',
  author TEXT NOT NULL DEFAULT 'analyst',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
  locked_at TEXT
);
CREATE TABLE IF NOT EXISTS variant_access_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, variant_id INTEGER NOT NULL REFERENCES procedure_variants(id),
  purpose TEXT NOT NULL, allowed INTEGER NOT NULL, accessed_by TEXT NOT NULL DEFAULT 'analyst',
  accessed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS ix_variants_kind_status ON procedure_variants(kind, status);
""")
            with conn:
                conn.execute("PRAGMA user_version = 4")
            version = 4
        if version < 5:
            # FR-13: Behavioural Fact Model storage (BFM schema proposal SS7).
            conn.executescript("""
CREATE TABLE IF NOT EXISTS bfms (
  bfm_id TEXT PRIMARY KEY, report_id INTEGER REFERENCES reports(id),
  technique_id TEXT, technique_name TEXT, source_sentence TEXT,
  source_page INTEGER, logsource TEXT, schema_version TEXT,
  bfm_json TEXT, built_at TEXT
);
CREATE TABLE IF NOT EXISTS bfm_facts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, bfm_id TEXT NOT NULL REFERENCES bfms(bfm_id),
  kind TEXT, sigma_field TEXT, value TEXT, specificity TEXT, confidence REAL,
  source_sentence TEXT, source_page INTEGER
);
CREATE INDEX IF NOT EXISTS ix_bfms_report ON bfms(report_id);
CREATE INDEX IF NOT EXISTS ix_bfm_facts_bfm ON bfm_facts(bfm_id);
""")
            with conn:
                conn.execute("PRAGMA user_version = 5")
        return conn
    except Exception:
        conn.close()
        raise


def save_report(conn, filename, extracted, iocs, techniques, rules, *, source_url=None,
                publication_date=None, threat_actor=None) -> int:
    import yaml

    with conn:
        report_id = conn.execute(
            """INSERT INTO reports(filename,sha256,page_count,text_length,status,extracted_text,
                                   paragraphs_json,source_url,publication_date,threat_actor)
               VALUES(?,?,?,?,'processed',?,?,?,?,?)""",
            (filename, extracted.sha256, extracted.page_count, len(extracted.text), extracted.text,
             json.dumps(extracted.paragraphs, ensure_ascii=False), source_url, publication_date, threat_actor),
        ).lastrowid
        for indicator in iocs:
            conn.execute("INSERT OR IGNORE INTO canonical_iocs(type,value) VALUES(?,?)",
                         (indicator.type, indicator.value))
            indicator_id = conn.execute("SELECT id FROM canonical_iocs WHERE type=? AND value=?",
                                        (indicator.type, indicator.value)).fetchone()[0]
            conn.execute("INSERT INTO iocs(report_id,type,value,confidence,context) VALUES(?,?,?,?,?)",
                         (report_id, indicator.type, indicator.value, indicator.confidence, indicator.context))
            conn.executemany("""INSERT INTO ioc_evidence(indicator_id,report_id,original,context,confidence,page)
                                VALUES(?,?,?,?,?,?)""",
                             [(indicator_id, report_id, item.original, item.context, item.confidence, item.page)
                              for item in indicator.evidence])
        conn.executemany("""INSERT INTO techniques(report_id,technique_id,technique_name,confidence,method,source_sentence,source_page)
                            VALUES(?,?,?,?,?,?,?)""",
                         [(report_id,t.technique_id,t.technique_name,t.confidence,t.method,t.source_sentence,t.page)
                          for t in techniques])
        conn.executemany("INSERT INTO rules(report_id,title,rule_yaml,rule_class) VALUES(?,?,?,'ioc_based')",
                         [(report_id, rule["title"], yaml.safe_dump(rule, sort_keys=False)) for rule in rules])
    return report_id


def list_reports(conn, limit=50):
    return [dict(row) for row in conn.execute(
        "SELECT id,filename,sha256,page_count AS pages,status FROM reports ORDER BY id DESC LIMIT ?", (limit,))]


def read_report(conn, report_id):
    import yaml

    row = conn.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
    if row is None:
        return None
    evidence = {}
    for item in conn.execute("""SELECT e.indicator_id,e.original,e.context,e.confidence,e.page
                                FROM ioc_evidence e WHERE e.report_id=? ORDER BY e.id""", (report_id,)):
        detail = dict(item)
        evidence.setdefault(detail.pop("indicator_id"), []).append(detail)
    iocs = []
    for item in conn.execute("""SELECT c.id,i.type,i.value,i.confidence,i.context,
                                  (SELECT count(*) FROM ioc_evidence e WHERE e.indicator_id=c.id) AS occurrence_count,
                                  (SELECT count(DISTINCT report_id) FROM ioc_evidence e WHERE e.indicator_id=c.id) AS report_count
                                FROM iocs i JOIN canonical_iocs c ON c.type=i.type AND c.value=i.value
                                WHERE i.report_id=? ORDER BY i.type,i.confidence DESC,i.value""", (report_id,)):
        ioc = dict(item)
        ioc["evidence"] = evidence.get(ioc["id"], [])
        iocs.append(ioc)
    return {
        "id": row["id"], "filename": row["filename"], "sha256": row["sha256"],
        "pages": row["page_count"], "status": row["status"], "text": row["extracted_text"],
        "paragraphs": json.loads(row["paragraphs_json"] or "[]"),
        "metadata": {"source_url": row["source_url"], "publication_date": row["publication_date"],
                     "threat_actor": row["threat_actor"]},
        "iocs": iocs,
        "techniques": [dict(t) for t in conn.execute(
            """SELECT technique_id,technique_name,confidence,method,source_sentence,source_page
               FROM techniques WHERE report_id=? ORDER BY confidence DESC,technique_id""", (report_id,))],
        "rules": [rule_dict(t[0], t[1]) for t in conn.execute(
            "SELECT rule_yaml, rule_class FROM rules WHERE report_id=? ORDER BY id", (report_id,))],
    }


def rule_dict(rule_yaml_text, rule_class):
    """One stored Sigma rule: the parsed rule plus its raw YAML text and class,
    so the dashboard can show syntax-highlighted YAML (FR-31)."""
    import yaml

    rule = yaml.safe_load(rule_yaml_text)
    rule["yaml"] = rule_yaml_text
    rule["rule_class"] = rule_class
    return rule


def save_bfms(conn, report_id: int, bfms) -> None:
    """Persist Behavioural Fact Models for one report (FR-13).

    Re-serialises each BFM with the real report_id (build_bfm runs before
    the report row exists, so its report_id may be None). Rebuilding the
    same procedure yields the same bfm_id, so re-imports replace in place.
    """
    import json as _json

    from .bfm import BehaviouralFactModel

    with conn:
        for bfm in bfms:
            if not isinstance(bfm, BehaviouralFactModel):
                raise TypeError("save_bfms expects BehaviouralFactModel objects")
            bfm.report_id = report_id
            payload = bfm.to_json()
            conn.execute(
                """INSERT INTO bfms(bfm_id,report_id,technique_id,technique_name,source_sentence,
                                    source_page,logsource,schema_version,bfm_json,built_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(bfm_id) DO UPDATE SET report_id=excluded.report_id,
                     technique_id=excluded.technique_id, technique_name=excluded.technique_name,
                     source_sentence=excluded.source_sentence, source_page=excluded.source_page,
                     logsource=excluded.logsource, schema_version=excluded.schema_version,
                     bfm_json=excluded.bfm_json, built_at=excluded.built_at""",
                (bfm.bfm_id, report_id, bfm.technique_id, bfm.technique_name,
                 bfm.source_sentence, bfm.source_page, bfm.logsource,
                 bfm.schema_version, _json.dumps(payload, ensure_ascii=False), bfm.built_at))
            conn.execute("DELETE FROM bfm_facts WHERE bfm_id=?", (bfm.bfm_id,))
            conn.executemany(
                """INSERT INTO bfm_facts(bfm_id,kind,sigma_field,value,specificity,confidence,
                                         source_sentence,source_page)
                   VALUES(?,?,?,?,?,?,?,?)""",
                [(bfm.bfm_id, fact.kind, fact.sigma_field,
                  _json.dumps(fact.value, ensure_ascii=False) if isinstance(fact.value, dict) else fact.value,
                  fact.specificity, fact.confidence, fact.source_sentence, fact.source_page)
                 for fact in bfm.facts])


def list_bfms(conn, report_id: int):
    """Load the stored BFMs for one report (FR-13)."""
    from .bfm import BehaviouralFactModel

    rows = conn.execute("SELECT bfm_json FROM bfms WHERE report_id=? ORDER BY bfm_id",
                        (report_id,)).fetchall()
    return [BehaviouralFactModel.from_json(json.loads(row["bfm_json"])) for row in rows]


def create_job(conn, filename: str) -> int:
    """Create a queued upload job and return its id (FR-2)."""
    with conn:
        return conn.execute(
            "INSERT INTO jobs(filename,status,progress,stage) VALUES(?,'queued',0,'queued')",
            (filename,)).lastrowid


def update_job(conn, job_id: int, *, status=None, progress=None, stage=None, error=None,
               report_id=None) -> None:
    """Update a job row; only the supplied fields change (FR-2)."""
    fields, values = [], []
    for name, value in (("status", status), ("progress", progress), ("stage", stage),
                        ("error", error), ("report_id", report_id)):
        if value is not None:
            fields.append(f"{name}=?")
            values.append(value)
    if not fields:
        return
    fields.append("updated_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now')")
    with conn:
        conn.execute(f"UPDATE jobs SET {', '.join(fields)} WHERE id=?", (*values, job_id))


def get_job(conn, job_id: int):
    row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    return dict(row) if row is not None else None


def list_jobs(conn, limit=50):
    return [dict(row) for row in conn.execute(
        "SELECT * FROM jobs ORDER BY id DESC LIMIT ?", (limit,))]


DECISIONS = ("approve", "reject", "needs_tuning", "retest", "rollback")


def add_decision(conn, report_id: int, decision: str, *, rule_id=None, rule_title=None,
                 comment="", analyst="analyst") -> int:
    """Persist one analyst review decision for audit (FR-34)."""
    if decision not in DECISIONS:
        raise ValueError(f"Unknown decision: {decision!r}")
    with conn:
        return conn.execute(
            """INSERT INTO analyst_decisions(report_id, rule_id, rule_title, decision, comment, analyst)
               VALUES(?,?,?,?,?,?)""",
            (report_id, rule_id, rule_title, decision, comment, analyst)).lastrowid


def list_decisions(conn, report_id: int):
    return [dict(row) for row in conn.execute(
        """SELECT id, report_id, rule_id, rule_title, decision, comment, analyst, created_at
           FROM analyst_decisions WHERE report_id=? ORDER BY id""", (report_id,))]


VARIANT_KINDS = ("tuning", "held_out")


class HeldOutVariantError(PermissionError):
    """Raised when a locked held-out variant is read for anything but the single
    final generalisation measurement (FR-23 / FR-45)."""


def create_variant(conn, name: str, kind: str, *, technique_id=None, content="", author="analyst") -> int:
    """Author one procedure variant (FR-23). No content is ever seeded by the
    system: variants are human-authored, so this only stores what is given."""
    if kind not in VARIANT_KINDS:
        raise ValueError(f"Variant kind must be one of: {', '.join(VARIANT_KINDS)}")
    with conn:
        return conn.execute(
            """INSERT INTO procedure_variants(name, technique_id, kind, content, author)
               VALUES(?,?,?,?,?)""",
            (name, technique_id, kind, content, author)).lastrowid


def _log_variant_access(conn, variant_id: int, purpose: str, allowed: bool, accessed_by="analyst") -> None:
    with conn:
        conn.execute("INSERT INTO variant_access_log(variant_id, purpose, allowed, accessed_by) VALUES(?,?,?,?)",
                     (variant_id, purpose, 1 if allowed else 0, accessed_by))


def get_variant(conn, variant_id: int, *, purpose: str, accessed_by="analyst"):
    """Read a variant's content behind the FR-23 guard. Tuning variants are
    readable for generation/tuning. A held-out variant may be read ONLY with
    purpose='final_measurement' and ONLY ONCE (FR-45: measured exactly once);
    every held-out access attempt, allowed or denied, is written to the audit log."""
    row = conn.execute("SELECT * FROM procedure_variants WHERE id=?", (variant_id,)).fetchone()
    if row is None:
        return None
    variant = dict(row)
    if variant["kind"] == "held_out":
        if purpose != "final_measurement":
            _log_variant_access(conn, variant_id, purpose, False, accessed_by)
            raise HeldOutVariantError("Held-out variant is withheld from generation and tuning.")
        already = conn.execute(
            "SELECT count(*) FROM variant_access_log WHERE variant_id=? AND purpose='final_measurement' AND allowed=1",
            (variant_id,)).fetchone()[0]
        if already:
            _log_variant_access(conn, variant_id, purpose, False, accessed_by)
            raise HeldOutVariantError("Held-out variant has already been measured once (FR-45).")
        _log_variant_access(conn, variant_id, purpose, True, accessed_by)
    return variant


def update_variant(conn, variant_id: int, content: str) -> None:
    """Edit a variant's content. Refused once the variant is locked (FR-23)."""
    row = conn.execute("SELECT status FROM procedure_variants WHERE id=?", (variant_id,)).fetchone()
    if row is None:
        raise KeyError(variant_id)
    if row["status"] == "locked":
        raise ValueError("Locked variants cannot be edited.")
    with conn:
        conn.execute("UPDATE procedure_variants SET content=?, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id=?",
                     (content, variant_id))


def lock_variant(conn, variant_id: int) -> None:
    with conn:
        conn.execute("UPDATE procedure_variants SET status='locked', locked_at=strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id=?",
                     (variant_id,))


def list_variants(conn):
    """Metadata only: content is never listed, so a locked held-out variant
    cannot leak through a list call (FR-23)."""
    return [dict(row) for row in conn.execute(
        """SELECT id, name, technique_id, kind, status, author, created_at, updated_at, locked_at
           FROM procedure_variants ORDER BY id""")]


def list_variant_access(conn, variant_id: int):
    return [dict(row) for row in conn.execute(
        """SELECT id, variant_id, purpose, allowed, accessed_by, accessed_at
           FROM variant_access_log WHERE variant_id=? ORDER BY id""", (variant_id,))]

