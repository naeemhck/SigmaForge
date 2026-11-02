# SigmaForge — 30% Milestone

Automated CTI-to-SIEM Detection Rule Synthesis and Validation.
Source spec: `SigmaForge_Scope_v1.0.docx` and `SigmaForge_SRS_v1.4.docx`
(COMATS University Islamabad, BSc Cybersecurity FYP).

## What this 30% is

This is the first third of the build, following the SRS schedule order:
Modules 1–3, plus the FastAPI/SQLite plumbing so the pipeline actually runs
end-to-end. It is **not** the full project.

Done here:

- **Module 1 — Ingestion (FR-1–FR-4, BO-1):** PDF upload, SHA-256,
  PyMuPDF layout-aware text extraction, header/footer/TOC cleaning,
  sentence + paragraph segmentation, SQLite storage.
- **Module 2 — IOC extraction (FR-5–FR-7, BO-2):** IPv4, domains/URLs,
  SHA-256/MD5, HKLM/HKCU registry keys, Windows file paths and
  executables. Defanging normalisation (`hxxp`, `[.]`, `[:]`, `[dot]`),
  per-IOC confidence, threshold filtering, deduplication with provenance.
- **Module 3 — ATT&CK mapping (FR-8–FR-12, BO-3):** frozen keyword
  dictionary + explicit technique-ID extraction at confidence 1.0.
  A `sentence-transformers` hook is in `app/attack.py`: if that library
  and `all-MiniLM-L6-v2` are installed it is used and recorded as
  `dictionary+semantic`; otherwise the method is honestly recorded as
  `dictionary`. The full Red Canary 2025 thirty-technique list and the
  development-set threshold sweep (M3-FE-4) are still to be frozen
  during annotation — the technique table here is an initial subset.
- **Pipeline skeleton (Module 6 API only):** `POST /reports/upload`
  runs Modules 1–3 and stores IOCs, techniques and rules;
  `GET /reports/{id}` returns them. No Next.js dashboard yet.
- **IOC Sigma stub (not Module 4):** high-confidence IOCs become
  syntactically serialisable Sigma rules for Sysmon Event 1/3/13, so
  the pipeline can be reviewed. These are a correctness smoke test,
  not behavioural detection.

Explicitly **not** done yet:

- Module 4 — Behavioural Fact Model + field-selection / generalisation
  algorithm (the core contribution, BO-4)
- Module 5 — sigma-cli validation, pySigma Wazuh converter, Atomic Red
  Team / synthetic-telemetry validation, benign-workload FPR
- Module 6 — Next.js dashboard, heatmap, review controls, export
- Module 7 — quality scoring, SigmaHQ deduplication, Git Detection-as-Code
- Module 8 — deployment gate, Wazuh deployment, guarded tuning agent (Ollama)

## Run it

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --reload
# then POST a PDF to http://127.0.0.1:8000/reports/upload
# docs: http://127.0.0.1:8000/docs
```

## Test it

```bash
.venv/bin/python -m pytest tests/ -q
```

The test builds a sample CTI PDF in-memory and checks the whole chain:
PDF text → IOCs (SHA-256, domain, file path, registry key, IP) →
techniques T1059.001 (PowerShell) and T1547.001 (Run-key persistence) →
valid Sigma YAML for each IOC above threshold.

Verified on 2026-11-02: 1 test passed; API upload of the same sample
returned 7 IOCs, 5 technique mappings and 7 IOC Sigma rules.
