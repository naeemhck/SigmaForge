# SigmaForge Implementation Milestone Report

**Automated CTI-to-SIEM Detection Rule Synthesis and Validation**  
**COMSATS University Islamabad · BS Cybersecurity**  
**Students:** Muhammad Naeem and Zohaib Ahmad Tariq  
**Supervisor:** Ms. Sara Ali  
**Release:** 0.3.0 · 29 November 2026

## Milestone outcome

This release builds on the submitted SigmaForge GitHub snapshot. An analyst can upload a text PDF, inspect the retained extraction and metadata, follow an IOC back to its source sentence and page, and review candidate ATT&CK mappings and experimental Sigma rules. A synthetic one-page report produced **9 unique IOCs, 5 ATT&CK candidate records, and 7 draft rules**. Ten regression tests passed, and a separate Uvicorn run returned the dashboard, accepted the PDF, and returned the persisted report.

The goal of the 30% milestone is to demonstrate a working CTI intake and evidence pipeline, in line with the scope schedule for Modules 1 to 3, with enough of the dashboard to show the results. The supplied project documents do not specify how the committee computes the 30%. This report treats it as the name of the submission milestone and records requirement status directly. The SRS has 52 functional requirements. If the evaluator requires a count of whole requirements with equal weight, at least 16 are needed to reach 30% because 15 ÷ 52 = 28.85% and 16 ÷ 52 = 30.77%. That formula is illustrative and does not assign the project an overall score. [1, 2, 3]

## What changed

The original upload handler wrote a temporary file using the submitted filename. The revised handler accepts a bounded request, treats the basename as metadata and passes the PDF bytes to the reader. It rejects invalid PDF headers, oversized input and document formats outside the milestone. PDF intake, corpus import and the dashboard share the same processing pipeline.

Reports now retain the extracted text, paragraphs, supplied publication date, source URL, threat actor and the SHA-256 digest. Each normalized type-and-value pair has a canonical record across reports. Separate evidence records retain the raw spelling, sentence, page and confidence. The SQLite migration keeps older reports and preserves their existing evidence. Text or page information that the original database omitted can be recovered by uploading the source PDF again.

Draft rules use selectors only for IOC types with a corresponding field in this release. URL evidence retains the full URL and case of its path, with no hostname substitute in the rule list. Expired reports with known publication dates retain their evidence, while rule generation uses the one-year boundary and a 0.50 confidence threshold for other reports. Technique tags come from the indicator's supporting source sentences and use lowercase Sigma tags. [1 §4.2, 4, 5]

## Architecture and data flow

**Dashboard or corpus importer → input validation → PDF extraction → IOC and ATT&CK analysis → draft rule selection → SQLite → report view.**

| Component | Responsibility | Source |
| --- | --- | --- |
| Dashboard | Upload, request status, recent reports, report metadata, IOC evidence and candidate review | app/static/ |
| Input | Bound request size before parser work, read uploads in memory and check archive checksums before import | app/uploads.py, app/corpus.py |
| Analysis | Segment readable text, retain source pages, refang indicators and record technique candidates | app/ingestion.py, app/ioc.py, app/attack.py, app/catalog.py |
| Rules | Apply confidence and date filters and generate deterministic IOC rules for supported event fields | app/pipeline.py, app/synthesis.py |
| Storage | Store the report and its evidence in one transaction and migrate legacy records | app/db.py |

A report has many SOC evidence records, technique records and rules. An IOC has one canonical record per normalized type and value. Evidence rows associate that IOC with a specific report and source passage. Each report stores its own display confidence for the IOC and the API returns counts of reports and occurrences containing that canonical IOC.

| API | Expected behavior |
| --- | --- |
| GET / | Serve the local analyst dashboard. |
| GET /health | Return service version and current IOC rule threshold. |
| POST /reports/upload | Accept a multipart PDF plus optional metadata, or raw PDF bytes. Return report ID, SHA-256, page count and result counts. |
| GET /reports | Return up to 50 recent report summaries. |
| GET /reports/{id} | Return one report record, its evidence, technique candidates and rule drafts. |
| GET /docs | Serve OpenAPI documentation. |

## Requirements traceability

**Verified** means a feature was demonstrated under the named milestone checks. **Partial** means part of the SRS behavior is in place and has a stated gap. **Deferred** means the feature is outside the tested release.

| SRS | Status | Implementation evidence and boundary |
| --- | --- | --- |
| FR-1 | Partial | The corpus importer enforces a pinned SHA-256 and retries transient failures. The controlled retry, checksum rejection and verified import passed. Live APTnotes URLs and the evaluation manifest still need verification. |
| FR-2 | Partial | Dashboard and multipart API accept PDFs. Request handling uses a worker thread and returns the stored report after processing. A persisted job queue is pending. |
| FR-3 | Partial | Text extraction, segmentation, simple block ordering and page provenance were exercised. The pypdf profile ran end to end. The optional PyMuPDF profile and corpus-level layout spot-check are pending. |
| FR-4 | Verified | Extracted text, SHA-256 and supplied metadata survive storage and readback. Legacy rows with missing source text are preserved. |
| FR-5 | Verified on fixtures | All eight IOC types were extracted. Tests exercise defanging, malformed IPv4 handling, URL path case and overlapping matches. Precision and recall on the annotated corpus remain unmeasured. |
| FR-6 | Verified on fixtures | Low-confidence evidence and evidence with an expired known publication date are retained and excluded from draft rule generation. |
| FR-7 | Verified | A repeated indicator in two reports shares one canonical ID and retains its three occurrences. |
| FR-8 | Verified on a STIX fixture | The local loader indexes active ATT&CK names, descriptions and aliases. The full Enterprise bundle was not exercised during this run. |
| FR-9–FR-10 | Partial | The 16-technique development dictionary gives candidate mappings. The 30-technique vocabulary, semantic configuration and five-report calibration sweep remain pending. |
| FR-11 | Verified on fixtures | Explicit known IDs get 1.00 confidence. Unknown or inactive IDs are visible as unverified at 0.00 and cannot supply rule tags. |
| FR-12 | Verified | Source sentence, page, method, confidence and document linkage persist and are returned. |
| FR-13–FR-27 | Deferred | The behavioural fact model, generalisation algorithm, sigma-cli validation, Wazuh conversion, execution evaluation and FPR measurement have no milestone acceptance results. |
| FR-28 | Partial | The dashboard shows upload/processing, success and failure states. It does not stream internal stages. |
| FR-29–FR-30 | Verified on demo | The dashboard serves grouped IOCs, confidence and source evidence, plus technique confidence, method and source sentence. The live browser demo opened the stored report, displayed grouped indicators and mapping methods, and expanded both source passages for 192.0.2.42. |
| FR-31 | Partial | The analyst can inspect experimental IOC rule data. Syntax-highlighted YAML, lifecycle scoring and full rule review remain pending. |
| FR-32–FR-52 | Deferred | Coverage, formal evaluation displays, review and export controls, scoring, deployment, rollback and tuning remain later work. |

## Verification evidence and demo

Verification ran on Windows with Python 3.13.14, FastAPI 0.141.1, Uvicorn 0.54.0 and pypdf 6.20.1. The ten regression tests in `tests/test_pipeline.py` cover:

1. A reproducible text PDF with eight IOC types and a repeated IOC.
2. Token boundaries, mixed confidence, private IPv4 and quoted Windows paths.
3. Left-to-right ordering of two-column block coordinates.
4. Explicit ID verification, same-sentence tags and stable Sigma rule IDs.
5. Filtering before rule deduplication.
6. Lookup against an active and revoked STIX technique fixture.
7. API upload, dashboard assets and text and evidence readback across reports.
8. Invalid and oversized uploads, report expiry and empty extraction.
9. Corpus download retry behavior and rejection of a mismatched digest before storage.
10. Migration of a legacy database with IOC evidence.

The independent local HTTP run returned status 200 for the dashboard, processed the one-page synthetic fixture, and read back the extraction with 9 IOCs and 7 draft rules. The dashboard totals show 5 ATT&CK **candidate records**. These totals reflect the fixture and the rules supported by this release. They are not gold-set precision/recall, a sigma-cli result, a SIEM replay result or a measured false-positive rate. The fixture can be generated with `python -m app.demo`. Setup and reproduction commands are in the [README](../README.md).

## Remaining work

1. Curate and pin the report manifest, run the PyMuPDF profile on varied report layouts, and record the extraction spot-checks.
2. Freeze the 30-technique vocabulary and independent development labels, then run and document the threshold sweep. Keep the evaluation reports separate.
3. Build the Behavioural Fact Model and field-selection and generalisation algorithm. Measure the resulting detections under the SRS evaluation protocol, then add the scoring and approval workflow.

## References

1. SigmaForge Software Requirements Specification v1.4, §§4–5.
2. SigmaForge Scope v1.0, §§7 and 13, Table 7.
3. SigmaForge SRS Evaluation Presentation, Key Modules and Features.
4. [SigmaHQ Sigma Rules Specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html), Log Sources, Detection and Tags.
5. [APTnotes data archive](https://github.com/aptnotes/data), Data Format.
6. SigmaForge baseline source snapshot, SHA-256 0c8175778c125f000bc3ffa797c4c30dfbddb6b3996713c51d23210cc84d3f3e.

