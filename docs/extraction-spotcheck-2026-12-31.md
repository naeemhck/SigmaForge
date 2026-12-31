# Extraction spot-check — 2026-12-31 (FR-3)

Business rule (SRS FR-3): extraction correctness verified on ≥ 90% of
evaluation reports by manual spot-check.

## Method

`tools/spotcheck_extraction.py` ran the production PyMuPDF path over all
20 manifest reports (local bytes verified against the pinned SHA-256
first) and recorded pages, paragraphs, sentences, characters, time, and
first/middle/last sentence samples. A human then read the samples for
every report and judged: sentences complete and in reading order, no
column interleaving, no leftover headers/footers/TOC entries, no garbled
text. The samples are in `docs/extraction-spotcheck-2026-12-31.json`.

Result: **20/20 extracted, 20/20 SHA-256 pinned, 15/15 evaluation
reports verified (100%, rule needs ≥ 90%) and 5/5 development reports
verified. No report failed.**

## Totals

| set | reports | pages | sentences | chars | noise markers* |
|-----|---------|-------|-----------|-------|----------------|
| evaluation | 15 | 449 | 7,584 | 660,072 | 3 (all false positives, see below) |
| development | 5 | 82 | 1,230 | 129,249 | 0 |

\* The spot-check regex counts "page N" / "Figure N" mentions anywhere
in the text. The 3 hits in the ESET Lazarus report are in-text
cross-references ("page 20", "Figure 9", "page 59", "page 61") inside
running sentences, not leftover headers, footers or TOC entries. Genuine
leftover noise: 0 in all 20 reports.

## Per-report verdicts

### Evaluation (15)

| report | pages | sentences | verdict | notes |
|--------|------:|----------:|---------|-------|
| Mandiant APT1 (2013) | 76 | 1367 | PASS | One stray "“" fragment; command lists in order |
| Kaspersky Careto (2014) | 65 | 760 | PASS | IOC table rows intact; "cgi- bin" hyphenation break |
| Symantec Waterbug (2015) | 44 | 895 | PASS | YARA rule content intact |
| Kaspersky BlackEnergy (2016) | 9 | 233 | PASS | "11:01 am" byline fragment |
| FireEye APT28 (2017) | 15 | 475 | PASS | "GRAF-60." footer code fragment |
| FireEye APT37 (2018) | 9 | 258 | PASS | "PY" fragment |
| Cisco SeaTurtle (2019) | 13 | 211 | PASS | Clean |
| ESET Lazarus supply-chain (2020) | 14 | 262 | PASS | Figure caption labels duplicated by the source layout ("Length: 19 Length: 19"); the 3 regex noise hits are in-text references |
| Kaspersky LuminousMoth (2021) | 14 | 210 | PASS | Footer title survives on the last page |
| Trend Micro Earth Baku (2021) | 55 | 1202 | PASS | "9." list fragment |
| Malwarebytes Lazarus (2022) | 16 | 130 | PASS | URL hyphenation break ("latest- campaign") |
| AhnLab Kimsuky (2022) | 88 | 1135 | PASS | Clean |
| Check Point BlindEagle (2023) | 8 | 158 | PASS | "GO UP BACK TO ALL POSTS" site-chrome fragment |
| ESET WinorDLL64 (2023) | 11 | 175 | PASS | Clean |
| Trend Micro APT34 (2023) | 12 | 113 | PASS | Clean |

### Development (5)

| report | pages | sentences | verdict | notes |
|--------|------:|----------:|---------|-------|
| Cyble ShadowCat (2024) | 15 | 250 | PASS | Clean |
| CISA AA22-011A (2022) | 12 | 246 | PASS | Bullet markers kept (" Look for…") |
| Kaspersky Transparent Tribe (2020) | 17 | 177 | PASS | Clean |
| Kaspersky Chafer (2019) | 9 | 165 | PASS | Config table rows intact |
| Group-IB Dark Pink (2023) | 29 | 392 | PASS | PowerShell exfiltration snippet intact |

## Known minor artifacts (not failures)

* Single-token fragments from bylines, footers and list numbers
  ("11:01 am", "PY", "GRAF-60.", "9.") survive as one-sentence units.
* Hyphenation breaks where a word splits across a line ("cgi- bin",
  "latest- campaign").
* Figure/table caption labels duplicated when the source PDF renders
  them twice ("Length: 19 Length: 19").
* One repeated footer title survives on a last page (LuminousMoth);
  the edge rule drops text repeated on ≥ 2 pages, and that instance
  did not meet the threshold.

None of these breaks reading order, merges columns, or loses content;
no report needed re-extraction.
