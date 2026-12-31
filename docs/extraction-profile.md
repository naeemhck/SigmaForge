# Layout-aware extraction profile (FR-3)

Implementation: `app/ingestion.py`. Backend: PyMuPDF when installed
(`pymupdf`); portable fallback `pypdf` with layout mode when it is not.
The profile below is the PyMuPDF path, which is what ran the corpus
spot-check on 2026-12-31 (see `docs/extraction-spotcheck-2026-12-31.md`).

## Parameters

| parameter | value | where |
|-----------|-------|-------|
| PDF size limit | 10 MiB (`MAX_PDF_BYTES`) | `extract_text` |
| Page limit | 1–100 pages (`MAX_PAGES`) | both backends |
| Extracted text limit | 750,000 chars (`MAX_TEXT_CHARS`) | both backends |
| Encrypted PDFs | rejected ("Password-protected PDFs are not supported") | both backends |
| Invalid header / unreadable | rejected (`InvalidReport`) | `extract_text` |

## Reading order: two-column bands

`_order_blocks` splits each page at its horizontal midpoint:

* Blocks spanning the midpoint (full-width headings, figures) stay in
  place, ordered top to bottom.
* Blocks wholly left or right of the midpoint are grouped into bands:
  within a band, left-column blocks come first (top to bottom), then
  right-column blocks (top to bottom). A band ends at the next
  full-width block.
* Ties break by (y, x), so blocks at the same height read left to
  right.

This preserves reading order on the two-column vendor layouts in the
corpus (Mandiant, FireEye, Kaspersky) without assuming every page is
two-column: single-column pages pass through unchanged.

## Noise filtering

Per line, before a block is kept, `_NOISE` drops lines matching:

    ^(?:\d+|page \d+(?: of \d+)?|table of contents|contents|
      (?:figure|table) \d+[:.].*|.{0,100}\.{3,}\s*\d+)$   (case-insensitive)

i.e. bare page numbers, "Page N (of M)", "Table of Contents" /
"Contents", "Figure/Table N:" captions, and TOC dot-leader lines.
The match is per line, so an in-text reference such as "(page 20)"
inside a sentence is kept (see the spot-check note on the ESET
Lazarus report).

## Header/footer edge rule

Text in the top 10% or bottom 10% of a page is fingerprinted
(digits normalised to `#`, lowercased). A block whose fingerprint
occurs on **2 or more pages** is dropped as a repeated header/footer;
a fingerprint seen on one page only is kept. This removes running
headers and page footers while keeping one-off titles and bylines
that happen to sit near an edge.

## Segmentation

* Paragraphs are the kept text blocks, joined with blank lines.
* Sentences split on `(?<=[.!?])\s+(?=[A-Z0-9"'(\[])` — a sentence
  boundary is punctuation followed by whitespace and a capital,
  digit, quote or opening bracket.
* Empty sentences are dropped. A report with no readable text is
  rejected ("No readable text was found").

## What the profile does not do

* No OCR: scanned-image PDFs with no text layer are rejected as
  having no readable text.
* No table reconstruction: table rows come out as text lines in
  reading order (verified intact on the Careto IOC tables and the
  Chafer config table).
* No de-hyphenation: words split across a line break stay split
  ("cgi- bin"). Downstream matching is keyword-based and tolerates
  this; it is recorded, not silently fixed.
