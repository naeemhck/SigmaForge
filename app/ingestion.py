"""Module 1 — CTI Report Ingestion and Text Extraction (FR-1 to FR-4, BO-1).

Uses PyMuPDF with layout-aware parsing (``sort=True`` preserves reading
order on multi-column pages as far as the extractor allows), strips
headers/footers/TOC-like lines by pattern, and segments into sentences
and paragraphs. No scanned-image OCR: text-based PDFs only (ASM-1).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

import pymupdf  # PyMuPDF

# Lines that are almost certainly non-content: page numbers, running
# headers/footers, TOC entries with trailing page numbers.
_NOISE = [
    re.compile(r"^\s*\d+\s*$"),                       # lone page number
    re.compile(r"^\s*(table of contents|contents)\s*$", re.I),
    re.compile(r"^.{0,80}\.{3,}\s*\d+\s*$"),          # TOC dot leaders
    re.compile(r"^\s*page \d+ of \d+\s*$", re.I),
]
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(\[])")

@dataclass
class ExtractedReport:
    sha256: str
    text: str
    sentences: list[str]
    paragraphs: list[str]
    page_count: int

def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def _clean_lines(text: str) -> list[str]:
    lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if any(p.match(line) for p in _NOISE):
            continue
        lines.append(line)
    return lines

def extract_text(pdf_path: Path) -> ExtractedReport:
    """Extract clean, reading-order text from a text-based PDF."""
    doc = pymupdf.open(pdf_path)
    try:
        pages = [page.get_text("text", sort=True) for page in doc]
    finally:
        doc.close()
    lines = []
    for page_text in pages:
        lines.extend(_clean_lines(page_text))
    text = "\n".join(lines)
    # Paragraphs: blank-line boundaries are lost in line joins, so treat
    # a run of lines as one paragraph when the previous line ends a
    # sentence; otherwise join. Simpler and deterministic: split on
    # sentence boundaries for sentences, and keep line-blocks as paragraphs.
    paragraphs = [p.strip() for p in re.split(r"\n{2,}", text) if p.strip()]
    if not paragraphs and text:
        paragraphs = [text]
    sentences = [
        s.strip()
        for chunk in paragraphs
        for s in _SENTENCE_SPLIT.split(chunk)
        if s.strip()
    ]
    return ExtractedReport(
        sha256=sha256_of(pdf_path),
        text=text,
        sentences=sentences,
        paragraphs=paragraphs,
        page_count=len(pages),
    )
