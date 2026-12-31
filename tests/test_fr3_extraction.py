"""FR-3 tests: layout-aware extraction and cleaning.

Covers the noise filter, the repeated header/footer edge rule, the
two-column reading order end to end through PyMuPDF, the size/page
limits, and sentence/paragraph segmentation. The unit-level band
ordering is covered by test_two_column_block_ordering in
test_pipeline.py; the corpus-level spot-check is
docs/extraction-spotcheck-2026-12-31.md (15/15 evaluation reports
verified by hand).
"""
from __future__ import annotations

import pytest

from app.demo import make_pdf
from app.ingestion import MAX_PDF_BYTES, InvalidReport, extract_text

pymupdf = pytest.importorskip("pymupdf", reason="PyMuPDF backend under test")


def test_noise_lines_are_dropped():
    pdf = make_pdf([
        "Real title of the report",
        "Table of Contents",
        "Contents",
        "Figure 3: Attack chain diagram",
        "Overview .......... 12",
        "17",
        "Page 2 of 5",
        "The actor used PowerShell to run a payload.",
    ])
    report = extract_text(pdf)
    assert "Table of Contents" not in report.text
    assert "Figure 3" not in report.text
    assert "Overview" not in report.text
    assert "Page 2 of 5" not in report.text
    assert "The actor used PowerShell to run a payload." in report.text
    # The dropped lines leave no empty sentence behind.
    assert all(sentence.strip() for sentence in report.sentences)


def _two_page_pdf() -> bytes:
    doc = pymupdf.open()
    for number in (1, 2):
        page = doc.new_page(width=612, height=792)
        page.insert_text((54, 30), "ACME Threat Report")
        page.insert_text((54, 750), "Confidential - Page Footer")
        page.insert_text((54, 300), f"Body sentence on page {number}.")
        if number == 1:
            page.insert_text((300, 30), "Special Notice")
    return doc.tobytes()


def test_repeated_edge_text_is_dropped_as_header_footer():
    report = extract_text(_two_page_pdf())
    assert report.page_count == 2
    assert "ACME Threat Report" not in report.text
    assert "Confidential - Page Footer" not in report.text
    # The same text on one page only is kept, even at the page edge.
    assert "Special Notice" in report.text
    assert "Body sentence on page 1." in report.text
    assert "Body sentence on page 2." in report.text


def test_two_column_reading_order_end_to_end():
    doc = pymupdf.open()
    page = doc.new_page(width=612, height=792)
    # Right column first in content order, then left column.
    page.insert_text((320, 200), "RIGHT ONE")
    page.insert_text((320, 230), "RIGHT TWO")
    page.insert_text((54, 200), "LEFT ONE")
    page.insert_text((54, 230), "LEFT TWO")
    report = extract_text(doc.tobytes())
    text = report.text
    assert text.index("LEFT ONE") < text.index("LEFT TWO")
    assert text.index("LEFT TWO") < text.index("RIGHT ONE")
    assert text.index("RIGHT ONE") < text.index("RIGHT TWO")


def test_limits_reject_oversize_bad_header_and_empty():
    with pytest.raises(InvalidReport, match="10 MiB"):
        extract_text(b"%PDF-1.4\n" + b"x" * MAX_PDF_BYTES)
    with pytest.raises(InvalidReport, match="valid PDF header"):
        extract_text(b"this is not a pdf")
    with pytest.raises(InvalidReport, match="No readable text"):
        extract_text(make_pdf(["Page 1 of 1", "Table of Contents"]))
    doc = pymupdf.open()
    for _ in range(101):
        doc.new_page(width=612, height=792)
    with pytest.raises(InvalidReport, match="between 1 and 100 pages"):
        extract_text(doc.tobytes())


def test_sentence_and_paragraph_segmentation():
    report = extract_text(make_pdf())
    assert report.page_count == 1
    assert len(report.paragraphs) > 1
    assert len(report.sentences) > 5
    assert all(page == 1 for page in report.sentence_pages)
    assert "The case mentions PowerShell and T1059.001." in report.sentences
