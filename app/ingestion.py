"""Read and segment text-based CTI report PDFs."""
from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from io import BytesIO
from threading import Lock

MAX_PDF_BYTES = 10 * 1024 * 1024
MAX_PAGES = 100
MAX_TEXT_CHARS = 750_000

_NOISE = re.compile(r"^(?:\d+|page \d+(?: of \d+)?|table of contents|contents|(?:figure|table) \d+[:.].*|.{0,100}\.{3,}\s*\d+)$", re.I)
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(\[])")
_HEADER = re.compile(rb"^%PDF-\d\.\d(?:\r|\n)")
_MUPDF_LOCK = Lock()


class InvalidReport(ValueError):
    pass


@dataclass(frozen=True)
class TextBlock:
    page: int
    text: str


@dataclass
class ExtractedReport:
    sha256: str
    text: str
    sentences: list[str]
    paragraphs: list[str]
    page_count: int
    sentence_pages: list[int]


def _order_blocks(blocks: list[tuple], width: float) -> list[tuple]:
    """Read basic two-column bands left-to-right between full-width blocks."""
    midpoint = width / 2
    spanning = [item for item in blocks if item[0] < midpoint < item[2]]
    remaining = [item for item in blocks if item[2] <= midpoint or item[0] >= midpoint]

    def order_band(items):
        left = [item for item in items if item[2] <= midpoint]
        right = [item for item in items if item[0] >= midpoint]
        if left and right:
            overlap = max(min(b[1] for b in left), min(b[1] for b in right))
            end = min(max(b[3] for b in left), max(b[3] for b in right))
            if overlap < end:
                return sorted(left, key=lambda b: (b[1], b[0])) + sorted(right, key=lambda b: (b[1], b[0]))
        return sorted(items, key=lambda b: (b[1], b[0]))

    ordered = []
    for block in sorted(spanning, key=lambda b: (b[1], b[0])):
        ordered.extend(order_band([item for item in remaining if item[1] < block[1]]))
        ordered.append(block)
        remaining = [item for item in remaining if item[1] >= block[1]]
    return ordered + order_band(remaining)


def _assemble(sha256: str, page_count: int, blocks: list[TextBlock]) -> ExtractedReport:
    paragraphs = [block.text for block in blocks]
    sentences = []
    pages = []
    for block in blocks:
        for sentence in _SENTENCE_SPLIT.split(block.text):
            if sentence.strip():
                sentences.append(sentence.strip())
                pages.append(block.page)
    if not sentences:
        raise InvalidReport("No readable text was found. Upload a text-based PDF.")
    return ExtractedReport(sha256, "\n\n".join(paragraphs), sentences, paragraphs, page_count, pages)


def extract_text(pdf: Path | bytes) -> ExtractedReport:
    """Accept a path for the CLI and bytes for uploads, which never create files."""
    if isinstance(pdf, Path):
        with pdf.open("rb") as stream:
            pdf = stream.read(MAX_PDF_BYTES + 1)
    if len(pdf) > MAX_PDF_BYTES:
        raise InvalidReport("PDFs must be 10 MiB or smaller.")
    if not _HEADER.match(pdf):
        raise InvalidReport("The file does not have a valid PDF header.")

    try:
        import pymupdf
    except ModuleNotFoundError as exc:
        if exc.name != "pymupdf":
            raise
        return _extract_pypdf(pdf)

    with _MUPDF_LOCK:
        return _extract_pymupdf(pdf, pymupdf)


def _extract_pypdf(pdf: bytes) -> ExtractedReport:
    """Portable reader for text PDFs when the optional PyMuPDF extra is absent."""
    from pypdf import PdfReader
    from pypdf.errors import PyPdfError

    blocks = []
    characters = 0
    try:
        document = PdfReader(BytesIO(pdf))
        if document.is_encrypted:
            raise InvalidReport("Password-protected PDFs are not supported.")
        page_count = len(document.pages)
        if not 1 <= page_count <= MAX_PAGES:
            raise InvalidReport(f"Reports must contain between 1 and {MAX_PAGES} pages.")
        for number, page in enumerate(document.pages, 1):
            for paragraph in re.split(r"\n[ \t]*\n", page.extract_text(extraction_mode="layout")):
                text = " ".join(line.strip() for line in paragraph.splitlines()
                                if line.strip() and not _NOISE.fullmatch(line.strip()))
                if text:
                    characters += len(text)
                    if characters > MAX_TEXT_CHARS:
                        raise InvalidReport("The report exceeds the extracted text limit.")
                    blocks.append(TextBlock(number, text))
    except PyPdfError as exc:
        raise InvalidReport("The PDF is damaged or unreadable.") from exc
    return _assemble(hashlib.sha256(pdf).hexdigest(), page_count, blocks)


def _extract_pymupdf(pdf: bytes, pymupdf) -> ExtractedReport:

    pages = []
    edge_occurrences = Counter()
    char_count = 0
    try:
        with pymupdf.open(stream=pdf, filetype="pdf") as doc:
            if doc.needs_pass:
                raise InvalidReport("Password-protected PDFs are not supported.")
            if not 1 <= len(doc) <= MAX_PAGES:
                raise InvalidReport(f"Reports must contain between 1 and {MAX_PAGES} pages.")
            for page in doc:
                blocks = []
                page_edges = set()
                for x0, y0, x1, y1, raw, _, kind in page.get_text("blocks", flags=pymupdf.TEXTFLAGS_BLOCKS & ~pymupdf.TEXT_PRESERVE_IMAGES):
                    if kind != 0:
                        continue
                    text = " ".join(line.strip() for line in raw.splitlines()
                                    if line.strip() and not _NOISE.fullmatch(line.strip()))
                    if not text:
                        continue
                    char_count += len(text)
                    if char_count > MAX_TEXT_CHARS:
                        raise InvalidReport("The report exceeds the extracted text limit.")
                    edge = None
                    if y1 < page.rect.height * .10 or y0 > page.rect.height * .90:
                        edge = re.sub(r"\d+", "#", text).casefold()
                        page_edges.add(edge)
                    blocks.append((x0, y0, x1, y1, text, edge))
                edge_occurrences.update(page_edges)
                pages.append(_order_blocks(blocks, page.rect.width))
    except pymupdf.FileDataError as exc:
        raise InvalidReport("The PDF is damaged or unreadable.") from exc
    clean = [TextBlock(number, block[4]) for number, blocks in enumerate(pages, 1)
             for block in blocks if block[5] is None or edge_occurrences[block[5]] < 2]
    return _assemble(hashlib.sha256(pdf).hexdigest(), len(pages), clean)

