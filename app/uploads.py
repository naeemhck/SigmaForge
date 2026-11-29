"""Read a size-bounded PDF or multipart request before passing it to the pipeline."""
from __future__ import annotations

from email import policy
from email.parser import BytesParser
from pathlib import PureWindowsPath

from fastapi import HTTPException, Request

from .ingestion import MAX_PDF_BYTES

_FORM_LIMIT = MAX_PDF_BYTES + 64 * 1024
_METADATA = {"source_url": 2048, "publication_date": 10, "threat_actor": 120}


async def read_upload(request: Request) -> tuple[str, bytes, dict[str, str]]:
    content_type = request.headers.get("content-type", "")
    kind = content_type.split(";", 1)[0].lower().strip()
    if kind not in ("application/pdf", "multipart/form-data"):
        raise HTTPException(415, "Submit a PDF or multipart form with a PDF file.")
    limit = MAX_PDF_BYTES if kind == "application/pdf" else _FORM_LIMIT
    content_length = request.headers.get("content-length")
    if content_length and content_length.isascii() and content_length.isdecimal() and (
        len(content_length) > 10 or int(content_length) > limit
    ):
        raise HTTPException(413, "PDFs must be 10 MiB or smaller.")
    file_bytes = bytearray()
    async for chunk in request.stream():
        if len(file_bytes) + len(chunk) > limit:
            raise HTTPException(413, "PDFs must be 10 MiB or smaller.")
        file_bytes.extend(chunk)
    if kind == "application/pdf":
        name = request.headers.get("x-filename", "report.pdf")
        fields = {}
        data = bytes(file_bytes)
    else:
        if len(content_type) > 512 or any(ch in content_type for ch in "\r\n") or not content_type.isascii():
            raise HTTPException(400, "Malformed upload content type.")
        message = BytesParser(policy=policy.default).parsebytes(
            b"Content-Type: " + content_type.encode("ascii") + b"\r\n\r\n" + file_bytes
        )
        if not message.is_multipart() or message.defects:
            raise HTTPException(400, "Malformed upload form.")
        name = None
        data = None
        fields = {}
        for part in message.iter_parts():
            field = part.get_param("name", header="content-disposition")
            if part.is_multipart() or part.defects or part.get_content_disposition() != "form-data":
                raise HTTPException(400, "Malformed upload field.")
            if part.get("Content-Transfer-Encoding") not in (None, "binary", "8bit"):
                raise HTTPException(400, "Encoded upload fields are not supported.")
            value = part.get_payload(decode=True)
            if field == "file" and data is None:
                name = part.get_filename()
                data = value
            elif field in _METADATA and field not in fields and part.get_filename() is None:
                try:
                    text = value.decode("utf-8").strip()
                except UnicodeDecodeError as exc:
                    raise HTTPException(400, "Metadata must be UTF-8 text.") from exc
                if len(text) > _METADATA[field]:
                    raise HTTPException(422, f"The {field} field is too long.")
                fields[field] = text
            else:
                raise HTTPException(400, "Unexpected or repeated upload field.")
        if data is None:
            raise HTTPException(400, "Choose a PDF to upload.")
    basename = PureWindowsPath(name or "").name
    if not basename or len(basename) > 255 or not basename.lower().endswith(".pdf") or any(ord(ch) < 32 for ch in basename):
        raise HTTPException(400, "Choose a file with a valid .pdf filename.")
    if len(data) > MAX_PDF_BYTES:
        raise HTTPException(413, "PDFs must be 10 MiB or smaller.")
    return basename, data, fields

