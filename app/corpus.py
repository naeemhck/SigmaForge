"""Import a small, explicitly curated APTnotes report manifest."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import time
from datetime import date
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .ingestion import MAX_PDF_BYTES
from .pipeline import process_report


def allowed_source(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname or ""
        if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port not in (443, None):
            return False
        if hostname == "raw.githubusercontent.com":
            return parsed.path.startswith("/aptnotes/data/")
        return hostname == "box.com" or hostname.endswith(".box.com") or hostname.endswith(".boxcloud.com")
    except ValueError:
        return False


class _RestrictedRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not allowed_source(newurl):
            raise ValueError("Download redirected outside the allowed APTnotes archive hosts.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_pdf(url: str, *, attempts=3, opener=None, backoff=time.sleep) -> bytes:
    if not allowed_source(url):
        raise ValueError("Use a direct HTTPS PDF URL from the APTnotes archive.")
    if attempts < 1:
        raise ValueError("At least one download attempt is required.")
    opener = opener or build_opener(_RestrictedRedirect())
    for attempt in range(attempts):
        try:
            with opener.open(Request(url, headers={"Accept": "application/pdf"}), timeout=15) as response:
                result = response.read(MAX_PDF_BYTES + 1)
            if len(result) > MAX_PDF_BYTES:
                raise ValueError("Corpus report exceeds the 10 MiB limit.")
            return result
        except (URLError, TimeoutError) as exc:
            if isinstance(exc, HTTPError) and exc.code not in {408, 429, 500, 502, 503, 504}:
                raise
            if attempt + 1 == attempts:
                raise
            backoff(2 ** attempt)
    raise RuntimeError("Download did not complete.")


def verify_digest(data: bytes, expected: str) -> None:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise ValueError("Provide a pinned SHA-256 of 64 hexadecimal characters.")
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected.lower()):
        raise ValueError("SHA-256 verification failed. The report was not processed.")


def _validate_entry(entry: dict):
    """Check a manifest entry's fields; return (url, filename, sha256, published, actor)."""
    url = entry["url"]
    if not isinstance(url, str) or not allowed_source(url):
        raise ValueError("Invalid APTnotes archive URL.")
    filename = entry["filename"]
    if not isinstance(filename, str) or not re.fullmatch(r"[\w .()-]{1,220}\.pdf", filename, re.I):
        raise ValueError("Manifest filenames must be plain PDF basenames.")
    expected = entry["sha256"]
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise ValueError("A pinned SHA-256 digest is required per report.")
    published = date.fromisoformat(entry["publication_date"]) if entry.get("publication_date") else None
    if published and published > date.today():
        raise ValueError("Publication date cannot be in the future.")
    actor = entry.get("threat_actor")
    if actor and (not isinstance(actor, str) or len(actor) > 120):
        raise ValueError("Threat actor metadata must be a short string.")
    return url, filename, expected, published, actor


def check_entry(entry: dict, *, fetch=fetch_pdf) -> dict:
    """Verify-only mode (FR-1): download a report and check its SHA-256.

    Nothing is processed or stored; the caller decides what to do with a
    verified file. Returns a small result dict for the CLI to print.
    """
    url, filename, expected, _published, _actor = _validate_entry(entry)
    contents = fetch(url)
    verify_digest(contents, expected)
    return {"filename": filename, "sha256": "ok", "bytes": len(contents), "url": url}


def import_entry(entry: dict, database: Path, *, fetch=fetch_pdf):
    url, filename, expected, published, actor = _validate_entry(entry)
    contents = fetch(url)
    verify_digest(contents, expected)
    return process_report(database, filename, contents, source_url=url, publication_date=published, threat_actor=actor)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="JSON array with URL, filename and SHA-256 per PDF")
    parser.add_argument("--database", type=Path, default=Path(os.getenv("SIGMAFORGE_DB", "data/sigmaforge.db")))
    parser.add_argument("--check", action="store_true",
                        help="Verify downloads and SHA-256 digests only; do not process or store reports")
    args = parser.parse_args()
    with args.manifest.open(encoding="utf-8-sig") as stream:
        items = json.load(stream)
    if not isinstance(items, list) or len(items) > 100:
        parser.error("Use a JSON array of up to 100 report entries.")
    for index, entry in enumerate(items, 1):
        try:
            if not isinstance(entry, dict):
                raise ValueError("Report entries must be JSON objects.")
            if args.check:
                print(json.dumps(check_entry(entry)))
            else:
                print(json.dumps(import_entry(entry, args.database)))
        except (KeyError, TypeError, OSError, ValueError) as exc:
            parser.exit(1, f"Entry {index}: {exc}\n")


if __name__ == "__main__":
    main()

