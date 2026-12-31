# Corpus manifests (FR-1)

The evaluation set (`evaluation_manifest.json`, 15 reports) and the
development set (`development_manifest.json`, 5 reports) are disjoint.
Every entry pins the report's SHA-256, so a re-download that does not
match is refused before any processing (FR-1, REL-2).

## Where the reports come from

The APTnotes public catalog (https://github.com/aptnotes/data,
`APTnotes.json`, 689 entries) lists each report with a Box shared link,
a publication date and a SHA-1. The repository itself holds no PDFs.
Box's `/shared/static/<id>.pdf` pattern returns 403 for these links, so
each manifest URL is the Box download endpoint for the exact shared file:

    https://app.box.com/index.php?rm=box_download_shared_file
        &shared_name=<id from the catalog link>
        &file_id=<f_... read from the shared-link page>

`shared_name` + `file_id` are stable Box identifiers; the endpoint
redirects per request to a signed `public.boxcloud.com` URL, which the
importer's restricted redirect handler allows. Each URL was fetched with
the importer's own `fetch_pdf` on 2026-12-31 and the downloaded bytes
pinned here; the publication dates are the catalog dates, converted
from MM/DD/YYYY to ISO. No `threat_actor` is recorded: the catalog has
no actor field and none is guessed.

## Limits and exclusions

* The importer refuses PDFs over 10 MiB (`MAX_PDF_BYTES`). The Dark
  Caracal report (Lookout, 2018-01-18) exceeds that limit and is
  therefore not in either manifest.
* Two probed reports were left out of the evaluation set only to hold
  it at 15 (FireEye APT41 "This Is Not a Test", 2020-03-25, and Dell
  Secureworks BRONZE UNION, 2019-02-27); the Microsoft "New nation-state
  cyberattacks" note (2021-03-02, 2 pages) was left out of the
  development set as too thin to annotate.

## Re-verify

    python -m app.corpus --check corpus/evaluation_manifest.json
    python -m app.corpus --check corpus/development_manifest.json

`--check` downloads each report and verifies its SHA-256 without
processing or storing anything. A full import runs without `--check`
and stores the reports in the database given by `--database`
(default `data/sigmaforge.db`); use a scratch database for a trial run.

## The development set

The 5 development reports are the pool for the FR-10 gold set: dual
annotation, kappa, supervisor adjudication. They are never used for
evaluation, and the held-out report (FR-45) is not in either manifest.
