# SigmaForge

SigmaForge turns a text-based cyber threat intelligence (CTI) PDF into reviewable indicators, ATT&CK candidates, and experimental Sigma rules. This delivery is the implementation package for the **30% milestone**. The [milestone report](docs/SigmaForge_Implementation_Report.md) lists verified, partial and deferred SRS requirements.

## Start on Windows

Open PowerShell in the extracted project folder. Python 3.11 or newer is required. Python 3.13.14 was used for verification.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

On macOS or Linux, use `python3` to create the environment and `.venv/bin/python` to run the following commands. Open [http://127.0.0.1:8000](http://127.0.0.1:8000) for the dashboard and [/docs](http://127.0.0.1:8000/docs) for the API reference. The dashboard uses a modern browser and works without a separate frontend server. Keep the server on loopback for the single-user milestone demo.

## Run the demo

In a second terminal:

```powershell
.\.venv\Scripts\python.exe -m app.demo
```

Upload the generated `sigmaforge-demo.pdf` from the dashboard. Leave the publication date blank for this fixture. Expect **1 page, 9 indicators, 5 ATT&CK candidate records and 7 draft Sigma rules**. Open IPv4 evidence for `192.0.2.42` to see both the defanged and normalized source spellings. The allowlisted control and full URL stay visible as indicators. The first falls below the rule threshold and the second has no supported full-URL selector. The report remains available under Recent reports after a restart.

For a direct API check from PowerShell:

```powershell
curl.exe -s -F "file=@sigmaforge-demo.pdf" http://127.0.0.1:8000/reports/upload
curl.exe -s http://127.0.0.1:8000/reports
```

## Test and configure

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
```

| Setting | Behavior |
| --- | --- |
| `SIGMAFORGE_DB` | Optional database path. The default is `data/sigmaforge.db` in the project. Back up an existing database before first use because the application adds fields and tables. |
| `requirements-pymupdf.txt` | Install this dependency profile to select the PyMuPDF reader automatically. The default profile uses pypdf and was the profile verified here. Image-only scans require external OCR. |
| `SIGMAFORGE_ATTACK_STIX` | Absolute path to a local [Enterprise ATT&CK STIX bundle](https://github.com/mitre-attack/attack-stix-data). The candidate view uses the bundled development dictionary when it is unset. |
| `SIGMAFORGE_MODEL_PATH` | Optional local model directory for the existing semantic scoring hook. The separate `sentence-transformers` dependency and a local all-MiniLM-L6-v2 model are required. The offline demo does not use this path. |

## Import an APTnotes corpus

The importer takes a JSON array. Each entry needs `url` (direct HTTPS archive PDF URL), `filename` (a PDF basename) and `sha256` (the pinned 64-hexadecimal-character digest). The optional fields are `publication_date` (YYYY-MM-DD) and `threat_actor`. The [APTnotes listing](https://github.com/aptnotes/data) documents SHA-1. Prepare a separate SHA-256 manifest from the exact vetted files before running the importer. An unpinned file cannot pass the checksum gate.

```powershell
.\.venv\Scripts\python.exe -m app.corpus .\manifest.json
```

Only import reports you are authorized to use. The tests cover retry and checksum behavior with controlled input. Live APTnotes acquisition has yet to be verified in this milestone.

