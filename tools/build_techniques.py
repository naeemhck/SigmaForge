"""Build the frozen FR-9 technique dictionary (app/techniques.json).

Method (documented, reproducible):
1. Ranks 1-15 are the MITRE Center for Threat-Informed Defense Sightings
   Ecosystem v2.0 published top 15, verbatim, in published order
   (https://center-for-threat-informed-defense.github.io/sightings_ecosystem/key-results/,
   data Aug 2021 - Sep 2023, ~1.6M sightings).
2. Ranks 16-30 are the next most-observed parent techniques in the same
   official public dataset (sightings_v2_public.csv, 63.3 MiB), counted in
   the published analysis window (2021-08-01..2023-09-30), sub-techniques
   rolled up to parents, legacy T1064/T1086 normalised to T1059 (as the
   Sightings docs do), excluding the published 15. Only techniques active
   in MITRE ATT&CK v18.0 are kept: the raw next-two, T1099 (Timestomping)
   and T1143 (Hidden Window), are deprecated in v18.0 (content now under
   T1070.006 / T1564.003, whose parents are already ranks 5 / 7), so they
   are skipped and the next two active parents take ranks 29-30.
   Cross-check: this computation reproduces the published top 3 exactly and
   11 of the published top 15; its top-15 share of windowed mentions is
   85.7% vs 82% published. The residual rank differences come from the
   Center's additional cleaning/normalisation, which is not reproducible
   from the anonymised public file; the published top 15 is therefore taken
   verbatim and only ranks 16-30 are computed.
3. Names, descriptions and procedure examples come from MITRE ATT&CK
   v18.0 (enterprise-attack.json, release 2025-10-28). Keywords were
   curated by hand from the ATT&CK v18.0 technique names, descriptions and
   documented procedure examples only (SDS FE-2) - nothing invented, and
   nothing derived from SigmaForge's own mapper output.

Why not Red Canary 2025: SRS v1.4 / SDS CON-4 cite the Red Canary 2025
Threat Detection Report as the source of "the thirty most-prevalent"
techniques, but that report publishes a top TEN list only (p. 58), so no
thirty exists there to freeze. Per Naeem's Dec 31 2026 decision the thirty
is kept and re-sourced to the MITRE Sightings Ecosystem v2.0 (same
"most-prevalent in the wild" meaning, and Red Canary itself contributed
sightings data to it). The supervisor should confirm this re-sourcing at
the SDS review; the list is frozen here so the mapper can be built.

Run: python tools/build_techniques.py --sightings-csv <path>
       --stix-bundle <path> --out app/techniques.json
"""
from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

PUBLISHED_TOP15 = [
    "T1059", "T1027", "T1105", "T1112", "T1070", "T1204", "T1564", "T1055",
    "T1003", "T1021", "T1486", "T1091", "T1082", "T1047", "T1562",
]
PUBLISHED_SOURCE = (
    "MITRE Center for Threat-Informed Defense, Sightings Ecosystem v2.0, "
    "Top 15 Techniques (Aug 2021 - Sep 2023, 1.6M+ sightings), "
    "https://center-for-threat-informed-defense.github.io/sightings_ecosystem/key-results/"
)
DATASET_SOURCE = (
    "MITRE CTID Sightings Ecosystem v2.0 public dataset, sightings_v2_public.csv, "
    "https://center-for-threat-informed-defense.github.io/sightings_ecosystem/sightings_v2_public.csv"
)
STIX_SOURCE = (
    "MITRE ATT&CK v18.0 enterprise-attack.json, release 2025-10-28, "
    "https://github.com/mitre-attack/attack-stix-data/releases/download/v18.0/enterprise-attack.json"
)
LEGACY_NORMALISATION = {"T1064": "T1059", "T1086": "T1059"}

# technique_id -> keywords, curated by hand from the ATT&CK v18.0 technique
# name, description and documented procedure examples only (SDS FE-2).
KEYWORDS: dict[str, tuple[str, ...]] = {
    "T1059": ("powershell", "invoke-expression", "downloadstring", "encodedcommand",
              "cmd.exe", "cmd /c", "wscript", "cscript", "vbscript", "bash",
              "command shell", "-enc"),
    "T1027": ("obfuscat", "base64", "xor", "string encryption", "packer",
              "software packing", "code transformation", "encoded"),
    "T1105": ("download", "curl", "certutil", "bitsadmin", "invoke-webrequest",
              "wget", "downloaded additional"),
    "T1112": ("registry key", "registry keys", "registry value", "reg add",
              "regedit", "hkey", "modify registry"),
    "T1070": ("clear log", "delete log", "event log", "vssadmin", "wevtutil",
              "timestomp", "remove evidence", "delete shadow cop"),
    "T1204": ("user execution", "opened the attachment", "malicious attachment",
              "execute malicious", "malicious document"),
    "T1564": ("hidden file", "hidden files", "hidden window", "hide artifact",
              "hidden director", "hidden registry", "hidden account", "rootkit"),
    "T1055": ("process injection", "inject", "hollowing", "reflective load",
              "inject into"),
    "T1003": ("mimikatz", "lsass", "credential dump", "dump credentials",
              "credential material", "ntds.dit", "sekurlsa"),
    "T1021": ("remote desktop", "rdp", "ssh", "telnet", "vnc", "psexec",
              "remote service"),
    "T1486": ("ransomware", "ransom note", "encrypt files", "encrypted files",
              "decryption key", "encrypt data"),
    "T1091": ("removable media", "autorun", "usb stick", "removable drive",
              "usb drive", "air-gapped"),
    "T1082": ("systeminfo", "system information", "os version", "hostname",
              "operating system version", "computer name"),
    "T1047": ("wmi", "wmic.exe", "windows management instrumentation",
              "wmi query", "win32_"),
    "T1562": ("disable antivirus", "disable defender", "impair defense",
              "disable edr", "disable firewall", "bypass endpoint",
              "disable windows defender"),
    "T1053": ("scheduled task", "schtasks", "task scheduler", "cron job",
              "scheduled job"),
    "T1496": ("cryptojacking", "crypto mining", "mine cryptocurrency",
              "cryptominer", "xmrig", "mining pool"),
    "T1036": ("masquerad", "renamed", "spoof", "disguised as", "masquerading as"),
    "T1497": ("sandbox evasion", "anti-sandbox", "anti-virtualization",
              "sandbox", "virtual machine", "anti-emulation"),
    "T1018": ("net view", "nmap", "masscan", "arp cache",
              "remote system discovery", "enumerate ip"),
    "T1218": ("lolbin", "living off the land", "rundll32", "mshta", "regsvr32",
              "wuauclt", "proxy execution"),
    "T1547": ("run key", "run\\", "currentversion\\run", "startup folder",
              "autorun", "persistence", "autostart", "runonce"),
    "T1071": ("c2 server", "beacon", "command and control", "c2 communication",
              "c2 channel"),
    "T1546": ("event triggered", "wmi event", "event subscription",
              "trigger execution", "image file execution options"),
    "T1489": ("stop service", "disable service", "service stop", "net stop",
              "sc stop", "terminate service"),
    "T1005": ("collect", "exfiltrate", "steal", "gather data", "local system"),
    "T1056": ("keylogger", "keystroke", "keylog", "input capture",
              "credential harvesting", "capture credentials"),
    "T1057": ("tasklist", "get-process", "process discovery", "running processes",
              "list of processes", "enumerate processes"),
    "T1553": ("code signing certificate", "subvert trust", "mark-of-the-web",
              "digital certificate", "bypass warning"),
    "T1113": ("screenshot", "screen capture", "capture screenshot",
              "copyfromscreen", "take screenshot"),
}


def _parent(tid: str) -> str:
    tid = LEGACY_NORMALISATION.get(tid, tid)
    match = re.match(r"(T\d{4})(?:\.\d{3})?$", tid)
    return match.group(1) if match else tid


def sightings_counts(path: Path) -> Counter:
    counts: Counter = Counter()
    with path.open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            date = row["sighting_date"]
            if not ("2021-08-01" <= date <= "2023-09-30"):
                continue
            try:
                tids = ast.literal_eval(row["tid"])
            except (ValueError, SyntaxError):
                continue
            for tid in tids:
                counts[_parent(str(tid).strip())] += 1
    return counts


def active_techniques(path: Path) -> dict[str, dict]:
    bundle = json.loads(path.read_text(encoding="utf-8"))
    techniques: dict[str, dict] = {}
    for item in bundle["objects"]:
        if item.get("type") != "attack-pattern" or item.get("revoked") or item.get("x_mitre_deprecated"):
            continue
        for ref in item.get("external_references", []):
            external_id = ref.get("external_id", "")
            if ref.get("source_name") == "mitre-attack" and re.fullmatch(r"T\d{4}", external_id):
                techniques[external_id] = item
                break
    return techniques


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sightings-csv", type=Path, required=True)
    parser.add_argument("--stix-bundle", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    counts = sightings_counts(args.sightings_csv)
    ranked = [tid for tid, _ in counts.most_common()]
    techniques = active_techniques(args.stix_bundle)
    extension = [tid for tid in ranked if tid not in PUBLISHED_TOP15 and tid in techniques][:15]
    top30 = PUBLISHED_TOP15 + extension
    assert len(top30) == 30 and len(set(top30)) == 30, top30
    assert set(KEYWORDS) == set(top30), "keywords must cover exactly the frozen thirty"
    for tid in top30:
        assert tid in techniques, f"{tid} is not an active ATT&CK v18.0 technique"

    entries = []
    for rank, tid in enumerate(top30, 1):
        item = techniques[tid]
        entries.append({
            "rank": rank,
            "technique_id": tid,
            "name": item["name"],
            "sightings_count": counts[tid],
            "rank_basis": "published_top15" if rank <= 15 else "computed_extension",
            "keywords": list(KEYWORDS[tid]),
        })

    payload = {
        "provenance": {
            "source": "MITRE Center for Threat-Informed Defense, Sightings Ecosystem v2.0",
            "published_top15": PUBLISHED_SOURCE,
            "dataset": DATASET_SOURCE,
            "dataset_sha256": sha256(args.sightings_csv),
            "attack_version": "MITRE ATT&CK v18.0",
            "attack_source": STIX_SOURCE,
            "attack_sha256": sha256(args.stix_bundle),
            "method": (
                "Ranks 1-15 verbatim from the published Sightings v2.0 top 15. "
                "Ranks 16-30 are the next most-observed parent techniques in the "
                "public dataset within the published window 2021-08-01..2023-09-30, "
                "sub-techniques rolled up to parents, legacy T1064/T1086 normalised "
                "to T1059, excluding the published 15, keeping only techniques "
                "active in ATT&CK v18.0 (T1099 and T1143 skipped as deprecated in "
                "v18.0; their behaviour is covered by parents T1070 and T1564, "
                "already ranks 5 and 7). Keywords curated by hand from the ATT&CK "
                "v18.0 technique names, descriptions and documented procedure "
                "examples only (SDS FE-2)."
            ),
            "deviation": (
                "SRS v1.4 / SDS CON-4 cite the Red Canary 2025 Threat Detection "
                "Report as the source of the thirty; that report publishes a top "
                "TEN list only (p. 58), so no thirty exists there to freeze. "
                "Per Naeem's Dec 31 2026 decision the thirty is kept and "
                "re-sourced here to the MITRE Sightings Ecosystem v2.0 (Red "
                "Canary contributed sightings data to it). Supervisor to "
                "confirm the re-sourcing at the SDS review."
            ),
            "frozen": "2026-12-31",
        },
        "techniques": entries,
    }
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(entries)} techniques to {args.out}")
    for entry in entries:
        print(f"{entry['rank']:2d}. {entry['technique_id']} {entry['name']} "
              f"({entry['rank_basis']}, sightings={entry['sightings_count']})")


if __name__ == "__main__":
    main()
