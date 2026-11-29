"""Generate a reproducible, synthetic CTI PDF without a PDF-making dependency."""
from __future__ import annotations

import argparse
from pathlib import Path

LINES = [
    "SigmaForge synthetic CTI report",
    "The case mentions PowerShell and T1059.001.",
    "Malicious beacon observed at 192[.]0[.]2[.]42 and beacon[.]example.",
    "The domain beacon[.]example appears in HTTPS traffic from the beacon.",
    "A malicious callback was observed at hxxps[:]//upload[.]example/collect.",
    "Analysts observed the malicious executable updater.exe.",
    r"Malicious payload stored at C:\Lab\drop.bin.",
    r"The indicator HKCU\Software\SigmaForge was observed.",
    "Malicious SHA-256: " + "ab" * 32 + ".",
    "Malicious MD5: " + "cd" * 16 + ".",
    "Malicious beacon 192.0.2.42 was observed again.",
    "The benign control 198.51.100.11 was allowlisted.",
    "Page 1 of 1",
]


def make_pdf(lines=LINES) -> bytes:
    def pdf_literal(line):
        return line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    stream = "\n".join(f"BT /F1 10 Tf 1 0 0 1 54 {740 - index * 24} Tm ({pdf_literal(line)}) Tj ET"
                       for index, line in enumerate(lines)).encode("ascii")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, obj in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf.extend(f"{number} 0 obj\n".encode("ascii") + obj + b"\nendobj\n")
    startxref = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{startxref}\n%%EOF\n".encode("ascii"))
    return bytes(pdf)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", type=Path, default=Path("sigmaforge-demo.pdf"))
    args = parser.parse_args()
    args.output.write_bytes(make_pdf())
    print(args.output)

