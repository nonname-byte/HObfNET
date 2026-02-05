#!/usr/bin/env python3
"""
Extract security incident CSV lines and notable bullet points from a docx export.
Outputs ASCII-sanitized CSV and Markdown tables for downstream analysis.
"""
from __future__ import annotations

import argparse
import csv
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path


REPLACE_MAP = str.maketrans({
    "\u2013": "-",  # en dash
    "\u2014": "-",  # em dash
    "\u2018": "'",  # left single quote
    "\u2019": "'",  # right single quote
    "\u201c": '"',  # left double quote
    "\u201d": '"',  # right double quote
    "\u00a0": " ",  # nbsp
})


def sanitize_ascii(text: str) -> str:
    cleaned = (text or "").translate(REPLACE_MAP)
    return "".join(ch for ch in cleaned if ord(ch) < 128)


def extract_lines(docx_path: Path) -> list[str]:
    with zipfile.ZipFile(docx_path) as zf:
        xml_data = zf.read("word/document.xml")
    root = ET.fromstring(xml_data)

    lines = []
    current = []
    for elem in root.iter():
        tag = elem.tag
        if tag.endswith("}t"):
            current.append(elem.text or "")
        elif tag.endswith("}br"):
            if current:
                lines.append("".join(current))
                current = []
        elif tag.endswith("}p"):
            if current:
                lines.append("".join(current))
                current = []
    return lines


def write_markdown_table(rows: list[list[str]], out_path: Path) -> None:
    if not rows:
        return
    header = rows[0]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="ascii") as f:
        f.write("| " + " | ".join(header) + " |\n")
        f.write("| " + " | ".join(["---"] * len(header)) + " |\n")
        for row in rows[1:]:
            f.write("| " + " | ".join(row) + " |\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract incident CSV lines from a docx.")
    parser.add_argument(
        "--input",
        default="Security Incidents on BSC, Polygon, and Avalanche (May 2022 – Oct 2024).docx",
    )
    parser.add_argument("--csv-out", default="Agent/data/security_incidents_extracted.csv")
    parser.add_argument("--md-out", default="Agent/data/security_incidents_extracted.md")
    parser.add_argument("--notable-out", default="Agent/data/security_incidents_notable.md")
    args = parser.parse_args()

    lines = [sanitize_ascii(line) for line in extract_lines(Path(args.input))]
    csv_lines = [
        line for line in lines
        if line.startswith("chain,incident_name")
        or line.startswith("BSC,")
        or line.startswith("Polygon,")
        or line.startswith("Avalanche,")
    ]
    if not csv_lines:
        raise SystemExit("No CSV lines found in the docx.")

    reader = csv.reader(csv_lines)
    rows = [row for row in reader if row]

    csv_out = Path(args.csv_out)
    csv_out.parent.mkdir(parents=True, exist_ok=True)
    with csv_out.open("w", newline="", encoding="ascii") as f:
        writer = csv.writer(f)
        writer.writerows(rows)

    write_markdown_table(rows, Path(args.md_out))

    notable_header = "Notable Code-Reuse/High-Obfuscation Related Incidents"
    notable_lines = []
    for idx, line in enumerate(lines):
        if line.strip() == notable_header:
            for follow in lines[idx + 1:]:
                if follow.startswith("[") or follow.startswith("http"):
                    break
                if follow.strip():
                    notable_lines.append(follow.strip())
            break

    notable_out = Path(args.notable_out)
    notable_out.parent.mkdir(parents=True, exist_ok=True)
    with notable_out.open("w", encoding="ascii") as f:
        f.write("# Notable Code-Reuse/High-Obfuscation Related Incidents\n\n")
        if notable_lines:
            for line in notable_lines:
                f.write(f"- {line}\n")
        else:
            f.write("- No notable section found in the docx.\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
