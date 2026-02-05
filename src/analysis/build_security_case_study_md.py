#!/usr/bin/env python3
"""
Build incident case study tables and summaries from the evidence chain file.
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path
from typing import Dict, List, Tuple


DEFAULT_INCIDENTS = [
    ("BSC", "SafeMoon LP Hack"),
    ("BSC", "LaunchZone Exploit"),
    ("BSC", "Transit Swap DEX Hack"),
    ("Avalanche", "Platypus Finance Flash Loan"),
]


def parse_incidents(raw: str) -> List[Tuple[str, str]]:
    items = []
    for part in raw.split("|"):
        part = part.strip()
        if not part:
            continue
        if "::" not in part:
            continue
        chain, name = part.split("::", 1)
        items.append((chain.strip(), name.strip()))
    return items


def load_csv(path: Path) -> List[Dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="ascii") as f:
        return list(csv.DictReader(f))


def to_float(value: str) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return float("nan")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build security incident case study markdown.")
    parser.add_argument("--evidence", default="Agent/data/security_incidents_evidence_chain.csv")
    parser.add_argument("--out-csv", default="Agent/data/case_study_security_incidents.csv")
    parser.add_argument("--out-md", default="Agent/data/case_study_security_incidents.md")
    parser.add_argument(
        "--incidents",
        default="",
        help="Override incident list with 'CHAIN::Incident|CHAIN::Incident'.",
    )
    args = parser.parse_args()

    rows = load_csv(Path(args.evidence))
    incidents = parse_incidents(args.incidents) if args.incidents else DEFAULT_INCIDENTS

    selected = []
    for chain, name in incidents:
        matches = [
            r for r in rows
            if r.get("match_status") == "found"
            and r.get("chain") == chain
            and r.get("incident_name") == name
        ]
        if not matches:
            continue
        selected.extend(matches)

    out_csv = Path(args.out_csv)
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "chain",
        "incident_name",
        "evidence_source",
        "role",
        "address",
        "z_total",
        "bytecode_len_bytes",
        "sig_count",
        "is_erc20",
        "is_erc721",
        "minimal_proxy",
        "tx_hash",
        "tx_url",
    ]
    with out_csv.open("w", newline="", encoding="ascii") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in selected:
            writer.writerow({k: row.get(k, "") for k in fieldnames})

    # Build markdown summary
    md_path = Path(args.out_md)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    with md_path.open("w", encoding="ascii") as f:
        f.write("# Security Incident Case Studies (Evidence Chain)\n\n")
        f.write("| chain | incident | evidence_source | role | address | z_total | sig_count | is_erc20 | is_erc721 | minimal_proxy | tx_hash |\n")
        f.write("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
        for row in selected:
            f.write(
                "| {chain} | {incident_name} | {evidence_source} | {role} | {address} | {z_total} | {sig_count} | {is_erc20} | {is_erc721} | {minimal_proxy} | {tx_hash} |\n".format(
                    chain=row.get("chain", ""),
                    incident_name=row.get("incident_name", ""),
                    evidence_source=row.get("evidence_source", ""),
                    role=row.get("role", ""),
                    address=row.get("address", ""),
                    z_total=row.get("z_total", ""),
                    sig_count=row.get("sig_count", ""),
                    is_erc20=row.get("is_erc20", ""),
                    is_erc721=row.get("is_erc721", ""),
                    minimal_proxy=row.get("minimal_proxy", ""),
                    tx_hash=row.get("tx_hash", ""),
                )
            )

        f.write("\n## Notes\n")
        for chain, name in incidents:
            matches = [
                r for r in selected
                if r.get("chain") == chain and r.get("incident_name") == name
            ]
            if not matches:
                continue
            z_vals = [to_float(r.get("z_total", "")) for r in matches]
            z_vals = [z for z in z_vals if z == z]
            max_z = max(z_vals) if z_vals else None
            evidence_sources = sorted({r.get("evidence_source", "") for r in matches})
            roles = sorted({r.get("role", "") for r in matches})
            f.write(f"- {chain} / {name}: {len(matches)} matched addresses; evidence={','.join(evidence_sources)}; roles={','.join(roles)}; max_z_total={max_z}.\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
