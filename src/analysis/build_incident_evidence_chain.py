#!/usr/bin/env python3
"""
Build a consolidated incident evidence table from direct and tx-resolved mappings.
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path
from typing import Dict, List


def load_csv(path: Path) -> List[Dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="ascii") as f:
        return list(csv.DictReader(f))


def main() -> int:
    parser = argparse.ArgumentParser(description="Build incident evidence chain table.")
    parser.add_argument("--direct", default="Agent/data/security_incidents_mapped_v2.csv")
    parser.add_argument("--tx", default="Agent/data/security_incidents_tx_candidates_mapped.csv")
    parser.add_argument("--incidents", default="Agent/data/security_incidents_extracted_v2.csv")
    parser.add_argument("--out", default="Agent/data/security_incidents_evidence_chain.csv")
    parser.add_argument("--summary", default="Agent/data/security_incidents_evidence_summary.md")
    args = parser.parse_args()

    direct_rows = load_csv(Path(args.direct))
    tx_rows = load_csv(Path(args.tx))
    incident_rows = load_csv(Path(args.incidents))

    combined: List[Dict[str, str]] = []

    for row in direct_rows:
        out = dict(row)
        out["evidence_source"] = "direct_address"
        out["role"] = row.get("address_role", "")
        out["tx_hash"] = ""
        out["tx_url"] = ""
        out["address_url"] = ""
        combined.append(out)

    for row in tx_rows:
        out = dict(row)
        out["evidence_source"] = "tx_resolved"
        combined.append(out)

    fieldnames = [
        "incident_name",
        "chain",
        "date",
        "protocol",
        "exploit_type",
        "loss_amount_usd",
        "confidence",
        "evidence_source",
        "address",
        "role",
        "address_source",
        "tx_hash",
        "tx_url",
        "address_url",
        "log_count",
        "match_status",
        "z_total",
        "sig_count",
        "is_erc20",
        "is_erc721",
        "has_erc20_selectors",
        "has_erc721_selectors",
        "minimal_proxy",
        "bytecode_len_bytes",
        "bytecode_hash",
        "block_number",
    ]

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="ascii") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in combined:
            writer.writerow({k: row.get(k, "") for k in fieldnames})

    incidents = {(r.get("chain", ""), r.get("incident_name", "")) for r in incident_rows}
    matched_incidents = {
        (r.get("chain", ""), r.get("incident_name", ""))
        for r in combined
        if r.get("match_status") == "found"
    }
    matched_rows = [r for r in combined if r.get("match_status") == "found"]
    matched_direct = [r for r in matched_rows if r.get("evidence_source") == "direct_address"]
    matched_tx = [r for r in matched_rows if r.get("evidence_source") == "tx_resolved"]

    summary_path = Path(args.summary)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with summary_path.open("w", encoding="ascii") as f:
        f.write("# Incident Evidence Chain Summary\n\n")
        f.write(f"- incidents_total: {len(incidents)}\n")
        f.write(f"- incidents_with_any_match: {len(matched_incidents)}\n")
        f.write(f"- matched_rows_total: {len(matched_rows)}\n")
        f.write(f"- matched_rows_direct: {len(matched_direct)}\n")
        f.write(f"- matched_rows_tx_resolved: {len(matched_tx)}\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
